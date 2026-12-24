using System.Text;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Makes and raises ASiC containers whose signatures are XAdES (ETSI EN 319 162-1 §6.2.2 for ASiC-S, §6.3.2 for ASiC-E; the signature files are
/// <c>META-INF/signatures*.xml</c> and hold <c>asic:XAdESSignatures</c>). One detached XAdES signature covers every data file it is asked to sign, with a
/// <c>ds:Reference</c> that names each file by its percent-encoded path, and an ASiC-E container carries the OpenDocument <c>META-INF/manifest.xml</c> that lists its
/// files (§4.4.3.2 item 5b). Verification is <see cref="AsicVerifier"/>, which hands every signature to the EN 319 102-1 process.
/// </summary>
public static class AsicXadesSigner
{
    private const string Namespace = "http://uri.etsi.org/02918/v1.2.1#";

    /// <summary>Makes an ASiC-S container: the data file at the root and <c>META-INF/signatures.xml</c> with one XAdES signature over it.</summary>
    /// <param name="fileName">The data file's name at the root of the container.</param>
    /// <param name="content">The data file.</param>
    /// <param name="sign">The signer certificate, time and algorithms.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="level">The XAdES level to reach (default B-B). Above it <paramref name="augment"/> is required.</param>
    /// <param name="augment">The time-stamp function and validation data for B-T and above.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="ArgumentException">The name is not a plain file name, or a level above B-B has no options.</exception>
    public static async ValueTask<AsicContainer> SignSimpleAsync(string fileName, ReadOnlyMemory<byte> content, XadesSignOptions sign, ISigningKey key, XadesLevel level = XadesLevel.Basic,
        XadesAugmentOptions? augment = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(fileName) || fileName.Contains('/') || AsicNames.IsUnsafe(fileName) || fileName == "mimetype")
        {
            throw new ArgumentException("The data file of an ASiC-S container sits at the root: a plain name that is not mimetype.", nameof(fileName));
        }

        string xml = await SignFiles([new AsicEntry(fileName, content)], sign, key, level, augment, cancellationToken).ConfigureAwait(false);
        return new AsicContainer(
        [
            new AsicEntry("mimetype", Encoding.ASCII.GetBytes(AsicContainer.SimpleMimeType)),
            new AsicEntry(fileName, content),
            new AsicEntry("META-INF/signatures.xml", Wrap([xml])),
        ]);
    }

    /// <summary>Makes an ASiC-E container: the data files, the OpenDocument manifest and <c>META-INF/signatures.xml</c> with one XAdES signature over all the data files.</summary>
    /// <param name="files">The data files; names are paths inside the container, outside META-INF.</param>
    /// <param name="sign">The signer certificate, time and algorithms.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="level">The XAdES level to reach (default B-B).</param>
    /// <param name="augment">The time-stamp function and validation data for B-T and above.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    public static async ValueTask<AsicContainer> SignExtendedAsync(IReadOnlyList<AsicEntry> files, XadesSignOptions sign, ISigningKey key, XadesLevel level = XadesLevel.Basic,
        XadesAugmentOptions? augment = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(files);
        CheckFiles(files);
        var entries = new List<AsicEntry> { new("mimetype", Encoding.ASCII.GetBytes(AsicContainer.ExtendedMimeType)) };
        entries.AddRange(files.Select(static f => new AsicEntry(f.Name, f.Content)));
        entries.Add(new AsicEntry("META-INF/manifest.xml", OpenDocumentManifest(files)));
        // EN 319 162-1 §4.4.3.2 item 2: the signature references the signed files, all of them, so none can be taken out unnoticed.
        string signature = await SignFiles(files, sign, key, level, augment, cancellationToken).ConfigureAwait(false);
        entries.Add(new AsicEntry("META-INF/signatures.xml", Wrap([signature])));
        return new AsicContainer(entries);
    }

    /// <summary>Adds one more signature file (<c>META-INF/signatures001.xml</c> and so on) with one signature over the named data files; existing entries stay as they are.</summary>
    /// <param name="container">An ASiC-E container.</param>
    /// <param name="dataObjects">The data files to cover; null covers all of them.</param>
    /// <param name="sign">The signer certificate, time and algorithms.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="level">The XAdES level to reach.</param>
    /// <param name="augment">The time-stamp function and validation data for B-T and above.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="ArgumentException">A name is not a data file of the container, or the container is ASiC-S.</exception>
    public static async ValueTask<AsicContainer> AddSignatureAsync(AsicContainer container, IReadOnlyList<string>? dataObjects, XadesSignOptions sign, ISigningKey key,
        XadesLevel level = XadesLevel.Basic, XadesAugmentOptions? augment = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        if (container.Kind == AsicKind.Simple && container.EvidenceFiles.Any())
        {
            throw new ArgumentException("An ASiC-S container holds one signature file; make an ASiC-E container for more.", nameof(container));
        }

        List<AsicEntry> targets = [];
        foreach (string name in dataObjects ?? [.. container.DataFiles.Select(static e => e.Name)])
        {
            targets.Add(container.DataFiles.FirstOrDefault(e => e.Name == name) ?? throw new ArgumentException($"{name} is not a data file of the container.", nameof(dataObjects)));
        }

        if (targets.Count == 0)
        {
            throw new ArgumentException("There is no data file to sign.", nameof(dataObjects));
        }

        string signature = await SignFiles(targets, sign, key, level, augment, cancellationToken).ConfigureAwait(false);

        string name2 = "META-INF/signatures.xml";
        for (int i = 1; container.Find(name2) is not null; i++)
        {
            name2 = "META-INF/signatures" + i.ToString("000", System.Globalization.CultureInfo.InvariantCulture) + ".xml";
        }

        AsicContainer result = container.With(new AsicEntry(name2, Wrap([signature])));
        if (container.Find("META-INF/manifest.xml") is null && container.MimeType == AsicContainer.ExtendedMimeType)
        {
            result = result.With(new AsicEntry("META-INF/manifest.xml", OpenDocumentManifest([.. container.DataFiles])));
        }

        return result;
    }

    /// <summary>
    /// Raises every XAdES signature of a container to <paramref name="target"/> (B-T, B-LT, B-LTA), including signatures other producers made, and renews archive
    /// time-stamps. Data files are not touched; each signature file is rewritten in its place. References resolve against the container's own entries.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="target">The level to reach.</param>
    /// <param name="options">The time-stamp function and validation data. Its <see cref="XadesAugmentOptions.Resolver"/> and <see cref="XadesAugmentOptions.SignatureId"/> are set here.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="ArgumentException">A signature cannot be raised: it has no Id to name it by, it is not XAdES, or something it references cannot be checked or
    /// is no longer what it digested.</exception>
    /// <exception cref="InvalidOperationException">At B-LT and above, revocation data is missing for a certificate below the trust anchor.</exception>
    public static async ValueTask<AsicContainer> AugmentAsync(AsicContainer container, XadesLevel target, XadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(options);
        XmlReferenceResolver resolver = options.Resolver ?? (uri =>
        {
            try
            {
                return container.Find(Uri.UnescapeDataString(uri)) is { IsDirectory: false } e ? e.Content : (ReadOnlyMemory<byte>?)null;
            }
            catch (UriFormatException)
            {
                return null;
            }
        });

        if (AsicUnchanged.Problem(container, AsicEvidenceKind.XadesSignatures) is { } changed)
        {
            throw new ArgumentException(changed, nameof(container));
        }

        AsicContainer result = container;
        foreach ((AsicEntry file, AsicEvidenceKind kind) in container.EvidenceFiles.ToList())
        {
            if (kind != AsicEvidenceKind.XadesSignatures)
            {
                continue;
            }

            byte[] current = file.Content.ToArray();
            string?[] ids = [.. XmlSignature.FindAll(XmlTree.Parse(current)).Select(static s => s.Id)];
            foreach (string? id in ids)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (id is null)
                {
                    throw new ArgumentException($"A signature in {file.Name} has no Id, so it cannot be raised in place.", nameof(container));
                }

                current = await XadesAugmenter.AugmentAsync(current, target, new XadesAugmentOptions
                {
                    Timestamp = options.Timestamp,
                    TimestampHash = options.TimestampHash,
                    Canonicalization = options.Canonicalization,
                    ValidationData = options.ValidationData,
                    Resolver = resolver,
                    SignatureId = id,
                }, cancellationToken).ConfigureAwait(false);
            }

            result = result.With(new AsicEntry(file.Name, current));
        }

        return result;
    }

    private static void CheckFiles(IReadOnlyList<AsicEntry> files)
    {
        if (files.Count == 0)
        {
            throw new ArgumentException("An ASiC-E container needs at least one data file.", nameof(files));
        }

        foreach (AsicEntry f in files)
        {
            if (f.IsMetadata || f.IsDirectory || f.Name == "mimetype" || AsicNames.IsUnsafe(f.Name))
            {
                throw new ArgumentException($"{f.Name} cannot be a data file: it is a directory, mimetype, in META-INF, or not a safe relative path.", nameof(files));
            }
        }

        if (files.Select(static f => f.Name).Distinct(StringComparer.Ordinal).Count() != files.Count)
        {
            throw new ArgumentException("Two data files have the same name.", nameof(files));
        }
    }

    private static async ValueTask<string> SignFiles(IReadOnlyList<AsicEntry> files, XadesSignOptions sign, ISigningKey key, XadesLevel level, XadesAugmentOptions? augment, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(sign);
        ArgumentNullException.ThrowIfNull(key);
        if (level > XadesLevel.Basic && augment is null)
        {
            throw new ArgumentException($"Level {level} needs time-stamp and validation options.", nameof(augment));
        }

        // EN 319 162-1 §6.2.2: the reference is the file's path relative to the container root, percent-encoded.
        static string UriOf(string name) => string.Join('/', name.Split('/').Select(Uri.EscapeDataString));
        XadesSignRequest request = XadesSignRequest.DetachedAll([.. files.Select(static f => (UriOf(f.Name), f.Content, MediaTypes.For(f.Name) ?? "application/octet-stream"))]);
        byte[] signature = await XadesSigner.SignAsync(request, sign, key, ct).ConfigureAwait(false);
        if (level > XadesLevel.Basic)
        {
            signature = await XadesAugmenter.AugmentAsync(signature, level, new XadesAugmentOptions
            {
                Timestamp = augment!.Timestamp,
                TimestampHash = augment.TimestampHash,
                Canonicalization = augment.Canonicalization,
                ValidationData = augment.ValidationData,
                Resolver = u => files.FirstOrDefault(f => f.Name == Uri.UnescapeDataString(u)) is { } found ? found.Content : null,
            }, ct).ConfigureAwait(false);
        }

        string xml = Encoding.UTF8.GetString(signature);
        int declaration = xml.IndexOf("?>", StringComparison.Ordinal);
        return xml.StartsWith("<?xml", StringComparison.Ordinal) ? xml[(declaration + 2)..] : xml;
    }

    // SignedInfo is canonicalised with the signature's own method, so the wrapper element does not change what was signed.
    private static byte[] Wrap(IEnumerable<string> signatures) =>
        Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<asic:XAdESSignatures xmlns:asic=\"" + Namespace + "\">" + string.Concat(signatures) + "</asic:XAdESSignatures>");

    private static byte[] OpenDocumentManifest(IEnumerable<AsicEntry> files)
    {
        string listed = string.Concat(files.Select(static f => "<manifest:file-entry manifest:full-path=\"" + Esc(f.Name) + "\" manifest:media-type=\"" + (MediaTypes.For(f.Name) ?? "application/octet-stream") + "\"/>"));
        return Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">"
            + "<manifest:file-entry manifest:full-path=\"/\" manifest:media-type=\"" + AsicContainer.ExtendedMimeType + "\"/>" + listed + "</manifest:manifest>");
    }

    private static string Esc(string s) => s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("\"", "&quot;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal);
}
