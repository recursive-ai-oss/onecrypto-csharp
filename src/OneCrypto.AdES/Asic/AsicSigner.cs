using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Creates and extends ASiC containers with CAdES signatures and time-stamp tokens (ETSI EN 319 162-1 §4.3, §4.4.4). The container is built in memory; the
/// signatures are detached CAdES signatures made by <see cref="CadesSigner"/>, so every level B-B to B-LTA is available, and the data is signed exactly as stored.
/// XAdES inside a container is the XAdES package's job: it writes <c>META-INF/signatures*.xml</c> into the same <see cref="AsicContainer"/>.
/// </summary>
public static class AsicSigner
{
    /// <summary>Makes an ASiC-S container with one data file and a detached CAdES signature in <c>META-INF/signature.p7s</c> (§4.3.3.2 point 4b).</summary>
    /// <param name="fileName">The data file's name at the container root.</param>
    /// <param name="content">The data file's octets.</param>
    /// <param name="signer">The certificate and key.</param>
    /// <param name="options">The CAdES level and attributes; the signature is made detached whatever <see cref="CadesSignOptions.Detached"/> says.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <returns>The container; <see cref="AsicContainer.Write"/> gives the ZIP octets.</returns>
    /// <exception cref="CadesException">See <see cref="CadesSigner.SignAsync"/>.</exception>
    public static async ValueTask<AsicContainer> SignSimpleAsync(string fileName, ReadOnlyMemory<byte> content, CmsSignerSpec signer, CadesSignOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        CheckRootName(fileName);
        SignedData signature = await CadesSigner.SignAsync(content, signer, options.AsDetached(), cancellationToken).ConfigureAwait(false);
        return Simple(fileName, content, AsicNames.SimpleSignature, signature.Encoded);
    }

    /// <summary>Makes an ASiC-S container with one data file and an RFC 3161 time-stamp token in <c>META-INF/timestamp.tst</c> (§4.3.3.2 point 4a).</summary>
    /// <param name="fileName">The data file's name at the container root.</param>
    /// <param name="content">The data file's octets.</param>
    /// <param name="timestamp">The time-stamp authority function.</param>
    /// <param name="hash">The imprint hash (default SHA-256).</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="CadesException">The authority's answer is refused.</exception>
    public static async ValueTask<AsicContainer> TimestampSimpleAsync(string fileName, ReadOnlyMemory<byte> content, CadesTimestampFunction timestamp, HashAlgorithmName hash = default, CancellationToken cancellationToken = default)
    {
        CheckRootName(fileName);
        SignedData token = await Stamp(content, timestamp, hash, cancellationToken).ConfigureAwait(false);
        return Simple(fileName, content, AsicNames.SimpleTimeStamp, token.Encoded);
    }

    /// <summary>
    /// Makes an ASiC-E container: the data files, one ASiCManifest listing their digests, and a detached CAdES signature over the manifest
    /// (<c>META-INF/ASiCManifest.xml</c> and <c>META-INF/signature.p7s</c>, §4.4.4.2).
    /// </summary>
    /// <param name="files">The data files; names are paths inside the container, outside META-INF.</param>
    /// <param name="signer">The certificate and key.</param>
    /// <param name="options">The CAdES level and attributes.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="CadesException">See <see cref="CadesSigner.SignAsync"/>.</exception>
    public static async ValueTask<AsicContainer> SignExtendedAsync(IReadOnlyList<AsicEntry> files, CmsSignerSpec signer, CadesSignOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(files);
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

        var entries = new List<AsicEntry> { new("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.ExtendedMimeType)) };
        entries.AddRange(files.Select(static f => new AsicEntry(f.Name, f.Content)));
        return await AddSignatureAsync(new AsicContainer(entries), files.Select(static f => f.Name).ToList(), signer, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Adds one more manifest and detached signature to an ASiC-E container, covering the named data files; existing entries are kept as they are.</summary>
    /// <param name="container">The container.</param>
    /// <param name="dataObjects">The data files the new signature covers; null covers all of them.</param>
    /// <param name="signer">The certificate and key.</param>
    /// <param name="options">The CAdES level and attributes.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="ArgumentException">A name is not a data file of the container, or the container is ASiC-S and already has its signature or time-stamp file.</exception>
    public static async ValueTask<AsicContainer> AddSignatureAsync(AsicContainer container, IReadOnlyList<string>? dataObjects, CmsSignerSpec signer, CadesSignOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(options);
        CheckTakesMore(container);
        (string manifestName, string signatureName) = NextNames(container, "signature", ".p7s");
        AsicContainer withManifest = WithManifest(container, dataObjects, manifestName, signatureName, "application/x-pkcs7-signature");
        AsicEntry manifest = withManifest.Find(manifestName)!;
        SignedData signature = await CadesSigner.SignAsync(manifest.Content, signer, options.AsDetached(), cancellationToken).ConfigureAwait(false);
        return withManifest.With(new AsicEntry(signatureName, signature.Encoded));
    }

    /// <summary>Adds a manifest and an RFC 3161 time-stamp token to an ASiC-E container, covering the named data files (§4.4.4.2 point 3b).</summary>
    /// <param name="container">The container.</param>
    /// <param name="dataObjects">The data files the token covers; null covers all of them.</param>
    /// <param name="timestamp">The time-stamp authority function.</param>
    /// <param name="hash">The imprint hash (default SHA-256).</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public static async ValueTask<AsicContainer> TimestampExtendedAsync(AsicContainer container, IReadOnlyList<string>? dataObjects, CadesTimestampFunction timestamp, HashAlgorithmName hash = default, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        CheckTakesMore(container);
        (string manifestName, string tokenName) = NextNames(container, "timestamp", ".tst");
        AsicContainer withManifest = WithManifest(container, dataObjects, manifestName, tokenName, "application/vnd.etsi.timestamp-token");
        SignedData token = await Stamp(withManifest.Find(manifestName)!.Content, timestamp, hash, cancellationToken).ConfigureAwait(false);
        return withManifest.With(new AsicEntry(tokenName, token.Encoded));
    }

    /// <summary>
    /// Raises every CAdES signature in a container to <see cref="CadesAugmentOptions.Level"/> (B-T, B-LT, B-LTA), including signatures other producers made, and
    /// renews archive time-stamps. The signed data and the manifests are not touched; only the signature files are replaced, each in its place.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="options">The level, the time-stamp function and what to collect.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <exception cref="CadesException">A signature cannot be raised, the data it signs is not in the container, or (<see cref="CadesError.InvalidArgument"/>) a file
    /// is no longer what its manifest or signature digested.</exception>
    public static async ValueTask<AsicContainer> AugmentAsync(AsicContainer container, CadesAugmentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(options);
        if (AsicUnchanged.Problem(container, AsicEvidenceKind.CadesSignature) is { } changed)
        {
            throw new CadesException(CadesError.InvalidArgument, changed);
        }

        AsicContainer result = container;
        foreach ((AsicEntry file, AsicEvidenceKind kind) in container.EvidenceFiles.ToList())
        {
            if (kind != AsicEvidenceKind.CadesSignature)
            {
                continue;
            }

            ReadOnlyMemory<byte>? signed = AsicVerifier.SignedBytesOf(container, file.Name);
            if (signed is null)
            {
                throw new CadesException(CadesError.MissingContent, $"The data {file.Name} signs cannot be found in the container (no ASiC-S data file, no manifest naming it).");
            }

            byte[] augmented = await CadesAugmenter.AugmentAsync(file.Content, new CadesAugmentOptions
            {
                Level = options.Level,
                Timestamp = options.Timestamp,
                TimestampHash = options.TimestampHash,
                ValidationData = options.ValidationData,
                DetachedContent = signed.Value,
                DetachedContentSupplied = true,
                RenewArchiveTimeStamp = options.RenewArchiveTimeStamp,
                Policy = options.Policy,
            }, cancellationToken).ConfigureAwait(false);
            result = result.With(new AsicEntry(file.Name, augmented));
        }

        return result;
    }

    // EN 319 162-1 §4.3.3.2 point 4: ASiC-S holds one signature or time-stamp file. A manifest beside it would leave that file named by nothing.
    private static void CheckTakesMore(AsicContainer container)
    {
        if (container.Kind == AsicKind.Simple && container.EvidenceFiles.Any())
        {
            throw new ArgumentException("An ASiC-S container holds one signature or time-stamp file; make an ASiC-E container for more.", nameof(container));
        }
    }

    private static void CheckRootName(string fileName)
    {
        if (string.IsNullOrEmpty(fileName) || fileName.Contains('/') || AsicNames.IsUnsafe(fileName) || fileName == "mimetype")
        {
            throw new ArgumentException("The data file of an ASiC-S container sits at the root: a plain name that is not mimetype.", nameof(fileName));
        }
    }

    private static AsicContainer Simple(string fileName, ReadOnlyMemory<byte> content, string evidenceName, ReadOnlyMemory<byte> evidence) => new(
    [
        new AsicEntry("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.SimpleMimeType)),
        new AsicEntry(fileName, content),
        new AsicEntry(evidenceName, evidence),
    ]);

    private static async ValueTask<SignedData> Stamp(ReadOnlyMemory<byte> content, CadesTimestampFunction timestamp, HashAlgorithmName hash, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(timestamp);
        if (hash.Name is null)
        {
            hash = HashAlgorithmName.SHA256;
        }

        // RFC 3161 §2.4.1: the imprint is the hash of the data, here the file or the manifest as stored.
        byte[] imprint = AdesDigest.Hash(hash, content.Span);
        return await CadesAugmenter.RequestTokenAsync(imprint, hash, new CadesAugmentOptions { Timestamp = timestamp }, ct).ConfigureAwait(false);
    }

    private static (string Manifest, string Evidence) NextNames(AsicContainer container, string word, string extension)
    {
        for (int i = 0; ; i++)
        {
            string number = i == 0 ? string.Empty : i.ToString("000", System.Globalization.CultureInfo.InvariantCulture);
            string manifest = $"META-INF/ASiCManifest{number}.xml";
            string evidence = $"META-INF/{word}{number}{extension}";
            if (container.Find(manifest) is null && container.Find(evidence) is null)
            {
                return (manifest, evidence);
            }
        }
    }

    private static AsicContainer WithManifest(AsicContainer container, IReadOnlyList<string>? dataObjects, string manifestName, string evidenceName, string evidenceMime)
    {
        List<AsicEntry> objects = [];
        if (dataObjects is null)
        {
            objects.AddRange(container.DataFiles);
        }
        else
        {
            foreach (string name in dataObjects)
            {
                objects.Add(container.DataFiles.FirstOrDefault(e => e.Name == name) ?? throw new ArgumentException($"{name} is not a data file of the container.", nameof(dataObjects)));
            }
        }

        if (objects.Count == 0)
        {
            throw new ArgumentException("A manifest needs at least one data file.", nameof(dataObjects));
        }

        byte[] manifest = AsicManifest.Build(evidenceName, evidenceMime, objects);
        return container.With(new AsicEntry(manifestName, manifest));
    }
}
