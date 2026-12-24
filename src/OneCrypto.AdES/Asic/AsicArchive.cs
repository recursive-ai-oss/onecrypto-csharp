using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>What the long-term chain of ASiCArchiveManifest files says about one archive time-stamp (EN 319 162-1 §A.7).</summary>
/// <param name="Manifest">The ASiCArchiveManifest file the time-stamp token is applied to.</param>
/// <param name="TimeStampFile">The token file the manifest's SigReference names.</param>
/// <param name="GenerationTime">The token's generation time, or null when it cannot be read.</param>
/// <param name="ReferencedFiles">The entries the manifest digests, in document order.</param>
/// <param name="TimeStamp">The token's own checks: imprint over the manifest as stored, the authority's signature and chain at the token's time.</param>
public sealed record AsicArchiveTimeStampReport(string Manifest, string TimeStampFile, DateTimeOffset? GenerationTime, IReadOnlyList<string> ReferencedFiles, CadesTimeStampReport TimeStamp);

/// <summary>Choices for <see cref="AsicArchive"/>.</summary>
public sealed class AsicArchiveOptions
{
    /// <summary>The time-stamp authority function for the new archive time-stamp, and for the signature time-stamps needed to reach B-LT. Required: nothing here reads a clock or the network.</summary>
    public required CadesTimestampFunction Timestamp { get; init; }

    /// <summary>Hash of the time-stamp message imprint and of the digests in the new manifest (default SHA-256).</summary>
    public HashAlgorithmName Hash { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>
    /// What to collect so that every CAdES signature and every time-stamp token not yet covered carries the full validation data before the new manifest digests it
    /// (EN 319 162-1 §A.7 points 1 and 2). Null leaves the files as they are, which is right when the caller already did that.
    /// </summary>
    public CadesValidationData? ValidationData { get; init; }
}

/// <summary>
/// The long-term chain of an ASiC container (EN 319 162-1 §A.7, §4.3.4, §4.4.5): an <c>ASiCArchiveManifest</c> digests the signature and time-stamp files and data
/// objects that need long-term protection, and a time-stamp token applied to the manifest proves they existed at its time. Adding another one renews the protection
/// before the algorithms or the authority's certificate weaken: it digests everything the earlier one did, the earlier manifest (marked <c>Rootfile</c>) and the token
/// that applies to it.
/// </summary>
public static class AsicArchive
{
    /// <summary>The name of the newest ASiCArchiveManifest (§A.7 point 1 a).</summary>
    public const string CurrentName = "META-INF/ASiCArchiveManifest.xml";

    /// <summary>
    /// Adds an ASiCArchiveManifest and its time-stamp token to a container: the first one, or the next one when the container already has a chain (renewal, §A.7 point 2).
    /// Existing entries are kept as they are, except that the last manifest is renamed to <c>META-INF/ASiCArchiveManifestNNN.xml</c>, and that CAdES signatures and
    /// tokens no earlier manifest digests get their validation data when <see cref="AsicArchiveOptions.ValidationData"/> is given. The new manifest is
    /// <c>META-INF/ASiCArchiveManifest.xml</c> and its token <c>META-INF/timestampNNN.tst</c>.
    /// </summary>
    /// <param name="container">The container (ASiC-S with a time-stamp token, or ASiC-E).</param>
    /// <param name="options">The time-stamp function and what to collect.</param>
    /// <param name="cancellationToken">Cancels the calls to the time-stamp function and the sources.</param>
    /// <returns>The new container.</returns>
    /// <exception cref="ArgumentException">The container has no signature or time-stamp file, an earlier chain is damaged (it is never renewed over a broken chain), or a
    /// file is no longer what a manifest or signature digested.</exception>
    /// <exception cref="CadesException">A time-stamp is refused or a chain for the validation data cannot be built.</exception>
    public static async ValueTask<AsicContainer> AddAsync(AsicContainer container, AsicArchiveOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(options);
        if (!container.EvidenceFiles.Any())
        {
            throw new ArgumentException("The container holds no signature or time-stamp file to protect.", nameof(container));
        }

        var scratch = new List<AsicFinding>();
        ArchiveChain? chain = ArchiveChain.Read(container, AsicLimits.Default.MaxMetadataBytes, scratch);
        if (scratch.Any(static f => f.Fatal))
        {
            throw new ArgumentException("The container's ASiCArchiveManifest chain is damaged: " + scratch.First(static f => f.Fatal).Message, nameof(container));
        }

        if (AsicUnchanged.Problem(container, AsicEvidenceKind.CadesSignature, AsicEvidenceKind.TimeStampToken, AsicEvidenceKind.XadesSignatures) is { } changed)
        {
            throw new ArgumentException(changed, nameof(container));
        }

        // Files an earlier manifest digests must stay byte for byte, or that manifest stops matching.
        HashSet<string> frozen = chain is null ? [] : [.. chain.Steps.SelectMany(static s => s.Manifest.DataObjects.Select(static d => d.Name))];
        AsicContainer current = container;

        if (options.ValidationData is { } vd)
        {
            current = await Complete(current, options, vd, frozen, cancellationToken).ConfigureAwait(false);
        }

        // §A.7 point 2 a: the last manifest gives up its name.
        string? previous = null;
        if (current.Find(CurrentName) is { } last)
        {
            previous = Free(current, "META-INF/ASiCArchiveManifest", ".xml");
            var renamed = new List<AsicEntry>();
            foreach (AsicEntry e in current.Entries)
            {
                renamed.Add(ReferenceEquals(e, last) ? new AsicEntry(previous, last.Content) : e);
            }

            current = new AsicContainer(renamed);
        }

        string tokenName = Free(current, "META-INF/timestamp", ".tst");
        List<AsicEntry> covered = [];
        foreach (AsicEntry e in current.Entries)
        {
            // Everything the container holds apart from the media type and directories: data, signatures, tokens, manifests and the earlier archive manifests (§A.7 point 2 b iii).
            if (e.IsDirectory || e.Name == "mimetype")
            {
                continue;
            }

            covered.Add(e);
        }

        byte[] manifest = AsicManifest.Build(tokenName, "application/vnd.etsi.timestamp-token", covered, previous, options.Hash);
        byte[] imprint = AdesDigest.Hash(options.Hash, manifest);
        SignedData token = await CadesAugmenter.RequestTokenAsync(imprint, options.Hash, new CadesAugmentOptions { Timestamp = options.Timestamp, TimestampHash = options.Hash }, cancellationToken).ConfigureAwait(false);
        return current.With(new AsicEntry(CurrentName, manifest)).With(new AsicEntry(tokenName, token.Encoded));
    }

    private static string Free(AsicContainer c, string stem, string extension)
    {
        for (int i = 1; ; i++)
        {
            string name = stem + i.ToString("000", System.Globalization.CultureInfo.InvariantCulture) + extension;
            if (c.Find(name) is null)
            {
                return name;
            }
        }
    }

    // §A.7 points 1 and 2: signatures and tokens carry the data their validation needs before the manifest digests them.
    private static async ValueTask<AsicContainer> Complete(AsicContainer container, AsicArchiveOptions options, CadesValidationData vd, HashSet<string> frozen, CancellationToken ct)
    {
        AsicContainer result = container;
        foreach ((AsicEntry file, AsicEvidenceKind kind) in container.EvidenceFiles.ToList())
        {
            ct.ThrowIfCancellationRequested();
            if (frozen.Contains(file.Name))
            {
                continue;
            }

            if (kind == AsicEvidenceKind.CadesSignature)
            {
                ReadOnlyMemory<byte>? signed = AsicVerifier.SignedBytesOf(container, file.Name);
                if (signed is null)
                {
                    throw new CadesException(CadesError.MissingContent, $"The data {file.Name} signs cannot be found in the container.");
                }

                byte[] augmented = await CadesAugmenter.AugmentAsync(file.Content, new CadesAugmentOptions
                {
                    Level = CadesLevel.LongTerm,
                    Timestamp = options.Timestamp,
                    TimestampHash = options.Hash,
                    ValidationData = vd,
                    DetachedContent = signed.Value,
                    DetachedContentSupplied = true,
                }, ct).ConfigureAwait(false);
                result = result.With(new AsicEntry(file.Name, augmented));
            }
            else if (kind == AsicEvidenceKind.TimeStampToken && SignedData.TryParse(file.Content, out SignedData? token, null, allowTrailingZeros: true) && token is not null)
            {
                SignedData completed = await CadesAugmenter.CompleteTokenAsync(token, vd, ct).ConfigureAwait(false);
                if (!ReferenceEquals(completed, token))
                {
                    result = result.With(new AsicEntry(file.Name, completed.Encoded));
                }
            }
        }

        return result;
    }
}

/// <summary>One ASiCArchiveManifest with the token applied to it.</summary>
internal sealed record ArchiveStep(AsicEntry ManifestEntry, AsicManifest Manifest, AsicEntry Token);

/// <summary>The chain of archive manifests in a container, oldest first, with the structure rules of §A.7 checked.</summary>
internal sealed class ArchiveChain
{
    private const string Asic = "ETSI EN 319 162-1";
    private const int MaxSteps = 256;

    private ArchiveChain(List<ArchiveStep> steps) => Steps = steps;

    internal IReadOnlyList<ArchiveStep> Steps { get; }

    internal HashSet<string> TokenNames => [.. Steps.Select(static s => s.Token.Name)];

    /// <summary>Reads the chain. Returns null when the container has no ASiCArchiveManifest. Problems go to <paramref name="findings"/>, fatal ones when the chain cannot be trusted.</summary>
    internal static ArchiveChain? Read(AsicContainer container, int maxMetadataBytes, List<AsicFinding> findings)
    {
        List<AsicEntry> all = [.. container.Entries.Where(static e => !e.IsDirectory && AsicNames.IsArchiveManifest(e.Name) && e.Name.IndexOf('/', "META-INF/".Length) < 0)];
        if (all.Count == 0)
        {
            return null;
        }

        AsicEntry? current = container.Find(AsicArchive.CurrentName);
        if (current is null)
        {
            findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, all[0].Name, "The container has ASiCArchiveManifest files but none named META-INF/ASiCArchiveManifest.xml, which is always the last one added.", Asic + " §A.7 NOTE"));
            return null;
        }

        var newestFirst = new List<ArchiveStep>();
        var visited = new HashSet<string>(StringComparer.Ordinal);
        while (current is not null)
        {
            if (!visited.Add(current.Name) || newestFirst.Count >= MaxSteps)
            {
                findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, current.Name, "The chain of ASiCArchiveManifest files loops or is longer than the limit.", Asic + " §A.7 point 2 b iv"));
                return null;
            }

            string? error = null;
            if (current.Content.Length > maxMetadataBytes || !AsicManifest.TryParse(current.Content.Span, out AsicManifest? parsed, out error) || parsed is null)
            {
                findings.Add(new AsicFinding(AsicIssue.BadArchiveManifest, current.Name, "The archive manifest cannot be used: " + (error ?? "it is too large") + ".", Asic + " §A.7"));
                return null;
            }

            AsicEntry? token = container.Find(parsed.SignatureFile);
            if (token is null || token.IsDirectory || AsicNames.EvidenceKind(token.Name) != AsicEvidenceKind.TimeStampToken)
            {
                findings.Add(new AsicFinding(AsicIssue.BadArchiveManifest, current.Name, $"The archive manifest's SigReference {parsed.SignatureFile} is not a time-stamp token file of the container (evidence records are not supported).", Asic + " §A.7 point 1 c"));
                return null;
            }

            newestFirst.Add(new ArchiveStep(current, parsed, token));
            string? previous = null;
            foreach (AsicDataObjectReference r in parsed.DataObjects.Where(static r => r.Rootfile))
            {
                if (previous is not null)
                {
                    findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, current.Name, "The archive manifest marks more than one earlier manifest as Rootfile.", Asic + " §A.7 point 2 b iv"));
                    return null;
                }

                previous = r.Name;
            }

            if (previous is null)
            {
                break;
            }

            current = container.Find(previous);
            if (current is null || !AsicNames.IsArchiveManifest(current.Name))
            {
                findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, previous, $"The Rootfile {previous} is not an ASiCArchiveManifest of the container.", Asic + " §A.7 point 2 b iv"));
                return null;
            }
        }

        newestFirst.Reverse();
        var steps = newestFirst;
        foreach (AsicEntry stray in all.Where(a => !visited.Contains(a.Name)))
        {
            findings.Add(new AsicFinding(AsicIssue.UnsupportedEvidence, stray.Name, "This ASiCArchiveManifest is not on the chain that ends at META-INF/ASiCArchiveManifest.xml, so it protects nothing.", Asic + " §A.7", Fatal: false));
        }

        // Every digest must match the entry as stored (§A.7 point 2 b iii asks for the whole earlier chain too).
        bool ok = true;
        for (int i = 0; i < steps.Count; i++)
        {
            ArchiveStep s = steps[i];
            foreach (AsicDataObjectReference r in s.Manifest.DataObjects)
            {
                AsicEntry? target = container.Find(r.Name);
                if (target is null || target.IsDirectory)
                {
                    findings.Add(new AsicFinding(AsicIssue.ManifestReferenceMissing, r.Name, $"The archive manifest {s.ManifestEntry.Name} names {r.Name}, which is not in the container.", Asic + " §A.7"));
                    ok = false;
                }
                else if (!AsicZip.TryDigest(r.DigestMethod, target.Content.Span, out byte[] actual))
                {
                    findings.Add(new AsicFinding(AsicIssue.BadArchiveManifest, r.Name, "The digest method " + r.DigestMethod + " is not supported.", Asic + " §A.4.2"));
                    ok = false;
                }
                else if (!CryptographicOperations.FixedTimeEquals(actual, r.Digest.Span))
                {
                    findings.Add(new AsicFinding(AsicIssue.DigestMismatch, r.Name, $"{r.Name} differs from what the archive manifest {s.ManifestEntry.Name} digested.", Asic + " §A.7"));
                    ok = false;
                }
            }

            if (i == 0)
            {
                continue;
            }

            // §A.7 point 2 b iii and iv: a newer manifest digests everything the older one did, the older manifest itself and the token applied to it.
            ArchiveStep older = steps[i - 1];
            HashSet<string> names = [.. s.Manifest.DataObjects.Select(static d => d.Name)];
            IEnumerable<string> required = older.Manifest.DataObjects.Select(static d => d.Name).Append(older.ManifestEntry.Name).Append(older.Token.Name);
            string? missing = required.FirstOrDefault(n => !names.Contains(n));
            if (missing is not null)
            {
                findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, s.ManifestEntry.Name, $"The archive manifest does not digest {missing}, which the earlier manifest or its token needs protected.", Asic + " §A.7 point 2 b iii"));
                ok = false;
            }
        }

        return ok ? new ArchiveChain(steps) : null;
    }

    /// <summary>The certificates and revocation values a token carries in its SignedData (§A.7 point 2 asks every token but the newest to carry them).</summary>
    internal static (List<Certificate> Certificates, RevocationData Revocation) EmbeddedValidationData(ReadOnlyMemory<byte> token)
    {
        if (!SignedData.TryParse(token, out SignedData? cms, null, allowTrailingZeros: true) || cms is null || cms.Signers.Count == 0)
        {
            return ([], new RevocationData());
        }

        var crls = new List<CertificateRevocationList>();
        var ocsp = new List<OcspBasicResponse>();
        CadesAttributes.ReadRevocation(cms, cms.Signers[0], crls, ocsp);
        return ([.. cms.Certificates], new RevocationData { Crls = crls, OcspResponses = ocsp });
    }

    /// <summary>The archive time-stamps, oldest first, that digest <paramref name="file"/>, as validation evidence: each proves the file and the validation data it carries existed at the token's time, and covers the tokens before it.</summary>
    internal List<TimeStampEvidence> EvidenceFor(string file)
    {
        var list = new List<TimeStampEvidence>();
        for (int i = 0; i < Steps.Count; i++)
        {
            ArchiveStep s = Steps[i];
            if (!s.Manifest.DataObjects.Any(d => d.Name == file))
            {
                continue;
            }

            ReadOnlyMemory<byte> manifestBytes = s.ManifestEntry.Content;
            list.Add(new TimeStampEvidence
            {
                Name = s.Token.Name,
                Kind = TimeStampKind.Archive,
                Token = s.Token.Content,
                ComputeImprint = alg => AdesDigest.Hash(alg, manifestBytes.Span),
                CoversSignature = true,
                CoversValidationData = true,
                CoversPreviousTimeStamps = i > 0,
            });
        }

        return list;
    }
}
