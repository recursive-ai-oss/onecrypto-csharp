using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Turns the XAdES signatures of one <c>META-INF/signatures*.xml</c> file into the format-neutral view. The XAdES package supplies it; the container passes its
/// entries as received so every reference is digested over the original octets.
/// </summary>
/// <param name="container">The container.</param>
/// <param name="signatureFile">The signatures file.</param>
/// <param name="cancellationToken">Cancels the call.</param>
/// <returns>One view per signature in the file.</returns>
public delegate ValueTask<IReadOnlyList<SignatureValidationInput>> AsicXadesReader(AsicContainer container, AsicEntry signatureFile, CancellationToken cancellationToken);

/// <summary>Choices for <see cref="AsicVerifier"/>.</summary>
public sealed class AsicVerifyOptions
{
    /// <summary>Trust anchors the signers' and time-stamp authorities' paths must end in.</summary>
    public IReadOnlyList<TrustAnchor> TrustAnchors { get; init; } = [];

    /// <summary>Untrusted intermediates to build paths with.</summary>
    public IReadOnlyList<Certificate> Intermediates { get; init; } = [];

    /// <summary>CRLs and OCSP responses to use besides those the signatures carry.</summary>
    public RevocationData? Revocation { get; init; }

    /// <summary>The instant to validate at when no time-stamp proves an earlier one. Required: nothing here reads a clock.</summary>
    public required DateTimeOffset ReferenceTime { get; init; }

    /// <summary>The algorithm policy (default <see cref="RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard"/>).</summary>
    public RecursiveAI.OneCrypto.Policy.CryptoPolicy Policy { get; init; } = RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard;

    /// <summary>Ask for revocation data for every certificate (default true); missing data then makes the verdict Indeterminate.</summary>
    public bool RequireRevocation { get; init; } = true;

    /// <summary>Limits for reading the container (default <see cref="AsicLimits.Default"/>).</summary>
    public AsicLimits Limits { get; init; } = AsicLimits.Default;

    /// <summary>Accept data files that no signature, time-stamp or manifest covers (default false: they are reported and the verdict is Indeterminate).</summary>
    public bool AllowUncoveredDataObjects { get; init; }

    /// <summary>The adapter that turns a <c>signatures*.xml</c> file into validation views. Null uses <see cref="AsicXades.ReadAsync"/>, which resolves references against the container's own entries.</summary>
    public AsicXadesReader? XadesReader { get; init; }
}

/// <summary>The result for one signature or time-stamp file of a container.</summary>
public sealed class AsicSignatureReport
{
    internal AsicSignatureReport(string file, AsicEvidenceKind kind, string? manifest, IReadOnlyList<string> covered, CadesReport? cades, CadesTimeStampReport? timeStamp,
        IReadOnlyList<AsicFinding> findings, CadesVerdict verdict, IReadOnlyList<SignatureValidationInput> inputs, IReadOnlyList<SignatureValidationResult>? validations = null)
    {
        File = file;
        Kind = kind;
        Manifest = manifest;
        CoveredDataObjects = covered;
        Cades = cades;
        TimeStamp = timeStamp;
        Findings = findings;
        Verdict = verdict;
        Inputs = inputs;
        Validations = validations ?? [];
    }

    /// <summary>The signature or time-stamp file.</summary>
    public string File { get; }

    /// <summary>What it holds.</summary>
    public AsicEvidenceKind Kind { get; }

    /// <summary>The ASiCManifest that names it, or null for ASiC-S.</summary>
    public string? Manifest { get; }

    /// <summary>The data files it covers.</summary>
    public IReadOnlyList<string> CoveredDataObjects { get; }

    /// <summary>The CAdES result, for a signature file.</summary>
    public CadesReport? Cades { get; }

    /// <summary>The result for a time-stamp token file.</summary>
    public CadesTimeStampReport? TimeStamp { get; }

    /// <summary>What the container structure says about this signature (manifest digests, missing files).</summary>
    public IReadOnlyList<AsicFinding> Findings { get; }

    /// <summary>The verdict, combining the structure and the signature checks.</summary>
    public CadesVerdict Verdict { get; }

    /// <summary>The format-neutral views, one per signature, for the validation process.</summary>
    public IReadOnlyList<SignatureValidationInput> Inputs { get; }

    /// <summary>For a file of XAdES signatures, the validation process's result per signature, in file order; empty for the other kinds (CAdES results are in <see cref="Cades"/>).</summary>
    public IReadOnlyList<SignatureValidationResult> Validations { get; }

    internal AsicSignatureReport AddArchiveTimeStamps(IReadOnlyList<TimeStampEvidence> stamps) => new(File, Kind, Manifest, CoveredDataObjects, Cades, TimeStamp, Findings, Verdict,
        [.. Inputs.Select(i => AsicVerifier.WithFindings(i, [], stamps, stamps.Select(static t => t.Token).ToList()))], Validations);

    internal AsicSignatureReport AddInputFindings(List<AsicFinding> extra) => new(File, Kind, Manifest, CoveredDataObjects, Cades, TimeStamp, Findings, Verdict,
        [.. Inputs.Select(i => AsicVerifier.WithFindings(i, extra))], Validations);
}

/// <summary>The result of verifying a container.</summary>
public sealed class AsicReport
{
    internal AsicReport(AsicKind kind, IReadOnlyList<AsicFinding> findings, IReadOnlyList<AsicSignatureReport> signatures, IReadOnlyList<string> uncovered, CadesVerdict verdict,
        IReadOnlyList<AsicArchiveTimeStampReport>? archive = null)
    {
        ArchiveTimeStamps = archive ?? [];
        Kind = kind;
        Findings = findings;
        Signatures = signatures;
        UncoveredDataObjects = uncovered;
        Verdict = verdict;
    }

    /// <summary>The container type the structure shows.</summary>
    public AsicKind Kind { get; }

    /// <summary>Container-level findings (mimetype, structure, uncovered data).</summary>
    public IReadOnlyList<AsicFinding> Findings { get; }

    /// <summary>One report per signature or time-stamp file.</summary>
    public IReadOnlyList<AsicSignatureReport> Signatures { get; }

    /// <summary>Data files outside META-INF that nothing covers.</summary>
    public IReadOnlyList<string> UncoveredDataObjects { get; }

    /// <summary>The archive time-stamps of the container's ASiCArchiveManifest chain, oldest first (EN 319 162-1 §A.7); empty when there is none.</summary>
    public IReadOnlyList<AsicArchiveTimeStampReport> ArchiveTimeStamps { get; }

    /// <summary>The weakest of the signature verdicts, or Invalid when a fatal finding or no signature exists; Indeterminate when data files are uncovered.</summary>
    public CadesVerdict Verdict { get; }
}

/// <summary>
/// Verifies ASiC containers (ETSI EN 319 162-1). Every data object is digested over its stored octets and compared with the manifest (§4.4.4.2 d), every signature file
/// is checked by <see cref="CadesVerifier"/> against the file or manifest it covers, and every data file no signature covers is reported. A tampered file, a missing
/// signature, an extra unsigned file, a wrong media type and a zip bomb each give a typed <see cref="AsicIssue"/>, never a bare false.
/// </summary>
public static class AsicVerifier
{
    private const string Asic = "ETSI EN 319 162-1";

    /// <summary>Reads and verifies a container.</summary>
    /// <param name="zip">The ZIP octets.</param>
    /// <param name="options">Anchors, the reference time and limits.</param>
    /// <param name="cancellationToken">Cancels the XAdES adapter.</param>
    /// <returns>A report; a container that cannot be read gives an Invalid report with the reason as a finding.</returns>
    public static async ValueTask<AsicReport> VerifyAsync(ReadOnlyMemory<byte> zip, AsicVerifyOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!AsicContainer.TryRead(zip, options.Limits, out AsicContainer? container, out AsicFinding? failure) || container is null)
        {
            return new AsicReport(AsicKind.Simple, [failure!], [], [], CadesVerdict.Invalid);
        }

        return await VerifyAsync(container, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Synchronous twin of <see cref="VerifyAsync(ReadOnlyMemory{byte}, AsicVerifyOptions, CancellationToken)"/>.</summary>
    /// <param name="zip">The ZIP octets.</param>
    /// <param name="options">Anchors, the reference time and limits.</param>
    public static AsicReport Verify(ReadOnlyMemory<byte> zip, AsicVerifyOptions options) => VerifyAsync(zip, options).AsTask().GetAwaiter().GetResult();

    /// <summary>Verifies a container already read.</summary>
    /// <param name="container">The container.</param>
    /// <param name="options">Anchors, the reference time and limits.</param>
    /// <param name="cancellationToken">Cancels the XAdES adapter.</param>
    public static async ValueTask<AsicReport> VerifyAsync(AsicContainer container, AsicVerifyOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(options);
        var findings = new List<AsicFinding>(container.ReadFindings);
        var signatures = new List<AsicSignatureReport>();
        var covered = new HashSet<string>(StringComparer.Ordinal);
        AsicKind kind = container.Kind;
        CheckMimeType(container, kind, findings);

        // The archive time-stamp tokens belong to the ASiCArchiveManifest chain (§A.7), not to the signatures a manifest names.
        ArchiveChain? chain = ArchiveChain.Read(container, options.Limits.MaxMetadataBytes, findings);
        List<AsicArchiveTimeStampReport> archiveReports = [];
        bool archiveUnsettled = false;
        if (chain is not null)
        {
            archiveUnsettled = CheckArchiveTimeStamps(chain, options, findings, archiveReports);
        }

        HashSet<string> archiveTokens = chain?.TokenNames ?? [];
        List<(AsicEntry Entry, AsicEvidenceKind Kind)> evidence = [.. container.EvidenceFiles.Where(e => !archiveTokens.Contains(e.Entry.Name))];
        if (kind == AsicKind.Simple)
        {
            await VerifySimple(container, evidence, options, findings, signatures, covered, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await VerifyExtended(container, evidence, options, findings, signatures, covered, cancellationToken).ConfigureAwait(false);
        }

        CheckManifestDigests(container, options, findings);

        List<string> uncovered = [.. container.DataFiles.Select(static e => e.Name).Where(n => !covered.Contains(n))];
        foreach (string u in uncovered)
        {
            findings.Add(new AsicFinding(AsicIssue.UncoveredDataObject, u, $"The data file {u} is covered by no signature, time-stamp or manifest.", Asic + " §4.4.2", Fatal: false));
        }

        // The views go to the validation process with what the container says about them, uncovered files included.
        List<AsicFinding> uncoveredFindings = [.. findings.Where(static f => f.Issue == AsicIssue.UncoveredDataObject)];
        if (uncoveredFindings.Count > 0)
        {
            for (int i = 0; i < signatures.Count; i++)
            {
                signatures[i] = signatures[i].AddInputFindings(uncoveredFindings);
            }
        }

        // A signature an archive manifest digests gets the archive time-stamps as evidence (§A.7, EN 319 102-1 §5.6.3), so it is judged by the process at the proven time.
        var archived = new HashSet<int>();
        if (chain is not null)
        {
            for (int i = 0; i < signatures.Count; i++)
            {
                if (signatures[i].Kind is not (AsicEvidenceKind.CadesSignature or AsicEvidenceKind.XadesSignatures) || signatures[i].Inputs.Count == 0)
                {
                    continue;
                }

                List<TimeStampEvidence> stamps = chain.EvidenceFor(signatures[i].File);
                if (stamps.Count > 0)
                {
                    signatures[i] = signatures[i].AddArchiveTimeStamps(stamps);
                    archived.Add(i);
                }
            }
        }

        // XAdES signatures are judged by the validation process on views that already carry the container's findings.
        for (int i = 0; i < signatures.Count; i++)
        {
            // A CAdES signature whose manifest or data objects do not hold (a changed data file, a missing signature file) is judged by the process too, on views that carry
            // those findings: the signature itself still verifies over the manifest, but the process must not report it passed for data it no longer covers (EN 319 102-1 §5.2.4).
            bool brokenStructure = signatures[i].Kind == AsicEvidenceKind.CadesSignature && signatures[i].Findings.Any(static f => f.Fatal);
            if ((signatures[i].Kind == AsicEvidenceKind.XadesSignatures || archived.Contains(i) || brokenStructure) && signatures[i].Inputs.Count > 0)
            {
                signatures[i] = ValidateXades(signatures[i], options);
            }
        }

        if (signatures.Count == 0)
        {
            findings.Add(new AsicFinding(AsicIssue.NoSignatureFile, string.Empty, "The container holds no signature or time-stamp file.", Asic + " §4.3.3.2"));
        }

        CadesVerdict verdict = signatures.Count == 0 ? CadesVerdict.Invalid : signatures.Max(static s => s.Verdict);
        if (findings.Any(static f => f.Fatal))
        {
            verdict = CadesVerdict.Invalid;
        }
        else if (uncovered.Count > 0 && !options.AllowUncoveredDataObjects && verdict == CadesVerdict.Valid)
        {
            verdict = CadesVerdict.Indeterminate;
        }

        if (archiveUnsettled && verdict == CadesVerdict.Valid)
        {
            verdict = CadesVerdict.Indeterminate;
        }

        return new AsicReport(kind, findings, signatures, uncovered, verdict, archiveReports);
    }

    /// <summary>
    /// Verifies every archive time-stamp of the chain (EN 319 162-1 §A.7): the imprint is over the manifest as stored, the authority is judged at the token's own time,
    /// and a newer token is not older than the one before. Returns true when a token is good but its authority's trust or revocation is unsettled.
    /// </summary>
    private static DateTimeOffset? ArchiveGenTime(ArchiveStep step) =>
        SignedData.TryParse(step.Token.Content, out SignedData? cms, null, allowTrailingZeros: true) && cms is not null && cms.HasEncapsulatedContent
        && TstInfo.TryParse(cms.EncapsulatedContent, out TstInfo? info) && info is not null ? info.GenTime : null;

    private static bool CheckArchiveTimeStamps(ArchiveChain chain, AsicVerifyOptions options, List<AsicFinding> findings, List<AsicArchiveTimeStampReport> reports)
    {
        bool unsettled = false;
        DateTimeOffset? last = null;
        for (int i = 0; i < chain.Steps.Count; i++)
        {
            ArchiveStep step = chain.Steps[i];
            ReadOnlyMemory<byte> manifest = step.ManifestEntry.Content;
            var evidence = new TimeStampEvidence
            {
                Name = step.Token.Name,
                Kind = TimeStampKind.Archive,
                Token = step.Token.Content,
                ComputeImprint = alg => AdesDigest.Hash(alg, manifest.Span),
            };
            // §A.7 point 2: the token carries the data to validate it; it is used besides what the caller supplies.
            (List<Certificate> embeddedCerts, RevocationData embedded) = ArchiveChain.EmbeddedValidationData(step.Token.Content);
            RevocationData revocation = options.Revocation is null ? embedded : new RevocationData { Crls = [.. options.Revocation.Crls, .. embedded.Crls], OcspResponses = [.. options.Revocation.OcspResponses, .. embedded.OcspResponses] };
            // Revocation data is judged fresh at the time it is proven to exist: what a later token carries, at that token's time; what the caller supplies, at the
            // validation time (EN 319 102-1 §5.6.2.1). Both are tried and the best answer stands.
            DateTimeOffset? nextTime = i + 1 < chain.Steps.Count ? ArchiveGenTime(chain.Steps[i + 1]) : null;
            CadesTimeStampReport ts = CadesVerifier.VerifyTimeStamp(evidence, [.. options.Intermediates, .. embeddedCerts], revocation, CadesOptions(options, manifest));
            foreach (DateTimeOffset? at in new DateTimeOffset?[] { nextTime, options.ReferenceTime })
            {
                if (ts.IsValid && !ts.Checks.Any(static c => c.Rule == "trust" && c.Status != CmsCheckStatus.Passed))
                {
                    break;
                }

                CadesTimeStampReport retry = CadesVerifier.VerifyTimeStamp(evidence, [.. options.Intermediates, .. embeddedCerts], revocation, CadesOptions(options, manifest), at);
                if (retry.IsValid && !retry.Checks.Any(static c => c.Rule == "trust" && c.Status != CmsCheckStatus.Passed))
                {
                    ts = retry;
                }
            }

            reports.Add(new AsicArchiveTimeStampReport(step.ManifestEntry.Name, step.Token.Name, ts.GenTime, [.. step.Manifest.DataObjects.Select(static d => d.Name)], ts));
            if (!ts.IsValid)
            {
                string why = ts.Checks.FirstOrDefault(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported)?.Reason ?? "the token does not verify";
                findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, step.Token.Name, $"The archive time-stamp {step.Token.Name} does not hold: {why}.", Asic + " §A.7 point 1 c"));
                continue;
            }

            if (ts.Checks.Any(static c => c.Rule == "trust" && c.Status != CmsCheckStatus.Passed))
            {
                unsettled = true;
            }

            if (last is { } before && ts.GenTime is { } now && now < before)
            {
                findings.Add(new AsicFinding(AsicIssue.ArchiveChainBroken, step.Token.Name, "An archive time-stamp is older than the one on the manifest before it.", Asic + " §A.7 point 2"));
            }

            last = ts.GenTime ?? last;
        }

        return unsettled;
    }

    /// <summary>
    /// The format-neutral views of every signature in a container, one per signature, with the container's findings (uncovered data files, manifest mismatches)
    /// attached to each as <see cref="SignatureValidationInput.FormatFindings"/>.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="cancellationToken">Cancels the XAdES adapter.</param>
    /// <param name="xades">The XAdES adapter, or null.</param>
    public static async ValueTask<IReadOnlyList<SignatureValidationInput>> ToValidationInputsAsync(AsicContainer container, AsicXadesReader? xades = null, CancellationToken cancellationToken = default)
    {
        AsicReport report = await VerifyAsync(container, new AsicVerifyOptions { ReferenceTime = DateTimeOffset.UnixEpoch, RequireRevocation = false, XadesReader = xades }, cancellationToken).ConfigureAwait(false);
        return [.. report.Signatures.SelectMany(static s => s.Inputs)];
    }

    /// <summary>The octets a signature file covers: the one data file of an ASiC-S container, or the manifest that names the file in an ASiC-E container.</summary>
    internal static ReadOnlyMemory<byte>? SignedBytesOf(AsicContainer container, string signatureFile)
    {
        if (container.Kind == AsicKind.Simple)
        {
            return container.DataFiles.FirstOrDefault()?.Content;
        }

        foreach (AsicEntry e in container.Entries.Where(static e => AsicNames.IsManifest(e.Name)))
        {
            if (AsicManifest.TryParse(e.Content.Span, out AsicManifest? m, out _) && m is not null && m.SignatureFile == signatureFile)
            {
                return e.Content;
            }
        }

        return null;
    }

    private static void CheckMimeType(AsicContainer container, AsicKind kind, List<AsicFinding> findings)
    {
        string? mime = container.MimeType;
        if (mime is null)
        {
            return;
        }

        bool extendedStructure = kind == AsicKind.Extended;
        bool hasCades = container.EvidenceFiles.Any(static e => e.Kind is AsicEvidenceKind.CadesSignature or AsicEvidenceKind.TimeStampToken);

        // §4.4.4.1: an ASiC-E with CAdES carries exactly the ASiC-E media type. §4.3.3.1: an ASiC-S carries the ASiC-S type or the signed file's own type, never the ASiC-E one.
        if (extendedStructure && hasCades && container.Entries.Any(static e => AsicNames.IsManifest(e.Name)) && mime != AsicContainer.ExtendedMimeType)
        {
            findings.Add(new AsicFinding(AsicIssue.WrongMimeType, "mimetype", $"An ASiC-E container with CAdES has the media type {AsicContainer.ExtendedMimeType}, not {Printable(mime)}.", Asic + " §4.4.4.1"));
        }
        else if (!extendedStructure && mime == AsicContainer.ExtendedMimeType)
        {
            findings.Add(new AsicFinding(AsicIssue.WrongMimeType, "mimetype", "The container is shaped like ASiC-S (one data file) but its media type says ASiC-E.", Asic + " §4.3.3.1"));
        }
    }

    private static string Printable(string s) => new(s.Select(static c => c < 0x20 || c == 0x7F ? '?' : c).Take(80).ToArray());

    // ---- ASiC-S -------------------------------------------------------------------------------------------------------------

    private static async ValueTask VerifySimple(AsicContainer container, List<(AsicEntry Entry, AsicEvidenceKind Kind)> evidence, AsicVerifyOptions options, List<AsicFinding> findings,
        List<AsicSignatureReport> signatures, HashSet<string> covered, CancellationToken ct)
    {
        AsicEntry[] data = [.. container.DataFiles];
        if (data.Length != 1 || data[0].Name.Contains('/'))
        {
            findings.Add(new AsicFinding(AsicIssue.SimpleStructure, string.Empty, "An ASiC-S container has exactly one data file, at the root, besides mimetype and META-INF.", Asic + " §4.3.3.2 point 2"));
            return;
        }

        var evidenceFiles = evidence.Where(static e => e.Kind != AsicEvidenceKind.EvidenceRecord || true).ToList();
        if (evidenceFiles.Count > 1)
        {
            findings.Add(new AsicFinding(AsicIssue.SimpleStructure, string.Empty, "META-INF of an ASiC-S container holds only one of timestamp.tst, signature.p7s and signatures.xml.", Asic + " §4.3.3.2 point 4"));
        }

        foreach ((AsicEntry file, AsicEvidenceKind kind) in evidenceFiles)
        {
            if (kind == AsicEvidenceKind.XadesSignatures)
            {
                signatures.Add(await Xades(container, file, options, covered, ct).ConfigureAwait(false));
                continue;
            }

            covered.Add(data[0].Name);
            signatures.Add(await Evidence(container, file, kind, null, data[0].Content, [data[0].Name], [], options, ct).ConfigureAwait(false));
        }
    }

    // ---- ASiC-E -------------------------------------------------------------------------------------------------------------

    // A manifest's digests are what bind the files to the signature over the manifest, so the policy judges them like any digest of signed content.
    private static void CheckManifestDigests(AsicContainer container, AsicVerifyOptions options, List<AsicFinding> findings)
    {
        foreach (AsicEntry entry in container.Entries.Where(e => e.IsMetadata && e.Content.Length <= options.Limits.MaxMetadataBytes && e.Name.Contains("Manifest", StringComparison.Ordinal)))
        {
            if (!AsicManifest.TryParse(entry.Content.Span, out AsicManifest? manifest, out _) || manifest is null)
            {
                continue;
            }

            foreach (string uri in manifest.DataObjects.Select(static r => r.DigestMethod).Distinct(StringComparer.Ordinal))
            {
                if (AsicZip.AlgorithmFor(uri) is { } hash
                    && options.Policy.CheckHash(hash, CryptoUse.SignatureHash, options.ReferenceTime) is { Verdict: not PolicyVerdict.Accepted } decision)
                {
                    findings.Add(new AsicFinding(AsicIssue.BadManifest, entry.Name, $"The manifest {entry.Name} digests with {hash.Name}: {decision.Reason}", decision.Reference,
                        Fatal: decision.Verdict == PolicyVerdict.Rejected));
                }
            }
        }
    }

    private static async ValueTask VerifyExtended(AsicContainer container, List<(AsicEntry Entry, AsicEvidenceKind Kind)> evidence, AsicVerifyOptions options, List<AsicFinding> findings,
        List<AsicSignatureReport> signatures, HashSet<string> covered, CancellationToken ct)
    {
        var referenced = new HashSet<string>(StringComparer.Ordinal);
        foreach (AsicEntry manifestEntry in container.Entries.Where(static e => AsicNames.IsManifest(e.Name)))
        {
            var local = new List<AsicFinding>();
            string? error = null;
            AsicManifest? manifest = null;
            if (manifestEntry.Content.Length > options.Limits.MaxMetadataBytes || !AsicManifest.TryParse(manifestEntry.Content.Span, out manifest, out error) || manifest is null)
            {
                local.Add(new AsicFinding(AsicIssue.BadManifest, manifestEntry.Name, "The manifest cannot be used: " + (error ?? "it is too large") + ".", Asic + " §A.4"));
                findings.AddRange(local);
                continue;
            }

            referenced.Add(manifest.SignatureFile);
            var names = new List<string>();
            foreach (AsicDataObjectReference r in manifest.DataObjects)
            {
                AsicEntry? target = container.Find(r.Name);
                if (target is null || target.IsDirectory)
                {
                    local.Add(new AsicFinding(AsicIssue.ManifestReferenceMissing, r.Name, $"The manifest {manifestEntry.Name} names {r.Name}, which is not in the container.", Asic + " §A.6"));
                    continue;
                }

                if (!AsicZip.TryDigest(r.DigestMethod, target.Content.Span, out byte[] actual))
                {
                    local.Add(new AsicFinding(AsicIssue.BadManifest, r.Name, "The digest method " + r.DigestMethod + " is not supported.", Asic + " §A.4.2"));
                    continue;
                }

                if (!CryptographicOperations.FixedTimeEquals(actual, r.Digest.Span))
                {
                    local.Add(new AsicFinding(AsicIssue.DigestMismatch, r.Name, $"The data object {r.Name} differs from what the manifest {manifestEntry.Name} digested.", Asic + " §4.4.4.2 d"));
                    names.Add(r.Name);
                    continue;
                }

                names.Add(r.Name);
                covered.Add(r.Name);
            }

            AsicEntry? sigFile = container.Find(manifest.SignatureFile);
            if (sigFile is null)
            {
                local.Add(new AsicFinding(AsicIssue.SignatureFileMissing, manifest.SignatureFile, $"The manifest {manifestEntry.Name} names the signature file {manifest.SignatureFile}, which is not in the container.", Asic + " §A.4.1 point 1"));
                findings.AddRange(local);
                continue;
            }

            AsicEvidenceKind? kind = AsicNames.EvidenceKind(sigFile.Name);
            if (kind is null or AsicEvidenceKind.XadesSignatures)
            {
                local.Add(new AsicFinding(AsicIssue.UnsupportedEvidence, sigFile.Name, "The manifest names a file that is neither a *signature*.p7s, a *timestamp*.tst nor an evidence record.", Asic + " §4.4.4.2"));
                findings.AddRange(local);
                continue;
            }

            signatures.Add(await Evidence(container, sigFile, kind.Value, manifestEntry.Name, manifestEntry.Content, names, local, options, ct).ConfigureAwait(false));
        }

        foreach ((AsicEntry file, AsicEvidenceKind kind) in evidence)
        {
            if (kind == AsicEvidenceKind.XadesSignatures)
            {
                signatures.Add(await Xades(container, file, options, covered, ct).ConfigureAwait(false));
            }
            else if (!referenced.Contains(file.Name))
            {
                findings.Add(new AsicFinding(AsicIssue.UnsupportedEvidence, file.Name, "No manifest names this file, so it covers nothing.", Asic + " §4.4.4.2 point 3", Fatal: false));
            }
        }
    }

    private static AsicSignatureReport ValidateXades(AsicSignatureReport report, AsicVerifyOptions options)
    {
        var policy = new ValidationPolicy
        {
            Name = "ASiC verify options",
            TrustSource = new StaticTrustSource("verify options", options.TrustAnchors),
            Crypto = options.Policy,
            Revocation = options.RequireRevocation ? RevocationScope.AllCertificates : RevocationScope.None,
            ExtraCertificates = options.Intermediates,
            ExtraRevocation = options.Revocation,
        };
        var results = new List<SignatureValidationResult>();
        CadesVerdict verdict = CadesVerdict.Valid;
        foreach (SignatureValidationInput input in report.Inputs)
        {
            SignatureValidationResult r = SignatureValidator.Validate(input, policy, options.ReferenceTime);
            results.Add(r);
            CadesVerdict v = r.Indication switch
            {
                ValidationIndication.TotalPassed => CadesVerdict.Valid,
                ValidationIndication.TotalFailed => CadesVerdict.Invalid,
                _ => CadesVerdict.Indeterminate,
            };
            verdict = (CadesVerdict)Math.Max((int)verdict, (int)v);
        }

        if (report.Findings.Any(static f => f.Fatal))
        {
            verdict = CadesVerdict.Invalid;
        }

        return new AsicSignatureReport(report.File, report.Kind, report.Manifest, report.CoveredDataObjects, report.Cades, report.TimeStamp, report.Findings, verdict, report.Inputs, results);
    }

    private static async ValueTask<AsicSignatureReport> Xades(AsicContainer container, AsicEntry file, AsicVerifyOptions options, HashSet<string> covered, CancellationToken ct)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        IReadOnlyList<SignatureValidationInput> inputs = options.XadesReader is { } reader
            ? await reader(container, file, ct).ConfigureAwait(false)
            : AsicXades.Read(container, file, names);
        covered.UnionWith(names);
        var findings = new List<AsicFinding>();
        if (inputs.Count == 0)
        {
            findings.Add(new AsicFinding(AsicIssue.NoSignatureFile, file.Name, "The file holds no ds:Signature, so it signs nothing.", Asic + " §6.2.2"));
        }

        // EN 319 162-1, the table of ASiC-E with XAdES: META-INF/manifest.xml shall be present.
        if (container.Kind == AsicKind.Extended && container.Find("META-INF/manifest.xml") is null)
        {
            findings.Add(new AsicFinding(AsicIssue.ManifestXmlMissing, "META-INF/manifest.xml", "An ASiC-E container with XAdES signatures carries META-INF/manifest.xml; this one does not.", Asic + " §4.4.3.2 item 5b"));
        }
        return new AsicSignatureReport(file.Name, AsicEvidenceKind.XadesSignatures, null, [.. names], null, null, findings, findings.Count > 0 ? CadesVerdict.Invalid : CadesVerdict.Indeterminate, inputs);
    }

    // ---- one signature or time-stamp file -----------------------------------------------------------------------------------

    private static ValueTask<AsicSignatureReport> Evidence(AsicContainer container, AsicEntry file, AsicEvidenceKind kind, string? manifest, ReadOnlyMemory<byte> signed, IReadOnlyList<string> names,
        List<AsicFinding> structure, AsicVerifyOptions options, CancellationToken ct)
    {
        _ = ct;
        var findings = new List<AsicFinding>(structure);
        bool fatalStructure = findings.Any(static f => f.Fatal);
        if (kind == AsicEvidenceKind.CadesSignature)
        {
            CadesVerifyOptions v = CadesOptions(options, signed);
            CadesReport report = file.Content.Length > options.Limits.MaxMetadataBytes ? new CadesReport([]) : CadesVerifier.Verify(file.Content, v);
            IReadOnlyList<SignatureValidationInput> inputs = [];
            if (SignedData.TryParse(file.Content, out SignedData? cms, null, allowTrailingZeros: true) && cms is not null)
            {
                inputs = [.. CadesReader.ToValidationInputs(cms, signed).Select(i => WithFindings(i, findings))];
            }
            else
            {
                findings.Add(new AsicFinding(AsicIssue.BadManifest, file.Name, "The signature file is not a CMS SignedData message.", "ETSI EN 319 122-1 §4.4"));
                fatalStructure = true;
            }

            CadesVerdict verdict = fatalStructure ? CadesVerdict.Invalid : report.Verdict;
            return ValueTask.FromResult(new AsicSignatureReport(file.Name, kind, manifest, names, report, null, findings, verdict, inputs));
        }

        if (kind == AsicEvidenceKind.TimeStampToken)
        {
            var evidence = new TimeStampEvidence
            {
                Name = file.Name,
                Kind = TimeStampKind.Content,
                Token = file.Content,
                ComputeImprint = alg => AdesDigest.Hash(alg, signed.Span),
            };
            CadesTimeStampReport ts = CadesVerifier.VerifyTimeStamp(evidence, [.. options.Intermediates], options.Revocation ?? new RevocationData(), CadesOptions(options, signed));
            CadesVerdict verdict = fatalStructure || !ts.IsValid ? CadesVerdict.Invalid : ts.Checks.Any(static c => c.Rule == "trust" && c.Status != CmsCheckStatus.Passed) ? CadesVerdict.Indeterminate : CadesVerdict.Valid;
            return ValueTask.FromResult(new AsicSignatureReport(file.Name, kind, manifest, names, null, ts, findings, verdict, [TimeStampInput(file, signed, names, findings)]));
        }

        findings.Add(new AsicFinding(AsicIssue.UnsupportedEvidence, file.Name, "Evidence records are recognised but not validated.", Asic + " §4.3.3.2 point 4d", Fatal: false));
        return ValueTask.FromResult(new AsicSignatureReport(file.Name, kind, manifest, names, null, null, findings, CadesVerdict.Indeterminate, []));
    }

    private static CadesVerifyOptions CadesOptions(AsicVerifyOptions o, ReadOnlyMemory<byte> signed) => new()
    {
        TrustAnchors = o.TrustAnchors,
        Intermediates = o.Intermediates,
        Revocation = o.Revocation,
        ReferenceTime = o.ReferenceTime,
        Policy = o.Policy,
        RequireRevocation = o.RequireRevocation,
        DetachedContent = signed,
    };

    /// <summary>A time-stamp token over a file has no signature of its own; its view is a reference to the data and the token as the only time-stamp.</summary>
    private static SignatureValidationInput TimeStampInput(AsicEntry file, ReadOnlyMemory<byte> signed, IReadOnlyList<string> names, List<AsicFinding> findings) => new()
    {
        Format = SignatureFormat.Other,
        Id = file.Name,
        References =
        [
            new SignedDataReference
            {
                Name = names.Count == 1 ? names[0] : "manifest",
                DigestAlgorithm = HashAlgorithmName.SHA256,
                DeclaredDigest = SHA256.HashData(signed.Span),
                ComputedDigest = SHA256.HashData(signed.Span),
            },
        ],
        Signature = new SignatureCrypto { SignedBytes = signed, Algorithm = AlgorithmIdentifier.Create("1.2.840.113549.1.1.11"), Value = default },
        TimeStamps =
        [
            new TimeStampEvidence { Name = file.Name, Kind = TimeStampKind.Content, Token = file.Content, ComputeImprint = alg => AdesDigest.Hash(alg, signed.Span) },
        ],
        FormatFindings = [.. findings.Select(static f => new FormatFinding(f.Issue.ToString(), f.Message, f.Reference, f.Fatal))],
    };

    // The archive tokens' own certificates and revocation values join the pool the process draws on (EN 319 102-1 §5.1.4).
    private static ValidationMaterial WithTokenData(ValidationMaterial have, IReadOnlyList<ReadOnlyMemory<byte>> tokens)
    {
        var certs = new List<Certificate>(have.Certificates);
        var crls = new List<CertificateRevocationList>(have.Revocation?.Crls ?? []);
        var ocsp = new List<OcspBasicResponse>(have.Revocation?.OcspResponses ?? []);
        foreach (ReadOnlyMemory<byte> t in tokens)
        {
            (List<Certificate> c, RevocationData r) = ArchiveChain.EmbeddedValidationData(t);
            certs.AddRange(c);
            crls.AddRange(r.Crls);
            ocsp.AddRange(r.OcspResponses);
        }

        return new ValidationMaterial { Certificates = certs, Revocation = new RevocationData { Crls = crls, OcspResponses = ocsp } };
    }

    internal static SignatureValidationInput WithFindings(SignatureValidationInput i, List<AsicFinding> findings, IReadOnlyList<TimeStampEvidence>? more = null, IReadOnlyList<ReadOnlyMemory<byte>>? tokens = null) => new()
    {
        Format = i.Format,
        Id = i.Id,
        ClaimedLevel = i.ClaimedLevel,
        References = i.References,
        Signature = i.Signature,
        Signer = i.Signer,
        CandidateCertificates = i.CandidateCertificates,
        SigningCertificate = i.SigningCertificate,
        ClaimedSigningTime = i.ClaimedSigningTime,
        SignaturePolicy = i.SignaturePolicy,
        Attributes = i.Attributes,
        TimeStamps = more is null ? i.TimeStamps : [.. i.TimeStamps, .. more],
        ValidationData = tokens is null ? i.ValidationData : WithTokenData(i.ValidationData, tokens),
        ExternalProofs = i.ExternalProofs,
        CounterSignatures = i.CounterSignatures,
        FormatFindings = [.. i.FormatFindings, .. findings.Select(static f => new FormatFinding(f.Issue.ToString(), f.Message, f.Reference, f.Fatal))],
    };
}
