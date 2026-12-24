using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>The outcome of checking one CAdES signer.</summary>
public enum CadesVerdict
{
    /// <summary>Every check passed.</summary>
    Valid,

    /// <summary>No check failed, but something needed to decide is missing (revocation data, an untrusted anchor you did not supply, content).</summary>
    Indeterminate,

    /// <summary>A check failed: the signature, a digest, a certificate path, a time-stamp or an archive index does not hold.</summary>
    Invalid,
}

/// <summary>Choices for <see cref="CadesVerifier"/>.</summary>
public sealed class CadesVerifyOptions
{
    /// <summary>Trust anchors the signers' and time-stamp authorities' paths must end in.</summary>
    public IReadOnlyList<TrustAnchor> TrustAnchors { get; init; } = [];

    /// <summary>Untrusted intermediates to build paths with, besides those the signature carries.</summary>
    public IReadOnlyList<Certificate> Intermediates { get; init; } = [];

    /// <summary>CRLs and OCSP responses to use besides those the signature carries.</summary>
    public RevocationData? Revocation { get; init; }

    /// <summary>The instant to validate at when no time-stamp proves an earlier one. Required: nothing here reads a clock.</summary>
    public required DateTimeOffset ReferenceTime { get; init; }

    /// <summary>The algorithm policy (default <see cref="CryptoPolicy.Standard"/>).</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;

    /// <summary>
    /// The signed data of a detached signature. It is what gets checked: a message that carries content of its own has to carry the same, or no signer is valid. The
    /// default value means not supplied; anything else is the content, an empty array being an empty file.
    /// </summary>
    public ReadOnlyMemory<byte> DetachedContent { get; init; }

    // Set where the caller of this option knows that an empty value is an empty file.
    internal bool DetachedContentSupplied { get; init; }

    /// <summary>Ask for revocation data for every certificate of the signer's path (default true). Missing data then makes the verdict Indeterminate, never Valid.</summary>
    public bool RequireRevocation { get; init; } = true;
}

/// <summary>The result for one time-stamp token of a signer.</summary>
/// <param name="Name">The time-stamp's name in the signature view.</param>
/// <param name="Kind">Which time-stamp it is.</param>
/// <param name="GenTime">The time the authority states, or null when the token cannot be read.</param>
/// <param name="Checks">The checks on the response, imprint and the authority's signature and path.</param>
public sealed record CadesTimeStampReport(string Name, TimeStampKind Kind, DateTimeOffset? GenTime, IReadOnlyList<CmsCheck> Checks)
{
    /// <summary>True when no check failed.</summary>
    public bool IsValid => Checks.All(static c => c.Status is not (CmsCheckStatus.Failed or CmsCheckStatus.Unsupported));
}

/// <summary>The result for one signer of a CAdES message.</summary>
public sealed class CadesSignerReport
{
    internal CadesSignerReport(int index, CadesLevel level, CadesVerdict verdict, SignatureValidationResult validation, IReadOnlyList<CadesTimeStampReport> timeStamps,
        IReadOnlyList<CmsCheck> checks, IReadOnlyList<FormatFinding> findings, SignatureValidationInput input)
    {
        Index = index;
        Level = level;
        Verdict = verdict;
        Validation = validation;
        TimeStamps = timeStamps;
        Checks = checks;
        Findings = findings;
        Input = input;
    }

    /// <summary>The signer's position in the message.</summary>
    public int Index { get; }

    /// <summary>The baseline level the signature's structure reaches (what it claims).</summary>
    public CadesLevel Level { get; }

    /// <summary>The verdict.</summary>
    public CadesVerdict Verdict { get; }

    /// <summary>The EN 319 102-1 validation result for this signer: indication, sub-indication, building blocks, constraints and the certificate path.</summary>
    public SignatureValidationResult Validation { get; }

    /// <summary>One report per time-stamp token.</summary>
    public IReadOnlyList<CadesTimeStampReport> TimeStamps { get; }

    /// <summary>The checks made on the signature as a whole, each with the clause it comes from.</summary>
    public IReadOnlyList<CmsCheck> Checks { get; }

    /// <summary>What the format adapter found wrong before any cryptography.</summary>
    public IReadOnlyList<FormatFinding> Findings { get; }

    /// <summary>The format-neutral view this report was made from, for the validation process.</summary>
    public SignatureValidationInput Input { get; }
}

/// <summary>The result of verifying a CAdES message.</summary>
/// <param name="Signers">One report per signer.</param>
public sealed record CadesReport(IReadOnlyList<CadesSignerReport> Signers)
{
    /// <summary>The weakest signer verdict; Invalid for a message without signers.</summary>
    public CadesVerdict Verdict => Signers.Count == 0 ? CadesVerdict.Invalid : Signers.Max(static s => s.Verdict);
}

/// <summary>
/// Verifies CAdES signatures against the original bytes: the content digest, the signature over the signed attributes, the signer's certificate path
/// (at the time a valid signature time-stamp proves, else at the reference time), every time-stamp's imprint and authority, and the archive time-stamp's hash index.
/// Offline data only; nothing is fetched. A missing revocation answer is Indeterminate, never Valid.
/// </summary>
public static class CadesVerifier
{
    private const string Cades = "ETSI EN 319 122-1";

    /// <summary>Verifies every signer of <paramref name="cms"/>.</summary>
    /// <param name="cms">The message, as received.</param>
    /// <param name="options">Anchors, the reference time and the policy.</param>
    /// <returns>A report; bad input is reported, never thrown.</returns>
    public static CadesReport Verify(SignedData cms, CadesVerifyOptions options)
    {
        ArgumentNullException.ThrowIfNull(cms);
        ArgumentNullException.ThrowIfNull(options);
        return Verify(cms, options, new DetachedContent(options.DetachedContent, null, options.DetachedContentSupplied));
    }

    /// <summary>
    /// Verifies a detached signature whose content is a stream. The content is read once, to its end, through the hashes the signers and their time-stamps need, so memory
    /// stays constant; <see cref="CadesVerifyOptions.DetachedContent"/> is ignored. A signer without signed attributes signs the content itself, which a stream does not give
    /// back: its content reference is reported unresolved and it cannot be valid.
    /// </summary>
    /// <param name="cms">The message, as received.</param>
    /// <param name="content">The signed data, read from its current position.</param>
    /// <param name="options">Anchors, the reference time and the policy.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async ValueTask<CadesReport> VerifyDetachedAsync(SignedData cms, Stream content, CadesVerifyOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cms);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        var wanted = new List<HashAlgorithmName>();
        foreach (SignerInfo si in cms.Signers)
        {
            if (DigestNames.TryGetHashAlgorithmName(si.DigestAlgorithm.Oid, out HashAlgorithmName h))
            {
                wanted.Add(h);
            }

            // The hash a time-stamp's message imprint uses may differ from the signer's (a content or archive time-stamp).
            foreach (SignedData token in CadesAugmenter.Tokens(cms, si, out _))
            {
                if (token.HasEncapsulatedContent && TstInfo.TryParse(token.EncapsulatedContent, out TstInfo? info) && info is not null
                    && DigestNames.TryGetHashAlgorithmName(info.HashAlgorithm.Oid, out HashAlgorithmName t))
                {
                    wanted.Add(t);
                }
            }
        }

        Dictionary<HashAlgorithmName, byte[]> digests = await CadesStreaming.HashAsync(content, wanted, cancellationToken).ConfigureAwait(false);
        return Verify(cms, options, new DetachedContent(default, digests));
    }

    /// <summary>Parses encoded SignedData and verifies it against a streamed detached content; see <see cref="VerifyDetachedAsync(SignedData, Stream, CadesVerifyOptions, CancellationToken)"/>.</summary>
    /// <param name="signature">The message octets.</param>
    /// <param name="content">The signed data.</param>
    /// <param name="options">Anchors, the reference time and the policy.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>A report; input that is not SignedData gives a report without signers (the stream is not read).</returns>
    public static async ValueTask<CadesReport> VerifyDetachedAsync(ReadOnlyMemory<byte> signature, Stream content, CadesVerifyOptions options, CancellationToken cancellationToken = default) =>
        SignedData.TryParse(signature, out SignedData? cms, null, allowTrailingZeros: true) && cms is not null
            ? await VerifyDetachedAsync(cms, content, options, cancellationToken).ConfigureAwait(false)
            : new CadesReport([]);

    private static CadesReport Verify(SignedData cms, CadesVerifyOptions options, DetachedContent content)
    {
        using CallBudget.Scope call = CallBudget.Enter(null);
        IReadOnlyList<SignatureValidationInput> inputs = CadesReader.ToValidationInputs(cms, content);
        var signers = new List<CadesSignerReport>();
        for (int i = 0; i < cms.Signers.Count; i++)
        {
            signers.Add(VerifySigner(cms, i, inputs[i], options));
        }

        return new CadesReport(signers);
    }

    /// <summary>Parses and verifies encoded SignedData.</summary>
    /// <param name="signature">The message octets.</param>
    /// <param name="options">Anchors, the reference time and the policy.</param>
    /// <returns>A report; input that is not SignedData gives a report without signers.</returns>
    public static CadesReport Verify(ReadOnlyMemory<byte> signature, CadesVerifyOptions options) =>
        SignedData.TryParse(signature, out SignedData? cms, null, allowTrailingZeros: true) && cms is not null ? Verify(cms, options) : new CadesReport([]);

    private static CadesSignerReport VerifySigner(SignedData cms, int index, SignatureValidationInput input, CadesVerifyOptions options)
    {
        SignerInfo si = cms.Signers[index];
        var checks = new List<CmsCheck>();
        var pool = new List<Certificate>(options.Intermediates);
        pool.AddRange(input.ValidationData.Certificates);
        var crls = new List<CertificateRevocationList>(options.Revocation?.Crls ?? []);
        var ocsp = new List<OcspBasicResponse>(options.Revocation?.OcspResponses ?? []);
        if (input.ValidationData.Revocation is { } embedded)
        {
            crls.AddRange(embedded.Crls);
            ocsp.AddRange(embedded.OcspResponses);
        }

        var revocation = new RevocationData { Crls = crls, OcspResponses = ocsp };

        // Latest first: the time of a good archive time-stamp proves that what it covers existed then (EN 319 102-1 §5.6.2), which a later revocation does not reach.
        var stampReports = new CadesTimeStampReport[input.TimeStamps.Count];
        for (int i = stampReports.Length - 1; i >= 0; i--)
        {
            TimeStampEvidence evidence = input.TimeStamps[i];
            DateTimeOffset? existedBy = null;
            for (int j = i + 1; j < stampReports.Length; j++)
            {
                TimeStampEvidence later = input.TimeStamps[j];
                if (later.CoversPreviousTimeStamps && later.CoveredTimeStamps?.Contains(evidence) != false && stampReports[j].IsValid
                    && stampReports[j].GenTime is { } proven && !(existedBy <= proven))
                {
                    existedBy = proven;
                }
            }

            stampReports[i] = VerifyTimeStamp(evidence, pool, revocation, options, existedBy: existedBy);
        }

        // The verdict is the EN 319 102-1 process's, run over the format-neutral view of this signer; the checks and time-stamp reports here are the CAdES-specific detail beside it.
        var policy = new ValidationPolicy
        {
            Name = "CAdES verify options",
            TrustSource = new StaticTrustSource("verify options", options.TrustAnchors),
            Crypto = options.Policy,
            Revocation = options.RequireRevocation ? RevocationScope.AllCertificates : RevocationScope.None,
            ExtraCertificates = options.Intermediates,
            ExtraRevocation = options.Revocation,
        };
        SignatureValidationResult validation = SignatureValidator.Validate(input, policy, options.ReferenceTime);

        CadesLevel level = CadesReader.LevelOf(cms, si);
        if (level == CadesLevel.None)
        {
            checks.Add(new CmsCheck("baseline", CmsCheckStatus.Warning, "The signature lacks a signed attribute the baseline requires (content-type, message-digest, signing-certificate and signing-time), so it has no baseline level.", Cades + " §6.3 table 1"));
        }

        foreach (FormatFinding f in input.FormatFindings)
        {
            checks.Add(new CmsCheck(f.Rule, f.Fatal ? CmsCheckStatus.Failed : CmsCheckStatus.Warning, f.Reason, f.Reference));
        }

        if (input.References.Any(static r => r.UnresolvedReason is not null))
        {
            checks.Add(new CmsCheck("content", CmsCheckStatus.Warning, input.References.First(static r => r.UnresolvedReason is not null).UnresolvedReason!, "RFC 5652 §5.2"));
        }

        CadesVerdict verdict = Decide(validation, checks);
        return new CadesSignerReport(index, level, verdict, validation, stampReports, checks, input.FormatFindings, input);
    }

    private static CadesVerdict Decide(SignatureValidationResult validation, List<CmsCheck> checks)
    {
        if (checks.Any(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported))
        {
            return CadesVerdict.Invalid;
        }

        return validation.Indication switch
        {
            ValidationIndication.TotalPassed => CadesVerdict.Valid,
            ValidationIndication.TotalFailed => CadesVerdict.Invalid,
            _ => CadesVerdict.Indeterminate,
        };
    }

    internal static CadesTimeStampReport VerifyTimeStamp(TimeStampEvidence evidence, List<Certificate> pool, RevocationData revocation, CadesVerifyOptions options, DateTimeOffset? revocationDataTime = null, DateTimeOffset? existedBy = null)
    {
        var checks = new List<CmsCheck>();
        if (!SignedData.TryParse(evidence.Token, out SignedData? token, null, allowTrailingZeros: true) || token is null || !token.HasEncapsulatedContent
            || token.EncapsulatedContentType != CmsOids.TstInfo || !TstInfo.TryParse(token.EncapsulatedContent, out TstInfo? info) || info is null)
        {
            checks.Add(new CmsCheck("token", CmsCheckStatus.Failed, "The time-stamp token cannot be read.", "RFC 3161 §2.4.2"));
            return new CadesTimeStampReport(evidence.Name, evidence.Kind, null, checks);
        }

        // The request the token is checked against cannot name SHAKE256, so such an imprint is reported, not checked.
        if (!DigestNames.TryGetHashAlgorithmName(info.HashAlgorithm.Oid, out HashAlgorithmName alg) || alg == DigestNames.Shake256)
        {
            checks.Add(new CmsCheck("message-imprint", CmsCheckStatus.Unsupported, "The imprint hash algorithm " + info.HashAlgorithm.Name + " is not available.", "RFC 3161 §2.4.2"));
            return new CadesTimeStampReport(evidence.Name, evidence.Kind, info.GenTime, checks);
        }

        byte[] imprint = evidence.ComputeImprint(alg);
        if (imprint.Length == 0)
        {
            checks.Add(new CmsCheck("message-imprint", CmsCheckStatus.Failed, "The imprint cannot be recomputed from the signature as received (missing content or an unresolved index).", Cades + " §5.5.3"));
            return new CadesTimeStampReport(evidence.Name, evidence.Kind, info.GenTime, checks);
        }

        TimeStampRequest request = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = alg, MessageImprint = imprint, CertReq = true });
        TimeStampReport report = TimeStampVerifier.Verify(request, evidence.Token, new TimeStampVerifyOptions
        {
            ExtraCertificates = pool,
            Policy = options.Policy,
            ReferenceTime = info.GenTime,
            TrustAnchors = options.TrustAnchors,
            Revocation = revocation,
            RevocationModel = RevocationModel.PastTime,
            RevocationDataTime = revocationDataTime,
            RevocationRequired = options.RequireRevocation ? RevocationScope.AllCertificates : RevocationScope.None,
        }, existedBy);
        checks.AddRange(report.Checks);
        return new CadesTimeStampReport(evidence.Name, evidence.Kind, info.GenTime, checks);
    }
}
