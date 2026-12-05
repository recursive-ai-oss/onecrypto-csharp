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

    /// <summary>The signed data of a detached signature.</summary>
    public ReadOnlyMemory<byte> DetachedContent { get; init; }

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
    internal CadesSignerReport(int index, CadesLevel level, CadesVerdict verdict, SignerReport? signature, IReadOnlyList<CadesTimeStampReport> timeStamps,
        IReadOnlyList<CmsCheck> checks, IReadOnlyList<FormatFinding> findings, SignatureValidationInput input)
    {
        Index = index;
        Level = level;
        Verdict = verdict;
        Signature = signature;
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

    /// <summary>The core report on the signature and the signer's certificate path, or null when the check could not run.</summary>
    public SignerReport? Signature { get; }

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
        IReadOnlyList<SignatureValidationInput> inputs = CadesReader.ToValidationInputs(cms, options.DetachedContent);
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

        // Time-stamps first: a valid signature time-stamp proves the signature existed at its time, which is when the signer's path is judged (EN 319 102-1 §5.6.2.3).
        var stampReports = new List<CadesTimeStampReport>();
        DateTimeOffset? proven = null;
        foreach (TimeStampEvidence evidence in input.TimeStamps)
        {
            CadesTimeStampReport r = VerifyTimeStamp(evidence, pool, revocation, options);
            stampReports.Add(r);
            if (evidence.Kind == TimeStampKind.Signature && r.IsValid && r.GenTime is { } t && (proven is null || t < proven))
            {
                proven = t;
            }
        }

        bool past = proven is not null;
        DateTimeOffset at = proven ?? options.ReferenceTime;
        var verifyOptions = new SignedDataVerifyOptions
        {
            ExtraCertificates = pool,
            Policy = options.Policy,
            ReferenceTime = at,
            Chain = new ValidationOptions
            {
                TrustAnchors = options.TrustAnchors,
                Intermediates = pool,
                ReferenceTime = at,
                Revocation = revocation,
                RevocationRequired = options.RequireRevocation ? RevocationScope.AllCertificates : RevocationScope.None,
                RevocationModel = past ? RevocationModel.PastTime : RevocationModel.Current,
                Policy = options.Policy,
            },
        };
        SignedDataReport report = cms.HasEncapsulatedContent ? cms.Verify(verifyOptions) : cms.Verify(options.DetachedContent.Span, verifyOptions);
        SignerReport? sr = index < report.Signers.Count ? report.Signers[index] : null;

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

        CadesVerdict verdict = Decide(sr, stampReports, checks, options.RequireRevocation);
        return new CadesSignerReport(index, level, verdict, sr, stampReports, checks, input.FormatFindings, input);
    }

    private static CadesVerdict Decide(SignerReport? sr, List<CadesTimeStampReport> stamps, List<CmsCheck> checks, bool requireRevocation)
    {
        if (checks.Any(static c => c.Rule == "content") && !checks.Any(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported))
        {
            // Without the signed data nothing can be said about the signature: the answer is not "invalid", it is "cannot decide".
            return CadesVerdict.Indeterminate;
        }

        if (sr is null || checks.Any(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported) || stamps.Any(static s => !s.IsValid))
        {
            return CadesVerdict.Invalid;
        }

        if (sr.Checks.Any(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported))
        {
            // Revocation that could not be decided is reported by the chain check; it is not a broken signature.
            bool onlyChain = sr.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported).All(static c => c.Rule == "chain");
            if (!onlyChain || sr.Chain is null || sr.Chain.Verdict == ValidationVerdict.Invalid)
            {
                return CadesVerdict.Invalid;
            }

            return CadesVerdict.Indeterminate;
        }

        if (sr.Chain is null)
        {
            return CadesVerdict.Indeterminate;
        }

        return sr.Chain.Verdict switch
        {
            ValidationVerdict.Valid => requireRevocation && sr.Chain.RevocationSummary != RevocationStatus.Good ? CadesVerdict.Indeterminate : CadesVerdict.Valid,
            ValidationVerdict.Indeterminate => CadesVerdict.Indeterminate,
            _ => CadesVerdict.Invalid,
        };
    }

    internal static CadesTimeStampReport VerifyTimeStamp(TimeStampEvidence evidence, List<Certificate> pool, RevocationData revocation, CadesVerifyOptions options)
    {
        var checks = new List<CmsCheck>();
        if (!SignedData.TryParse(evidence.Token, out SignedData? token, null, allowTrailingZeros: true) || token is null || !token.HasEncapsulatedContent
            || token.EncapsulatedContentType != CmsOids.TstInfo || !TstInfo.TryParse(token.EncapsulatedContent, out TstInfo? info) || info is null)
        {
            checks.Add(new CmsCheck("token", CmsCheckStatus.Failed, "The time-stamp token cannot be read.", "RFC 3161 §2.4.2"));
            return new CadesTimeStampReport(evidence.Name, evidence.Kind, null, checks);
        }

        if (!DigestNames.TryGetHashAlgorithmName(info.HashAlgorithm.Oid, out HashAlgorithmName alg))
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
            RevocationRequired = options.RequireRevocation ? RevocationScope.AllCertificates : RevocationScope.None,
        });
        checks.AddRange(report.Checks);
        return new CadesTimeStampReport(evidence.Name, evidence.Kind, info.GenTime, checks);
    }
}
