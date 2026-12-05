using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Validation;

/// <summary>Where trust anchors come from: a Trusted List, the caller's own roots, a root programme's file. The validation asks per instant so a source can answer with the anchors that were in force then (a Trusted List service's status history).</summary>
public interface ITrustSource
{
    /// <summary>A name for reports (<c>EU Trusted Lists</c>, <c>own anchors</c>).</summary>
    string Name { get; }

    /// <summary>The anchors trusted at <paramref name="at"/>. A source with no history returns the same set for every instant.</summary>
    /// <param name="at">The instant of the question.</param>
    IReadOnlyList<TrustAnchor> GetAnchors(DateTimeOffset at);
}

/// <summary>A fixed set of anchors with no history.</summary>
public sealed class StaticTrustSource : ITrustSource
{
    private readonly IReadOnlyList<TrustAnchor> _anchors;

    /// <summary>Creates a source from certificates (roots) the caller trusts.</summary>
    /// <param name="name">The name for reports.</param>
    /// <param name="anchors">The anchors.</param>
    public StaticTrustSource(string name, IEnumerable<TrustAnchor> anchors)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(anchors);
        Name = name;
        _anchors = anchors.ToArray();
    }

    /// <summary>Creates a source from root certificates.</summary>
    /// <param name="name">The name for reports.</param>
    /// <param name="roots">The roots.</param>
    public static StaticTrustSource FromCertificates(string name, IEnumerable<Certificate> roots)
    {
        ArgumentNullException.ThrowIfNull(roots);
        return new StaticTrustSource(name, roots.Select(TrustAnchor.FromCertificate));
    }

    /// <inheritdoc/>
    public string Name { get; }

    /// <inheritdoc/>
    public IReadOnlyList<TrustAnchor> GetAnchors(DateTimeOffset at) => _anchors;
}

/// <summary>Which of the three processes of EN 319 102-1 to run.</summary>
public enum ValidationProcess
{
    /// <summary>Chosen from what the signature carries: archive time-stamps select <see cref="LongTerm"/>, other time-stamps <see cref="WithTime"/>, none <see cref="Basic"/>.</summary>
    Auto,

    /// <summary>§5.3: validation of a basic signature, at the validation time, with no time-stamp.</summary>
    Basic,

    /// <summary>§5.5: validation with time. Signature and content time-stamps are proofs of existence of the signature; archive time-stamps are ignored.</summary>
    WithTime,

    /// <summary>§5.6: validation with long-term availability and integrity of validation material. Every time-stamp counts, earlier ones through the later archive time-stamps that cover them, and the validation time slides back to the earliest proof of existence.</summary>
    LongTerm,
}

/// <summary>The validation constraints (EN 319 102-1 §5.1.4): trust anchors, algorithm rules and the required signature elements. Immutable; a value of it is the "validation policy" of a report.</summary>
public sealed class ValidationPolicy
{
    /// <summary>A name for reports.</summary>
    public string Name { get; init; } = "OneCrypto default";

    /// <summary>The trust anchors. Required: nothing validates against an empty source.</summary>
    public required ITrustSource TrustSource { get; init; }

    /// <summary>
    /// The cryptographic constraints (§5.1.4.3): which hashes, signature algorithms and key sizes are acceptable at which time. The default is
    /// <see cref="CryptoPolicy.Standard"/>, whose dated cutoffs (SHA-1, MD5, small RSA) are the algorithm expiry dates; a signature that used an algorithm
    /// after its cutoff is acceptable only if a time-stamp proves it existed before.
    /// </summary>
    public CryptoPolicy Crypto { get; init; } = CryptoPolicy.Standard;

    /// <summary>Which certificates must have revocation data (default every certificate of the chain except the anchor, §5.2.6.4 step 4). Missing data gives INDETERMINATE, never TOTAL-PASSED.</summary>
    public RevocationScope Revocation { get; init; } = RevocationScope.AllCertificates;

    /// <summary>Certificates the chain builder may use besides those the signature carries (intermediates the caller knows).</summary>
    public IReadOnlyList<Certificate> ExtraCertificates { get; init; } = [];

    /// <summary>Revocation data the caller supplies besides what the signature carries.</summary>
    public RevocationData? ExtraRevocation { get; init; }

    /// <summary>When true (the default) the signing certificate's keyUsage, if present, must allow digitalSignature or nonRepudiation (§5.1.4.2).</summary>
    public bool RequireSigningKeyUsage { get; init; } = true;

    /// <summary>When true a signature with no signed reference to its signing certificate gets SIG_CONSTRAINTS_FAILURE (§5.2.8.4.2.1). Default false: the reference is reported as a warning.</summary>
    public bool RequireSigningCertificateReference { get; init; }

    /// <summary>When true a signature without a claimed signing time gets SIG_CONSTRAINTS_FAILURE (§5.2.8.4.2.2). Default false.</summary>
    public bool RequireClaimedSigningTime { get; init; }

    /// <summary>Signature policy identifiers the validator knows. When not null, a signature naming another policy gets SIGNATURE_POLICY_NOT_AVAILABLE (§5.2.8.4.1). Null accepts any.</summary>
    public IReadOnlyCollection<string>? KnownSignaturePolicies { get; init; }

    /// <summary>How far a time-stamp or claimed time may lie in the future of the validation time before it is refused (default 5 minutes).</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Limits for the path validator (breadth, signature checks).</summary>
    public ValidationLimits Limits { get; init; } = ValidationLimits.Default;

    /// <summary>The most time-stamps validated for one signature (default 64); more are reported as a format failure rather than processed.</summary>
    public int MaxTimeStamps { get; init; } = 64;
}

/// <summary>One validation constraint that was applied and how it came out, for the TS 119 102-2 report (§5.1.4).</summary>
/// <param name="Name">The constraint, for example <c>RevocationFreshness</c>.</param>
/// <param name="Applied">What the constraint was in this run.</param>
/// <param name="Status">PASSED, FAILED or INDETERMINATE.</param>
/// <param name="Reason">Why, in plain words.</param>
/// <param name="Reference">The clause.</param>
public sealed record ConstraintResult(string Name, string Applied, ValidationIndication Status, string Reason, string Reference);

/// <summary>The result of one building block (EN 319 102-1 §5.2).</summary>
/// <param name="Name">The block: <c>FormatChecking</c>, <c>IdentificationOfTheSigningCertificate</c>, <c>ValidationContextInitialization</c>, <c>X509CertificateValidation</c>, <c>CryptographicVerification</c>, <c>SignatureAcceptanceValidation</c>, <c>TimeStampValidation</c>, <c>PastCertificateValidation</c>, <c>POEExtraction</c>.</param>
/// <param name="Indication">The block's own indication; PASSED is <see cref="ValidationIndication.TotalPassed"/>.</param>
/// <param name="SubIndication">Its sub-indication.</param>
/// <param name="Reason">Why, in plain words.</param>
/// <param name="Reference">The clause.</param>
public sealed record BuildingBlockResult(string Name, ValidationIndication Indication, ValidationSubIndication SubIndication, string Reason, string Reference);

/// <summary>The outcome for one time-stamp token.</summary>
public sealed class TimeStampResult
{
    internal TimeStampResult(string name, TimeStampKind kind) { Name = name; Kind = kind; }

    /// <summary>The time-stamp's name from the input.</summary>
    public string Name { get; }

    /// <summary>The kind.</summary>
    public TimeStampKind Kind { get; }

    /// <summary>The indication for the token itself (imprint, signature, authority chain at its control time).</summary>
    public ValidationIndication Indication { get; internal set; } = ValidationIndication.Indeterminate;

    /// <summary>The sub-indication.</summary>
    public ValidationSubIndication SubIndication { get; internal set; } = ValidationSubIndication.Generic;

    /// <summary>The generation time from the token, when it could be read. Only a proof of existence when <see cref="Indication"/> is passed.</summary>
    public DateTimeOffset? GenerationTime { get; internal set; }

    /// <summary>The time-stamp authority's certificate.</summary>
    public Certificate? Authority { get; internal set; }

    /// <summary>The instant the authority's chain was validated at: the earliest proof of existence of the token that was already established.</summary>
    public DateTimeOffset? ControlTime { get; internal set; }

    /// <summary>The authority chain's report from the path validator.</summary>
    public ValidationReport? Chain { get; internal set; }

    /// <summary>Why, in plain words.</summary>
    public string Reason { get; internal set; } = string.Empty;

    /// <summary>True when the token is a usable proof of existence.</summary>
    public bool IsValid => Indication == ValidationIndication.TotalPassed;
}

/// <summary>How far an AdES signature goes, by what it carries and what validated (EN 319 122-1 §6, EN 319 132-1 §6 baseline levels).</summary>
public enum SignatureLevel
{
    /// <summary>Not a valid signature, or not classifiable.</summary>
    None,
    /// <summary>B-B: a signature with its signing certificate reference and no validated time-stamp.</summary>
    BaselineB,
    /// <summary>B-T: B-B plus a validated signature time-stamp.</summary>
    BaselineT,
    /// <summary>B-LT: B-T plus validation data for the chain.</summary>
    BaselineLT,
    /// <summary>B-LTA: B-LT plus a validated archive time-stamp.</summary>
    BaselineLTA,
}

/// <summary>The outcome of validating one signature (EN 319 102-1 §5.1.3), with everything the TS 119 102-2 report needs.</summary>
public sealed class SignatureValidationResult
{
    internal SignatureValidationResult(SignatureValidationInput input, ValidationProcess process, DateTimeOffset validationTime)
    {
        Input = input;
        Process = process;
        ValidationTime = validationTime;
    }

    /// <summary>The input that was validated.</summary>
    public SignatureValidationInput Input { get; }

    /// <summary>The process that ran (never <see cref="ValidationProcess.Auto"/>).</summary>
    public ValidationProcess Process { get; }

    /// <summary>The validation time the caller gave.</summary>
    public DateTimeOffset ValidationTime { get; }

    /// <summary>The main indication.</summary>
    public ValidationIndication Indication { get; internal set; } = ValidationIndication.Indeterminate;

    /// <summary>The sub-indication, <see cref="ValidationSubIndication.None"/> for TOTAL-PASSED.</summary>
    public ValidationSubIndication SubIndication { get; internal set; } = ValidationSubIndication.Generic;

    /// <summary>True only for TOTAL-PASSED.</summary>
    public bool IsValid => Indication == ValidationIndication.TotalPassed;

    /// <summary>Why, in plain words.</summary>
    public string Reason { get; internal set; } = string.Empty;

    /// <summary>The signing certificate, when identified.</summary>
    public Certificate? SigningCertificate { get; internal set; }

    /// <summary>The chain report for the signing certificate at <see cref="ControlTime"/>.</summary>
    public ValidationReport? Chain { get; internal set; }

    /// <summary>The instant the certificate chain was judged at: the validation time, or an earlier proven existence time the process slid back to.</summary>
    public DateTimeOffset ControlTime { get; internal set; }

    /// <summary>The earliest proven time the signature existed, when a time-stamp or an external proof gave one.</summary>
    public DateTimeOffset? SignatureProofOfExistence { get; internal set; }

    /// <summary>What kind of signature this is by what it carries and what validated.</summary>
    public SignatureLevel Level { get; internal set; }

    /// <summary>The building blocks, in the order they ran (the final run's, plus the first run's when the process slid back).</summary>
    public IReadOnlyList<BuildingBlockResult> BuildingBlocks { get; internal set; } = [];

    /// <summary>Every constraint applied.</summary>
    public IReadOnlyList<ConstraintResult> Constraints { get; internal set; } = [];

    /// <summary>The time-stamps' results, in input order.</summary>
    public IReadOnlyList<TimeStampResult> TimeStamps { get; internal set; } = [];

    /// <summary>The counter-signatures' results.</summary>
    public IReadOnlyList<SignatureValidationResult> CounterSignatures { get; internal set; } = [];

    /// <summary>Findings that did not change the indication: a weak but still acceptable algorithm, a signing certificate reference whose issuer differs.</summary>
    public IReadOnlyList<string> Warnings { get; internal set; } = [];

    /// <summary>The name of the trust source used.</summary>
    public string TrustSourceName { get; internal set; } = string.Empty;

    /// <summary>The validation policy applied.</summary>
    public ValidationPolicy? Policy { get; internal set; }

    /// <inheritdoc/>
    public override string ToString() => Indications.Name(Indication) + (SubIndication == ValidationSubIndication.None ? string.Empty : "/" + Indications.Name(SubIndication));
}
