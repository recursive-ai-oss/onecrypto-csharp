using System.Globalization;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Validation;

/// <summary>
/// The signature validation process of ETSI EN 319 102-1: validation of basic signatures (§5.3), with time (§5.5) and with long-term
/// availability and integrity of validation material (§5.6), over the format-neutral <see cref="SignatureValidationInput"/>.
/// Nothing here reads a clock or the network: the validation time and every piece of validation data are inputs.
/// </summary>
public static class SignatureValidator
{
    internal const int MaxCounterSignatureDepth = 4;

    /// <summary>Validates one signature.</summary>
    /// <param name="input">The signature in the format-neutral view.</param>
    /// <param name="policy">The validation constraints.</param>
    /// <param name="validationTime">The instant of the validation (usually now). Certificate validity, revocation freshness and algorithm cutoffs are judged against it, or against an earlier proven existence time the process slides back to.</param>
    /// <param name="process">The process to run; <see cref="ValidationProcess.Auto"/> chooses from the time-stamps the signature carries.</param>
    /// <returns>A result with the indication, sub-indication, building blocks, constraints and time-stamp results. Malformed input is reported as FORMAT_FAILURE, never thrown.</returns>
    public static SignatureValidationResult Validate(SignatureValidationInput input, ValidationPolicy policy, DateTimeOffset validationTime, ValidationProcess process = ValidationProcess.Auto)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(policy);
        using CallBudget.Scope call = CallBudget.Enter(policy.Limits);
        return Run(input, policy, validationTime, process, 0);
    }

    private static SignatureValidationResult Run(SignatureValidationInput input, ValidationPolicy policy, DateTimeOffset validationTime, ValidationProcess process, int depth)
    {
        if (process == ValidationProcess.Auto)
        {
            process = input.TimeStamps.Any(static t => t.Kind == TimeStampKind.Archive) ? ValidationProcess.LongTerm
                : input.TimeStamps.Count > 0 || input.ExternalProofs.Count > 0 ? ValidationProcess.WithTime
                : ValidationProcess.Basic;
        }

        var ctx = new Context(input, policy, validationTime, process);
        var result = new SignatureValidationResult(input, process, validationTime) { Policy = policy, TrustSourceName = policy.TrustSource.Name, ControlTime = validationTime };

        // §5.2.2: format checking comes first and nothing else is trusted until it passes.
        BasicOutcome? format = ctx.FormatCheck();
        if (format is not null)
        {
            return Finish(result, ctx, format, [], null, validationTime);
        }

        // The time-stamps are validated up front: they are the proofs of existence the later steps slide back to (§5.5.4, §5.6.3.4).
        Poe poe = process == ValidationProcess.Basic ? new Poe(validationTime) : ctx.EvaluateTimeStamps(result);
        result.SignatureProofOfExistence = poe.SignatureProven ? poe.Signature : null;

        BasicOutcome basic = ctx.Basic(validationTime, false);
        DateTimeOffset control = validationTime;
        if (process != ValidationProcess.Basic && Retryable(basic) && poe.SignatureProven && poe.Signature < validationTime)
        {
            // §5.6.2.2 validation time sliding: the signature is proven to exist earlier, so the certificate, its revocation status and the algorithms
            // are judged at that time, with revocation data issued after it (§5.6.2.1 past certificate validation).
            ctx.Blocks.Add(new BuildingBlockResult("PastCertificateValidation", ValidationIndication.Indeterminate, basic.Sub,
                $"At the validation time the signature is {Indications.Name(basic.Sub)}; sliding the control time back to the earliest proof of existence, {poe.Signature.ToString("u", CultureInfo.InvariantCulture)}.", "EN 319 102-1 §5.6.2.2"));
            control = poe.Signature;
            basic = ctx.Basic(control, true);
        }

        if (basic.Indication == ValidationIndication.TotalPassed && process != ValidationProcess.Basic)
        {
            BasicOutcome? order = ctx.CheckTimeStampOrder(result);
            if (order is not null)
            {
                basic = order;
            }
        }

        if (depth < MaxCounterSignatureDepth)
        {
            // RFC 5652 §11.4: a countersignature attests to another signature, so it says nothing until that one is known to hold.
            bool holds = ctx.Blocks.Any(static b => b.Name == "CryptographicVerification" && b.Indication == ValidationIndication.TotalPassed);
            var counters = new List<SignatureValidationResult>();
            foreach (SignatureValidationInput c in input.CounterSignatures)
            {
                SignatureValidationResult counter = Run(c, policy, validationTime, process == ValidationProcess.Auto ? ValidationProcess.Basic : process, depth + 1);
                if (!holds)
                {
                    Unsupport(counter);
                }

                counters.Add(counter);
            }

            result.CounterSignatures = counters;
        }
        else
        {
            // Past the limit: listed, and INDETERMINATE.
            result.CounterSignatures = input.CounterSignatures.Select(c => new SignatureValidationResult(c, process, validationTime)
            {
                Policy = policy,
                TrustSourceName = policy.TrustSource.Name,
                ControlTime = validationTime,
                Reason = "The countersignature is nested deeper than the limit of " + MaxCounterSignatureDepth + " and was not checked.",
            }).ToArray();
        }

        return Finish(result, ctx, basic, ctx.Blocks, poe, control);
    }

    private static void Unsupport(SignatureValidationResult counter)
    {
        if (counter.Indication == ValidationIndication.TotalPassed)
        {
            counter.Indication = ValidationIndication.Indeterminate;
            counter.SubIndication = ValidationSubIndication.Generic;
            counter.Reason = "The countersigned signature has not been shown to hold.";
            counter.Level = SignatureLevel.None;
        }

        foreach (SignatureValidationResult nested in counter.CounterSignatures)
        {
            Unsupport(nested);
        }
    }

    // §5.5.4 and §5.6.3.4: these are the failures a proof of existence can change.
    private static bool Retryable(BasicOutcome o) => o.Indication == ValidationIndication.Indeterminate && o.Sub is
        ValidationSubIndication.RevokedNoPoe or ValidationSubIndication.RevokedCaNoPoe or ValidationSubIndication.OutOfBoundsNoPoe
        or ValidationSubIndication.OutOfBoundsNotRevoked or ValidationSubIndication.CryptoConstraintsFailureNoPoe or ValidationSubIndication.TryLater;

    private static SignatureValidationResult Finish(SignatureValidationResult r, Context ctx, BasicOutcome o, List<BuildingBlockResult> blocks, Poe? poe, DateTimeOffset control)
    {
        r.Indication = o.Indication;
        r.SubIndication = o.Sub;
        r.Reason = o.Reason;
        r.SigningCertificate = o.Certificate;
        r.Chain = o.Chain;
        r.ControlTime = control;
        r.BuildingBlocks = blocks.ToArray();
        r.Constraints = ctx.Constraints.ToArray();
        r.Warnings = ctx.Warnings.Distinct().ToArray();
        if (r.TimeStamps.Count == 0)
        {
            r.TimeStamps = ctx.TimeStampResults.ToArray();
        }

        r.Level = LevelOf(r, ctx, o);
        return r;
    }

    private static SignatureLevel LevelOf(SignatureValidationResult r, Context ctx, BasicOutcome o)
    {
        if (o.Indication == ValidationIndication.TotalFailed && o.Sub is ValidationSubIndication.FormatFailure or ValidationSubIndication.HashFailure or ValidationSubIndication.SigCryptoFailure)
        {
            return SignatureLevel.None;
        }

        SignatureLevel level = SignatureLevel.BaselineB;
        bool t = r.TimeStamps.Any(static x => x.IsValid && x.Kind is TimeStampKind.Signature or TimeStampKind.SignatureAndReferences);
        if (!t)
        {
            return level;
        }

        level = SignatureLevel.BaselineT;
        // The level says what the signature carries (EN 319 122-1 §6.3); data the caller supplies for the validation is not part of it.
        RevocationData? rev = ctx.Input.ValidationData.Revocation;
        bool lt = rev is not null && (rev.Crls.Count > 0 || rev.OcspResponses.Count > 0) && ctx.Input.ValidationData.Certificates.Count > 0;
        if (!lt)
        {
            return level;
        }

        level = SignatureLevel.BaselineLT;
        return r.TimeStamps.Any(static x => x.IsValid && x.Kind == TimeStampKind.Archive) ? SignatureLevel.BaselineLTA : level;
    }

    private sealed record BasicOutcome(ValidationIndication Indication, ValidationSubIndication Sub, string Reason, Certificate? Certificate = null, ValidationReport? Chain = null)
    {
        internal static BasicOutcome Passed(Certificate c, ValidationReport? chain) => new(ValidationIndication.TotalPassed, ValidationSubIndication.None, string.Empty, c, chain);
    }

    private sealed class Poe
    {
        internal Poe(DateTimeOffset validationTime) { Signature = validationTime; ValidationData = validationTime; }

        internal DateTimeOffset Signature { get; set; }

        internal bool SignatureProven { get; set; }

        internal DateTimeOffset ValidationData { get; set; }
    }

    private sealed class Context
    {
        private readonly ValidationPolicy _policy;
        private readonly DateTimeOffset _validationTime;
        private readonly ValidationProcess _process;
        private readonly IReadOnlyList<Certificate> _pool;
        private readonly Poe _poe;
        private DateTimeOffset? _contentTime;

        internal Context(SignatureValidationInput input, ValidationPolicy policy, DateTimeOffset validationTime, ValidationProcess process)
        {
            Input = input;
            _policy = policy;
            _validationTime = validationTime;
            _process = process;
            var pool = new List<Certificate>();
            foreach (Certificate c in input.CandidateCertificates.Concat(input.ValidationData.Certificates).Concat(policy.ExtraCertificates))
            {
                if (!pool.Contains(c))
                {
                    pool.Add(c);
                }
            }

            _pool = pool;
            Revocation = Merge(policy.ExtraRevocation, input.ValidationData.Revocation);
            _poe = new Poe(validationTime);
        }

        internal SignatureValidationInput Input { get; }

        internal RevocationData? Revocation { get; }

        internal List<BuildingBlockResult> Blocks { get; } = [];

        internal List<ConstraintResult> Constraints { get; } = [];

        internal List<string> Warnings { get; } = [];

        internal List<TimeStampResult> TimeStampResults { get; } = [];

        private static RevocationData? Merge(RevocationData? a, RevocationData? b)
        {
            if (a is null || b is null)
            {
                return a ?? b;
            }

            return new RevocationData { Crls = a.Crls.Concat(b.Crls).ToArray(), OcspResponses = a.OcspResponses.Concat(b.OcspResponses).ToArray() };
        }

        private void Block(string name, ValidationIndication i, ValidationSubIndication s, string reason, string clause) =>
            Blocks.Add(new BuildingBlockResult(name, i, s, reason, clause));

        private void Constraint(string name, string applied, ValidationIndication status, string reason, string clause)
        {
            Constraints.RemoveAll(c => c.Name == name);
            Constraints.Add(new ConstraintResult(name, applied, status, reason, clause));
        }

        // §5.2.2 format checking.
        internal BasicOutcome? FormatCheck()
        {
            const string Clause = "EN 319 102-1 §5.2.2";
            string? problem = null;
            FormatFinding? fatal = Input.FormatFindings.FirstOrDefault(static f => f.Fatal);
            if (fatal is not null)
            {
                problem = $"{fatal.Rule}: {fatal.Reason} ({fatal.Reference})";
            }
            else if (Input.References.Count == 0)
            {
                problem = "The signature covers no signed data object.";
            }
            else if (!Input.References.Any(static r => r.Kind is SignedDataReferenceKind.SignedContent or SignedDataReferenceKind.Manifest))
            {
                problem = "The signature references no signed content, only its own properties.";
            }
            else if (Input.References.Any(static r => r.DeclaredDigest.IsEmpty && !(r.Kind == SignedDataReferenceKind.Manifest && r.ComputedDigest.IsEmpty)))
            {
                problem = "A signed data object reference carries no digest.";
            }
            else if (Input.Signature.Value.IsEmpty)
            {
                problem = "The signature value is empty.";
            }
            else if (Input.TimeStamps.Count > _policy.MaxTimeStamps)
            {
                problem = $"The signature carries more than {_policy.MaxTimeStamps} time-stamps.";
            }

            foreach (FormatFinding f in Input.FormatFindings.Where(static f => !f.Fatal))
            {
                Warnings.Add($"{f.Rule}: {f.Reason}");
            }

            if (problem is not null)
            {
                Block("FormatChecking", ValidationIndication.TotalFailed, ValidationSubIndication.FormatFailure, problem, Clause);
                return new BasicOutcome(ValidationIndication.TotalFailed, ValidationSubIndication.FormatFailure, problem);
            }

            Block("FormatChecking", ValidationIndication.TotalPassed, ValidationSubIndication.None, string.Empty, Clause);
            return null;
        }

        // §5.2.3 identification of the signing certificate.
        private BasicOutcome Identify(out Certificate? cert)
        {
            const string Clause = "EN 319 102-1 §5.2.3";
            cert = null;
            SigningCertificateReference? r = Input.SigningCertificate;
            if (r is not null)
            {
                foreach (Certificate c in _pool)
                {
                    if (DigestMatches(c, r))
                    {
                        cert = c;
                        break;
                    }
                }

                if (cert is null)
                {
                    const string why = "No certificate matches the signing certificate reference's digest.";
                    Block("IdentificationOfTheSigningCertificate", ValidationIndication.Indeterminate, ValidationSubIndication.NoSigningCertificateFound, why, Clause);
                    return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.NoSigningCertificateFound, why);
                }

                if (r.Issuer is not null && !(cert.Issuer.Matches(r.Issuer) && cert.SerialNumber.Span.SequenceEqual(r.SerialNumber.Span)))
                {
                    Warnings.Add("The issuer and serial number in the signing certificate reference differ from the certificate (EN 319 102-1 §5.2.3.4 step 3).");
                }

                if (!r.IsSigned)
                {
                    Warnings.Add("The signing certificate reference is not covered by the signature.");
                }
            }
            else if (Input.Signer is { } s)
            {
                foreach (Certificate c in _pool)
                {
                    bool byIssuer = s.Issuer is not null && c.Issuer.Matches(s.Issuer) && c.SerialNumber.Span.SequenceEqual(s.SerialNumber.Span);
                    bool bySki = !s.SubjectKeyIdentifier.IsEmpty && c.SubjectKeyIdentifier is { } ski && ski.KeyIdentifier.Span.SequenceEqual(s.SubjectKeyIdentifier.Span);
                    if (byIssuer || bySki)
                    {
                        cert = c;
                        break;
                    }
                }

                Warnings.Add("The signature has no signed reference to its signing certificate.");
            }
            else if (Input.CandidateCertificates.Count == 1)
            {
                cert = Input.CandidateCertificates[0];
                Warnings.Add("The signing certificate is the only certificate offered; the signature has no reference to it.");
            }

            if (cert is null)
            {
                const string why = "The signing certificate cannot be identified.";
                Block("IdentificationOfTheSigningCertificate", ValidationIndication.Indeterminate, ValidationSubIndication.NoSigningCertificateFound, why, Clause);
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.NoSigningCertificateFound, why);
            }

            Block("IdentificationOfTheSigningCertificate", ValidationIndication.TotalPassed, ValidationSubIndication.None, string.Empty, Clause);
            return BasicOutcome.Passed(cert, null);
        }

        private bool DigestMatches(Certificate c, SigningCertificateReference r)
        {
            try
            {
                return CryptographicOperations.FixedTimeEquals(c.ComputeFingerprint(r.DigestAlgorithm), r.CertificateDigest.Span);
            }
            catch (CryptographicException)
            {
                Warnings.Add($"The hash {r.DigestAlgorithm.Name} of the signing certificate reference is not available on this platform.");
                return false;
            }
            catch (PlatformNotSupportedException)
            {
                Warnings.Add($"The hash {r.DigestAlgorithm.Name} of the signing certificate reference is not available on this platform.");
                return false;
            }
        }

        // §5.3.4: basic signature validation at one control time.
        internal BasicOutcome Basic(DateTimeOffset control, bool proven)
        {
            BasicOutcome id = Identify(out Certificate? cert);
            if (cert is null)
            {
                return id;
            }

            Constraint("TrustAnchors", _policy.TrustSource.Name, ValidationIndication.TotalPassed, string.Empty, "EN 319 102-1 §5.1.4.2");
            Block("ValidationContextInitialization", ValidationIndication.TotalPassed, ValidationSubIndication.None, $"Control time {control.ToString("u", CultureInfo.InvariantCulture)}; trust source {_policy.TrustSource.Name}.", "EN 319 102-1 §5.2.4");

            ChainOutcome chain = ChainChecker.Check(cert, _policy, _pool, Revocation, control, _validationTime, proven, null, _contentTime);
            Block("X509CertificateValidation", chain.Indication, chain.Sub, chain.Reason, "EN 319 102-1 §5.2.6");
            Constraint("RevocationFreshness", _policy.Revocation.ToString(), chain.Sub == ValidationSubIndication.TryLater ? ValidationIndication.Indeterminate : ValidationIndication.TotalPassed, chain.Sub == ValidationSubIndication.TryLater ? chain.Reason : string.Empty, "EN 319 102-1 §5.2.5");

            BasicOutcome crypto = CryptographicVerification(cert);
            if (crypto.Indication != ValidationIndication.TotalPassed)
            {
                return crypto with { Certificate = cert, Chain = chain.Report };
            }

            if (chain.Indication != ValidationIndication.TotalPassed)
            {
                return new BasicOutcome(chain.Indication, chain.Sub, chain.Reason, cert, chain.Report);
            }

            BasicOutcome sav = Acceptance(cert, control);
            return sav with { Certificate = cert, Chain = chain.Report };
        }

        // §5.2.7 cryptographic verification.
        private BasicOutcome CryptographicVerification(Certificate cert)
        {
            const string Clause = "EN 319 102-1 §5.2.7";

            // A part a manifest lists is shown to have changed whether or not the other parts could be obtained (an Office package always lists some
            // that need a transform this library does not have).
            SignedDataReference? changed = Input.References.FirstOrDefault(static r => r.Kind == SignedDataReferenceKind.Manifest && !r.ComputedDigest.IsEmpty
                && !CryptographicOperations.FixedTimeEquals(r.DeclaredDigest.Span, r.ComputedDigest.Span));
            foreach (SignedDataReference r in changed is null ? Input.References : [])
            {
                if (r.ComputedDigest.IsEmpty)
                {
                    string why = $"Signed data object '{r.Name}' could not be obtained" + (r.UnresolvedReason is null ? "." : ": " + r.UnresolvedReason);
                    Block("CryptographicVerification", ValidationIndication.Indeterminate, ValidationSubIndication.SignedDataNotFound, why, Clause);
                    return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.SignedDataNotFound, why);
                }
            }

            foreach (SignedDataReference r in changed is null ? Input.References : [changed])
            {
                if (!CryptographicOperations.FixedTimeEquals(r.DeclaredDigest.Span, r.ComputedDigest.Span))
                {
                    string why = $"The digest of signed data object '{r.Name}' does not match the digest in the signature.";
                    Block("CryptographicVerification", ValidationIndication.TotalFailed, ValidationSubIndication.HashFailure, why, Clause);
                    return new BasicOutcome(ValidationIndication.TotalFailed, ValidationSubIndication.HashFailure, why);
                }
            }

            SignatureVerification v = cert.PublicKey.VerifySignature(Input.Signature.Algorithm, Input.Signature.SignedBytes.Span, Input.Signature.Value.Span);
            if (v.Status == SignatureStatus.Valid && Input.CoverageUnknown is { } unknown)
            {
                Block("CryptographicVerification", ValidationIndication.Indeterminate, ValidationSubIndication.SignedDataNotFound, unknown, Clause);
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.SignedDataNotFound, unknown);
            }

            if (v.Status == SignatureStatus.Valid)
            {
                Block("CryptographicVerification", ValidationIndication.TotalPassed, ValidationSubIndication.None, string.Empty, Clause);
                return BasicOutcome.Passed(cert, null);
            }

            if (v.Status == SignatureStatus.AlgorithmNotSupported)
            {
                string why = "The signature algorithm is not available on this platform: " + v.Reason;
                Block("CryptographicVerification", ValidationIndication.Indeterminate, ValidationSubIndication.Generic, why, Clause);
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.Generic, why);
            }

            string reason = "The signature value does not verify with the signing certificate's key: " + v.Reason;
            Block("CryptographicVerification", ValidationIndication.TotalFailed, ValidationSubIndication.SigCryptoFailure, reason, Clause);
            return new BasicOutcome(ValidationIndication.TotalFailed, ValidationSubIndication.SigCryptoFailure, reason);
        }

        // §5.2.8 signature acceptance validation: cryptographic constraints at the control time, then the signature element constraints.
        private BasicOutcome Acceptance(Certificate cert, DateTimeOffset control)
        {
            const string Clause = "EN 319 102-1 §5.2.8";
            CryptoPolicy crypto = _policy.Crypto;
            var decisions = new List<PolicyDecision>();
            decisions.AddRange(crypto.CheckSignature(Input.Signature.Algorithm, cert.PublicKey, CryptoUse.Verify, control).Decisions);
            foreach (SignedDataReference r in Input.References)
            {
                decisions.Add(crypto.CheckHash(r.DigestAlgorithm, CryptoUse.SignatureHash, control));
            }

            if (Input.SigningCertificate is { } sc)
            {
                decisions.Add(crypto.CheckHash(sc.DigestAlgorithm, CryptoUse.SignatureHash, control));
            }

            foreach (PolicyDecision d in decisions.Where(static d => d.Verdict == PolicyVerdict.Flagged))
            {
                Warnings.Add($"{d.Algorithm} is weak at {control.ToString("u", CultureInfo.InvariantCulture)}: {d.Reason}");
            }

            PolicyDecision? rejected = decisions.Cast<PolicyDecision?>().FirstOrDefault(static d => d!.Value.Verdict == PolicyVerdict.Rejected);
            if (rejected is { } rj)
            {
                string why = $"{rj.Algorithm} is not acceptable at {control.ToString("u", CultureInfo.InvariantCulture)}: {rj.Reason}";
                Constraint("CryptographicSuite", crypto.Name, ValidationIndication.Indeterminate, why, "EN 319 102-1 §5.1.4.3");
                Block("SignatureAcceptanceValidation", ValidationIndication.Indeterminate, ValidationSubIndication.CryptoConstraintsFailureNoPoe, why, Clause);
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.CryptoConstraintsFailureNoPoe, why);
            }

            Constraint("CryptographicSuite", crypto.Name, ValidationIndication.TotalPassed, string.Empty, "EN 319 102-1 §5.1.4.3");

            string? sigProblem = null;
            if (_policy.RequireSigningCertificateReference && (Input.SigningCertificate is null || !Input.SigningCertificate.IsSigned))
            {
                sigProblem = "The signature has no signed reference to its signing certificate (§5.2.8.4.2.1).";
            }
            else if (_policy.RequireClaimedSigningTime && Input.ClaimedSigningTime is null)
            {
                sigProblem = "The signature has no claimed signing time (§5.2.8.4.2.2).";
            }
            else if (_policy.RequireSigningKeyUsage && cert.KeyUsage is { } ku && (ku.Usages & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation)) == 0)
            {
                sigProblem = "The signing certificate's keyUsage allows neither digitalSignature nor nonRepudiation (§5.1.4.2).";
            }

            Constraint("SigningCertificateReference", _policy.RequireSigningCertificateReference ? "required" : "optional", sigProblem is null ? ValidationIndication.TotalPassed : ValidationIndication.Indeterminate, sigProblem ?? string.Empty, "EN 319 102-1 §5.2.8.4.2.1");
            if (sigProblem is null && Input.ClaimedSigningTime is { } claimed && (claimed > _validationTime + _policy.ClockSkew))
            {
                sigProblem = "The claimed signing time is after the validation time.";
            }

            if (sigProblem is null && Input.ClaimedSigningTime is { } ct && (ct < cert.NotBefore || ct > cert.NotAfter))
            {
                Warnings.Add("The claimed signing time is outside the signing certificate's validity period.");
            }

            if (sigProblem is not null)
            {
                Block("SignatureAcceptanceValidation", ValidationIndication.Indeterminate, ValidationSubIndication.SigConstraintsFailure, sigProblem, Clause);
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.SigConstraintsFailure, sigProblem);
            }

            if (Input.SignaturePolicy?.Identifier is { } pid && _policy.KnownSignaturePolicies is { } known && !known.Contains(pid))
            {
                string why = $"The signature names the policy {pid}, which this validation does not have.";
                Constraint("SignaturePolicy", string.Join(", ", known), ValidationIndication.Indeterminate, why, "EN 319 102-1 §5.2.8.4.1");
                Block("SignatureAcceptanceValidation", ValidationIndication.Indeterminate, ValidationSubIndication.SignaturePolicyNotAvailable, why, Clause);
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.SignaturePolicyNotAvailable, why);
            }

            Block("SignatureAcceptanceValidation", ValidationIndication.TotalPassed, ValidationSubIndication.None, string.Empty, Clause);
            return BasicOutcome.Passed(cert, null);
        }

        // §5.4 and §5.6.2.3: every token, latest first, so a token's own control time is the earliest proof that a later one gives it.
        internal Poe EvaluateTimeStamps(SignatureValidationResult result)
        {
            int n = Input.TimeStamps.Count;
            var results = new TimeStampResult[n];
            var controls = new DateTimeOffset[n];
            Array.Fill(controls, _validationTime);
            foreach (ExternalProofOfExistence e in Input.ExternalProofs)
            {
                if (e.CoversSignature && e.Time <= _validationTime + _policy.ClockSkew)
                {
                    _poe.Signature = e.Time < _poe.Signature ? e.Time : _poe.Signature;
                    _poe.SignatureProven = true;
                }

                if (e.CoversValidationData && e.Time < _poe.ValidationData)
                {
                    _poe.ValidationData = e.Time;
                }
            }

            for (int i = n - 1; i >= 0; i--)
            {
                TimeStampEvidence ts = Input.TimeStamps[i];
                if (_process == ValidationProcess.WithTime && ts.Kind == TimeStampKind.Archive)
                {
                    var skipped = new TimeStampResult(ts.Name, ts.Kind) { Reason = "Archive time-stamps are outside the validation process with time (EN 319 102-1 §5.5)." };
                    results[i] = skipped;
                    continue;
                }

                TimeStampResult r = TimeStampChecker.Check(ts, _policy, _pool, Revocation, controls[i], _validationTime);
                results[i] = r;
                Block("TimeStampValidation", r.Indication, r.SubIndication, $"{ts.Name}: {r.Reason}", "EN 319 102-1 §5.4");
                if (!r.IsValid || r.GenerationTime is not { } gen)
                {
                    continue;
                }

                if (ts.Kind == TimeStampKind.Content)
                {
                    _contentTime = _contentTime is null || gen > _contentTime ? gen : _contentTime;
                }

                if (ts.CoversSignature)
                {
                    _poe.Signature = gen < _poe.Signature ? gen : _poe.Signature;
                    _poe.SignatureProven = true;
                }

                if (ts.CoversValidationData && gen < _poe.ValidationData)
                {
                    _poe.ValidationData = gen;
                }

                if (ts.CoversPreviousTimeStamps)
                {
                    for (int j = 0; j < i; j++)
                    {
                        if (ts.CoveredTimeStamps?.Contains(Input.TimeStamps[j]) != false)
                        {
                            controls[j] = gen < controls[j] ? gen : controls[j];
                        }
                    }
                }
            }

            TimeStampResults.AddRange(results);
            result.TimeStamps = results;
            Block("POEExtraction", ValidationIndication.TotalPassed, ValidationSubIndication.None,
                _poe.SignatureProven ? $"The signature is proven to exist at {_poe.Signature.ToString("u", CultureInfo.InvariantCulture)}." : "No proof of existence earlier than the validation time.", "EN 319 102-1 §5.6.2.3");
            return _poe;
        }

        // §5.2.8.4.2.5: a content time-stamp precedes the signature, so no signature time-stamp may be older than it; archive time-stamps follow each other.
        internal BasicOutcome? CheckTimeStampOrder(SignatureValidationResult result)
        {
            DateTimeOffset? lastContent = null;
            DateTimeOffset? firstSignature = null;
            DateTimeOffset? lastArchive = null;
            foreach (TimeStampResult r in result.TimeStamps)
            {
                if (!r.IsValid || r.GenerationTime is not { } gen)
                {
                    continue;
                }

                switch (r.Kind)
                {
                    case TimeStampKind.Content:
                        lastContent = lastContent is null || gen > lastContent ? gen : lastContent;
                        break;
                    case TimeStampKind.Signature or TimeStampKind.SignatureAndReferences:
                        firstSignature = firstSignature is null || gen < firstSignature ? gen : firstSignature;
                        break;
                    default:
                        if (lastArchive is { } la && gen < la)
                        {
                            return Order("An archive time-stamp is older than the archive time-stamp before it.");
                        }

                        lastArchive = gen;
                        break;
                }
            }

            if (lastContent is { } c && firstSignature is { } s && s < c)
            {
                return Order("A signature time-stamp is older than a content time-stamp.");
            }

            if (firstSignature is { } fs && lastArchive is { } a0 && a0 < fs)
            {
                return Order("An archive time-stamp is older than the signature time-stamp.");
            }

            return null;

            BasicOutcome Order(string why)
            {
                Block("TimeStampValidation", ValidationIndication.Indeterminate, ValidationSubIndication.TimestampOrderFailure, why, "EN 319 102-1 §5.2.8.4.2.5");
                return new BasicOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.TimestampOrderFailure, why);
            }
        }
    }
}
