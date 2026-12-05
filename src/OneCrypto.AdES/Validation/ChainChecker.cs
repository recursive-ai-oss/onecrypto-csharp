using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Validation;

/// <summary>The outcome of the X.509 certificate validation building block (EN 319 102-1 §5.2.6).</summary>
internal sealed record ChainOutcome(
    ValidationIndication Indication,
    ValidationSubIndication Sub,
    string Reason,
    ValidationReport Report,
    DateTimeOffset? RevocationTime);

/// <summary>Runs core's RFC 5280 validator at a control time and translates its per-rule report into the sub-indications of EN 319 102-1 §5.2.6.4.</summary>
internal static class ChainChecker
{
    // §5.2.6.4 step 4: the chain is validated with RFC 5280 §6.1 except for the validity of the signing certificate, which step 7 checks and
    // reports on its own (OUT_OF_BOUNDS_*). Core reports validity as one rule among the others, so the translation below picks the most
    // informative failure rather than the first.
    internal static ChainOutcome Check(
        Certificate target,
        ValidationPolicy policy,
        IReadOnlyList<Certificate> pool,
        RevocationData? revocation,
        DateTimeOffset controlTime,
        DateTimeOffset validationTime,
        bool controlTimeIsProven,
        string? requiredEku,
        DateTimeOffset? contentTimeStamp = null)
    {
        var options = new ValidationOptions
        {
            TrustAnchors = policy.TrustSource.GetAnchors(controlTime),
            Intermediates = pool,
            ReferenceTime = controlTime,
            // The data were collected no later than the validation time; the past-time model accepts data issued at or after the control time.
            RevocationDataTime = validationTime,
            Revocation = revocation,
            RevocationRequired = policy.Revocation,
            UnknownRevocationIsFatal = true,
            RevocationModel = controlTime < validationTime ? RevocationModel.PastTime : RevocationModel.Current,
            Policy = policy.Crypto,
            RequiredExtendedKeyUsage = requiredEku,
            Limits = policy.Limits,
        };
        ValidationReport report = PathValidator.Validate(target, options);
        if (report.Verdict == ValidationVerdict.Valid)
        {
            return new ChainOutcome(ValidationIndication.TotalPassed, ValidationSubIndication.None, string.Empty, report, null);
        }

        PathReport? path = report.SelectedPath;
        if (path is null)
        {
            return new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.NoCertificateChainFound,
                "No chain from the signing certificate to a trust anchor could be built (RFC 4158 §2, EN 319 102-1 §5.2.6.4 step 2).", report, null);
        }

        int targetIndex = path.Certificates.Length - 1;
        var failures = new List<(int Index, RuleResult Result, CertificateReport Cert)>();
        for (int i = 0; i < path.Certificates.Length; i++)
        {
            foreach (RuleResult r in path.Certificates[i].Results)
            {
                if (r.Outcome is RuleOutcome.Fail or RuleOutcome.Indeterminate)
                {
                    failures.Add((i, r, path.Certificates[i]));
                }
            }
        }

        foreach (RuleResult r in path.PathResults)
        {
            if (r.Outcome is RuleOutcome.Fail or RuleOutcome.Indeterminate && r.Rule == ValidationRule.PathBuilding)
            {
                return new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.NoCertificateChainFound, r.Reason, report, null);
            }
        }

        // Revoked: §5.2.6.4 4b and 4d.
        foreach (var f in failures)
        {
            if (f.Result.Rule == ValidationRule.Revocation && f.Cert.Revocation.Status == RevocationStatus.Revoked)
            {
                DateTimeOffset? at = f.Cert.Revocation.RevocationTime;
                // EN 319 102-1 section 5.2.8.4.2 step 4a and 5.3.4: a revocation before the control time proves nothing, because a time-stamp only bounds the signing time from above.
                // The signature fails only when a content time-stamp, which precedes the signing, is itself later than the revocation; otherwise it stays *_NO_POE.
                bool proven = contentTimeStamp is { } content && at is not null && at.Value < content;
                if (f.Index == targetIndex)
                {
                    return proven
                        ? new ChainOutcome(ValidationIndication.TotalFailed, ValidationSubIndication.Revoked, $"The signing certificate was revoked at {at:u}, before the signature was proven to exist at {controlTime:u}.", report, at)
                        : new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.RevokedNoPoe, $"The signing certificate is revoked ({f.Cert.Revocation.Reason}) and nothing proves the signature existed before the revocation.", report, at);
                }

                return proven
                    ? new ChainOutcome(ValidationIndication.TotalFailed, ValidationSubIndication.Revoked, $"A CA certificate of the chain was revoked at {at:u}, before the signature was proven to exist.", report, at)
                    : new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.RevokedCaNoPoe, $"A CA certificate of the chain is revoked ({f.Cert.Revocation.Reason}) and nothing proves the signature existed before the revocation.", report, at);
            }
        }

        // Validity: §5.2.6.4 step 7.
        foreach (var f in failures)
        {
            if (f.Result.Rule == ValidationRule.Validity)
            {
                Certificate c = f.Cert.Certificate;
                bool expired = controlTime > c.NotAfter;
                if (controlTimeIsProven)
                {
                    return new ChainOutcome(ValidationIndication.TotalFailed, expired ? ValidationSubIndication.Expired : ValidationSubIndication.NotYetValid,
                        $"The signature was proven to exist at {controlTime:u}, outside the validity of a certificate of its chain ({c.NotBefore:u} to {c.NotAfter:u}).", report, null);
                }

                RevocationStatus status = path.Certificates[targetIndex].Revocation.Status;
                return status == RevocationStatus.Good
                    ? new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.OutOfBoundsNotRevoked, f.Result.Reason, report, null)
                    : new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.OutOfBoundsNoPoe, f.Result.Reason, report, null);
            }
        }

        foreach (var f in failures)
        {
            if (f.Result.Rule == ValidationRule.Revocation)
            {
                // §5.2.5 and §5.2.6.4 4a: no fresh revocation data (or none at all) is a reason to try again with more data, never a pass.
                return new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.TryLater, f.Result.Reason, report, null);
            }
        }

        foreach (var f in failures)
        {
            if (f.Result.Rule == ValidationRule.Algorithm)
            {
                return new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.CryptoConstraintsFailureNoPoe, f.Result.Reason, report, null);
            }
        }

        foreach (var f in failures)
        {
            if (f.Index == targetIndex && f.Result.Rule is ValidationRule.KeyUsage or ValidationRule.ExtendedKeyUsage)
            {
                return new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.ChainConstraintsFailure, f.Result.Reason, report, null);
            }
        }

        string why = failures.Count > 0 ? failures[0].Result.Reason : report.DecidingRule?.Reason ?? "The chain did not validate.";
        return new ChainOutcome(ValidationIndication.Indeterminate, ValidationSubIndication.CertificateChainGeneralFailure, why, report, null);
    }
}
