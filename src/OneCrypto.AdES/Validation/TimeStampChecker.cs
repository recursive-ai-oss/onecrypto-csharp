using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using PolicyReport = RecursiveAI.OneCrypto.Policy.PolicyReport;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Validation;

/// <summary>Validates one time-stamp token (EN 319 102-1 §5.4): format, message imprint, the authority's signature and chain at the control time, and the algorithms at that time.</summary>
internal static class TimeStampChecker
{
    private const string TstInfoContentType = "1.2.840.113549.1.9.16.1.4";

    internal static TimeStampResult Check(TimeStampEvidence ts, ValidationPolicy policy, IReadOnlyList<Certificate> pool, RevocationData? revocation, DateTimeOffset controlTime, DateTimeOffset validationTime)
    {
        var result = new TimeStampResult(ts.Name, ts.Kind) { ControlTime = controlTime };
        if (!SignedData.TryParse(ts.Token, out SignedData? token) || token is null || token.EncapsulatedContentType != TstInfoContentType || !token.HasEncapsulatedContent)
        {
            return Fail(result, ValidationSubIndication.FormatFailure, "The time-stamp is not a CMS SignedData holding a TSTInfo (RFC 3161 §2.4.2).");
        }

        TstInfo info;
        try
        {
            info = TstInfo.FromSignedData(token);
        }
        catch (TimeStampParseException e)
        {
            return Fail(result, ValidationSubIndication.FormatFailure, "The TSTInfo is malformed: " + e.Message);
        }

        result.GenerationTime = info.GenTime;
        if (token.Signers.Count != 1)
        {
            return Fail(result, ValidationSubIndication.FormatFailure, $"The token has {token.Signers.Count} signers; RFC 3161 §2.4.2 requires exactly one.");
        }

        // §5.4.4 and §5.2.7: the imprint is the hash the format says over the exact covered octets.
        if (!DigestNames.TryGetHashAlgorithmName(info.HashAlgorithm.Oid, out HashAlgorithmName hash))
        {
            return Fail(result, ValidationSubIndication.CryptoConstraintsFailureNoPoe, "The message imprint uses a hash this library does not know: " + info.HashAlgorithm.Oid, ValidationIndication.Indeterminate);
        }

        byte[] covered = ts.ComputeImprint(hash);
        if (covered.Length == 0 || !CryptographicOperations.FixedTimeEquals(covered, info.MessageImprint.Span))
        {
            return Fail(result, ValidationSubIndication.HashFailure, "The time-stamp's message imprint does not match the data it should cover.");
        }

        SignedDataReport sig = token.Verify(new SignedDataVerifyOptions
        {
            ExtraCertificates = pool,
            RequiredExtendedKeyUsage = KnownOids.TimeStamping,
            AnyOfKeyUsages = KeyUsages.DigitalSignature | KeyUsages.NonRepudiation,
        });
        Certificate? authority = sig.Signers.Count > 0 ? sig.Signers[0].Certificate : null;
        result.Authority = authority;
        if (authority is null)
        {
            return Fail(result, ValidationSubIndication.NoSigningCertificateFound, "The time-stamp authority's certificate is not in the token or the supplied certificates.", ValidationIndication.Indeterminate);
        }

        if (!sig.IsValid)
        {
            string why = sig.Signers[0].Checks.FirstOrDefault(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported)?.Reason ?? "The token's signature does not verify.";
            return Fail(result, ValidationSubIndication.SigCryptoFailure, why);
        }

        // The token must have been issued while the authority's certificate was valid (RFC 3161 §2.3).
        if (info.GenTime < authority.NotBefore)
        {
            return Fail(result, ValidationSubIndication.NotYetValid, "The token was generated before its authority's certificate was valid.");
        }

        if (info.GenTime > authority.NotAfter)
        {
            return Fail(result, ValidationSubIndication.Expired, "The token was generated after its authority's certificate expired.");
        }

        if (info.GenTime > validationTime + policy.ClockSkew)
        {
            return Fail(result, ValidationSubIndication.Generic, "The token claims a generation time after the validation time.", ValidationIndication.Indeterminate);
        }

        // §5.2.8: the algorithms must be reliable at the control time (the earliest time the token itself is proven to exist).
        SignerInfo signer = token.Signers[0];
        PolicyReport algs = policy.Crypto.CheckSignature(signer.SignatureAlgorithm, authority.PublicKey, CryptoUse.Verify, controlTime);
        PolicyDecision hashDecision = policy.Crypto.CheckHash(hash, CryptoUse.SignatureHash, controlTime);
        // A CMS signer names its hash in digestAlgorithm and may name only rsaEncryption as the signature algorithm, so the digest is judged too.
        PolicyDecision digestDecision = DigestNames.TryGetHashAlgorithmName(signer.DigestAlgorithm.Oid, out HashAlgorithmName signerHash)
            ? policy.Crypto.CheckHash(signerHash, CryptoUse.SignatureHash, controlTime)
            : hashDecision;
        if (algs.Verdict == PolicyVerdict.Rejected || hashDecision.Verdict == PolicyVerdict.Rejected || digestDecision.Verdict == PolicyVerdict.Rejected)
        {
            string why = algs.Verdict == PolicyVerdict.Rejected ? algs.Decisions.First(static d => d.Verdict == PolicyVerdict.Rejected).Reason
                : hashDecision.Verdict == PolicyVerdict.Rejected ? hashDecision.Reason : digestDecision.Reason;
            return Fail(result, ValidationSubIndication.CryptoConstraintsFailureNoPoe, "An algorithm of the time-stamp is not acceptable at " + controlTime.ToString("u", System.Globalization.CultureInfo.InvariantCulture) + ": " + why, ValidationIndication.Indeterminate);
        }

        // The token carries the authority's chain certificates (RFC 3161 certReq); they are untrusted material for building the path.
        Certificate[] chainPool = [.. pool, .. token.Certificates.Where(c => !pool.Contains(c))];
        ChainOutcome chain = ChainChecker.Check(authority, policy, chainPool, revocation, controlTime, validationTime, controlTime < validationTime, KnownOids.TimeStamping);
        result.Chain = chain.Report;
        if (chain.Indication != ValidationIndication.TotalPassed)
        {
            result.Indication = chain.Indication;
            result.SubIndication = chain.Sub;
            result.Reason = "The time-stamp authority's certificate chain: " + chain.Reason;
            return result;
        }

        // RFC 3161 §4: a hold or a withdrawal reported after the token does not count in the past-time model above, and does for a time-stamp authority.
        if (TimeStampRevocation.Find(chain.Report?.SelectedPath, chainPool, policy.TrustSource.GetAnchors(controlTime), info.GenTime, revocation, controlTime < validationTime ? controlTime : null, policy.Crypto, policy.Limits) is { } revoked)
        {
            result.Indication = ValidationIndication.Indeterminate;
            result.SubIndication = revoked.OfAuthority ? ValidationSubIndication.RevokedNoPoe : ValidationSubIndication.RevokedCaNoPoe;
            result.Reason = revoked.Reason;
            return result;
        }

        result.Indication = ValidationIndication.TotalPassed;
        result.SubIndication = ValidationSubIndication.None;
        return result;
    }

    private static TimeStampResult Fail(TimeStampResult r, ValidationSubIndication sub, string reason, ValidationIndication indication = ValidationIndication.TotalFailed)
    {
        r.Indication = indication;
        r.SubIndication = sub;
        r.Reason = reason;
        return r;
    }
}
