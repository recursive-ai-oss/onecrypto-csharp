using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES;

// EN 319 122-1 / 319 132-1 / 319 142-1 §6.3: B-LT carries revocation data for every certificate below the trust anchor, except one whose issuer
// states that none is published (RFC 9608 noRevAvail, ETSI EN 319 412-1 validity-assured short-term certificates).
internal static class RevocationCoverage
{
    private const string NoRevAvail = "2.5.29.56";
    private const string ValidityAssured = "0.4.0.194121.2.1";

    public static bool Has(Certificate certificate, Certificate issuer, IEnumerable<CertificateRevocationList> crls, IEnumerable<OcspBasicResponse> ocsp) =>
        certificate.Extensions.Find(NoRevAvail) is not null || certificate.Extensions.Find(ValidityAssured) is not null
        || crls.Any(c => c.Issuer.Matches(issuer.Subject)) || ocsp.Any(r => r.Responses.Any(s => s.CertId.Matches(certificate, issuer)));

    public static string Missing(Certificate certificate) =>
        $"No revocation data for {certificate.Subject} was supplied or found, so the signature cannot be raised to B-LT (ETSI baseline levels, clause 6.3).";
}
