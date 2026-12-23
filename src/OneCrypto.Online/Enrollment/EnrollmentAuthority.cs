using System.Security.Cryptography;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>What the SCEP and CMP clients ask of a certificate before they let it answer for the CA.</summary>
internal static class EnrollmentAuthority
{
    /// <summary>id-kp-cmcCA (RFC 6402 §2.10; RFC 9810 §4.5).</summary>
    public const string CmcCa = "1.3.6.1.5.5.7.3.27";

    /// <summary>id-kp-cmcRA (RFC 6402 §2.10; RFC 9810 §4.5).</summary>
    public const string CmcRa = "1.3.6.1.5.5.7.3.28";

    /// <summary>Microsoft's certificate request agent, which the registration authority certificates of its SCEP service (NDES) carry.</summary>
    public const string CertificateRequestAgent = "1.3.6.1.4.1.311.20.2.1";

    private const int MaxCarried = 20;

    public static bool InDate(Certificate c, DateTimeOffset now) => now >= c.NotBefore && now <= c.NotAfter;

    public static bool Same(Certificate a, Certificate b) => a.Encoded.Span.SequenceEqual(b.Encoded.Span);

    /// <summary>A CA certificate: basicConstraints says so, and a key usage, when present, allows signing certificates (RFC 5280 §4.2.1.3, §4.2.1.9).</summary>
    public static bool IsCa(Certificate c) =>
        c.TryGetExtension(out BasicConstraints? b) && b?.IsCA == true
        && c.TryGetExtension(out KeyUsageExtension? u) && (u is null || u.Usages.HasFlag(KeyUsages.KeyCertSign));

    public static bool HasUsage(Certificate c, string first, string second) =>
        c.TryGetExtension(out ExtendedKeyUsage? e) && e is not null && e.Purposes.Any(o => o == first || o == second);

    /// <summary>False only when a key usage is present (or cannot be read) and lacks <paramref name="wanted"/>.</summary>
    public static bool KeyUsageAllows(Certificate c, KeyUsages wanted) =>
        c.TryGetExtension(out KeyUsageExtension? u) && (u is null || u.Usages.HasFlag(wanted));

    public static bool IssuedBy(Certificate c, IReadOnlyList<Certificate> issuers) =>
        issuers.Any(i => c.Issuer.Matches(i.Subject) && c.VerifySignature(i).IsValid);

    /// <summary>Adds to <paramref name="authorities"/> the CA certificates among <paramref name="candidates"/> that are in date and were issued under one of them.</summary>
    public static List<Certificate> Extend(IReadOnlyList<Certificate> authorities, IEnumerable<Certificate> candidates, DateTimeOffset now)
    {
        var grown = new List<Certificate>(authorities);
        List<Certificate> rest = [.. candidates.Where(c => IsCa(c) && InDate(c, now) && !grown.Any(g => Same(g, c))).Take(MaxCarried)];
        for (int i = 0; i < grown.Count; i++)
        {
            Certificate issuer = grown[i];
            List<Certificate> children = [.. rest.Where(c => IssuedBy(c, [issuer]))];
            grown.AddRange(children);
            rest.RemoveAll(children.Contains);
        }

        return grown;
    }

    /// <summary>A certificate in words for an error message: its subject and SHA-256 fingerprint.</summary>
    public static string Describe(Certificate c) => $"\"{c.Subject}\" (SHA-256 {Convert.ToHexString(c.ComputeFingerprint(HashAlgorithmName.SHA256))})";
}
