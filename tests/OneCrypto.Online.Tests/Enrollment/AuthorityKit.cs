using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>A test CA with the signer it issues with.</summary>
internal sealed record TestCa(CertificateAuthority Issuance, X509Signer Signer)
{
    public Certificate Certificate => Issuance.Certificate;
}

/// <summary>Certificates for the tests of who may answer for a CA.</summary>
internal static class AuthorityKit
{
    public const string CmcCa = "1.3.6.1.5.5.7.3.27";
    public const string CmcRa = "1.3.6.1.5.5.7.3.28";
    public const string RequestAgent = "1.3.6.1.4.1.311.20.2.1";
    public const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    public const KeyUsages RaUsage = KeyUsages.DigitalSignature | KeyUsages.KeyEncipherment;

    public static TestCa Root(string name)
    {
        X509Signer signer = X509Signer.FromRsa(RSA.Create(2048), HashAlgorithmName.SHA256);
        return new(CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=" + name), signer, DateTimeOffset.UtcNow.AddDays(-30), TimeSpan.FromDays(3650)), signer);
    }

    public static TestCa Intermediate(TestCa parent, string name)
    {
        X509Signer signer = X509Signer.FromRsa(RSA.Create(2048), HashAlgorithmName.SHA256);
        Certificate certificate = parent.Issuance.Issue(signer.PublicKey, DistinguishedName.Parse("CN=" + name), new CertificateIssueOptions { Profile = CertificateProfile.Intermediate, NotBefore = DateTimeOffset.UtcNow.AddHours(-1), Validity = TimeSpan.FromDays(700) });
        return new(new CertificateAuthority(certificate, signer), signer);
    }

    /// <summary>An end-entity certificate of <paramref name="issuer"/> (self-signed when null) with the given usages.</summary>
    public static (Certificate Certificate, RSA Key) Leaf(TestCa? issuer, string name, string? purpose = null, KeyUsages usage = RaUsage, bool expired = false)
    {
        var key = RSA.Create(2048);
        X509Signer own = X509Signer.FromRsa(key, HashAlgorithmName.SHA256);
        var extensions = new List<Extension> { Extension.Create(new KeyUsageExtension(usage), true) };
        if (purpose is not null)
        {
            extensions.Add(Extension.Create(new ExtendedKeyUsage([purpose]), false));
        }

        var options = new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=" + name),
            PublicKey = own.PublicKey,
            NotBefore = DateTimeOffset.UtcNow.AddDays(-10),
            NotAfter = DateTimeOffset.UtcNow.AddDays(expired ? -1 : 100),
            Extensions = extensions,
        };
        Certificate certificate = issuer is null
            ? CertificateBuilder.CreateSelfSigned(options, own)
            : CertificateBuilder.Create(options, issuer.Certificate, issuer.Signer);
        return (certificate, key);
    }
}
