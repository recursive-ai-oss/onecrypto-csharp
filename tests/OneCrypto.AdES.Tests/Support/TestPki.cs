using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests;

/// <summary>A generated test identity: a key and a certificate for it. Nothing here is a real key.</summary>
internal sealed class TestIdentity : IDisposable
{
    private readonly IDisposable? _owned;

    public TestIdentity(ISigningKey key, Certificate certificate, IDisposable? owned)
    {
        Key = key;
        Certificate = certificate;
        _owned = owned;
    }

    public ISigningKey Key { get; }

    public Certificate Certificate { get; }

    public PublicKeyInfo PublicKey => Key.PublicKey;

    public void Dispose()
    {
        Key.Dispose();
        _owned?.Dispose();
    }
}

internal static class TestPki
{
    public static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset End = new(2036, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    /// <summary>A self-signed CA certificate; the key is returned for signing leaves.</summary>
    public static (Certificate Root, X509Certificate2 Root2, RSA RootKey) CreateRoot(string name = "CN=Test Root CA")
    {
        RSA rsa = RSA.Create(2048);
        CertificateRequest req = new(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        X509Certificate2 c = req.CreateSelfSigned(Start, End);
        return (Certificate.FromX509Certificate2(c), c, rsa);
    }

    public static TestIdentity CreateLeaf(X509Certificate2 root, RSA rootKey, string kind = "ec", string name = "CN=Test Signer", DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        X509SignatureGenerator gen = X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1);
        byte[] serial = RandomNumberGenerator.GetBytes(8);
        serial[0] &= 0x7F;
        AsymmetricAlgorithm key = kind == "rsa" ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest req = key is RSA r
            ? new(name, r, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new(name, (ECDsa)key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        X509Certificate2 leaf = req.Create(root.SubjectName, gen, notBefore ?? Start, notAfter ?? End, serial);
        ISigningKey sk = key is RSA rr ? PrivateKey.FromRsa(rr, ownsKey: true) : PrivateKey.FromECDsa((ECDsa)key, ownsKey: true);
        return new TestIdentity(sk, Certificate.FromX509Certificate2(leaf), null);
    }

    public static TestIdentity CreateBare(string kind)
    {
        switch (kind)
        {
            case "ed25519":
                ISigningKey k = PrivateKey.FromEd25519(RecursiveAI.OneCrypto.Primitives.Ed25519PrivateKey.Generate(), ownsKey: true);
                return new TestIdentity(k, null!, null);
            case "rsa":
                return new TestIdentity(PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true), null!, null);
            case "rsapss":
                return new TestIdentity(PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true), null!, null);
            default:
                return new TestIdentity(PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true), null!, null);
        }
    }
}
