using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.Pkcs;

public class PolicyAndEncodingRuleTests
{
    [Fact]
    public void ASha1CertificateSignatureIsJudgedAsAPkiSignature()
    {
        using var rsa = RSA.Create(2048);
        var from = new DateTimeOffset(2015, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Certificate certificate = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Create((KnownOids.CommonName, "sha1")),
            NotBefore = from,
            NotAfter = from.AddYears(20),
            SerialNumber = new byte[] { 1 },
        }, X509Signer.FromRsa(rsa, HashAlgorithmName.SHA1), CryptoPolicy.Permissive);

        // Refused from 2017 for certificates, although a message signature with SHA-1 is only flagged until 2031.
        SignatureVerification v = certificate.VerifySignature(certificate.PublicKey, CryptoPolicy.Standard, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.Equal(SignatureStatus.PolicyRejected, v.Status);
        Assert.True(certificate.VerifySignature(certificate.PublicKey, CryptoPolicy.Standard, new DateTimeOffset(2016, 1, 1, 0, 0, 0, TimeSpan.Zero)).IsValid);
    }

    [Fact]
    public void APbmac1KeyShorterThanTwentyOctetsIsMalformed()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using PrivateKeyInfo key = PrivateKeyInfo.Parse(ec.ExportPkcs8PrivateKey());
        Certificate certificate = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Create((KnownOids.CommonName, "p12")),
            NotBefore = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero),
            NotAfter = new DateTimeOffset(2040, 1, 1, 0, 0, 0, TimeSpan.Zero),
            SerialNumber = new byte[] { 1 },
        }, X509Signer.FromECDsa(ec));
        var options = new Pkcs12WriteOptions { Encryption = new Pbes2Options { Iterations = 1000 }, MacIterations = 1000, Mac = Pkcs12MacKind.Pbmac1 };
        byte[] file = Pkcs12File.Create(key, certificate, null, "pw", "k", options).Encoded.ToArray();
        // PBKDF2-params of the MAC: iterations 1000 (02 02 03E8), then keyLength 32 (02 01 20).
        int at = file.AsSpan().LastIndexOf((ReadOnlySpan<byte>)[0x02, 0x02, 0x03, 0xE8, 0x02, 0x01, 0x20]);
        Assert.True(at > 0);
        file[at + 6] = 0x01;

        Assert.Equal(PkcsStatus.Malformed, Pkcs12File.Parse(file).VerifyMac("pw"));
    }

    [Fact]
    public void ABerPrivateKeyGivesADerPublicKey()
    {
        using var key = RecursiveAI.OneCrypto.Primitives.Ed25519PrivateKey.Generate();
        using PrivateKeyInfo der = PrivateKeyInfo.Parse(Ed25519Pkcs8(key, longForm: false));
        using PrivateKeyInfo ber = PrivateKeyInfo.Parse(Ed25519Pkcs8(key, longForm: true));

        Assert.Equal(der.GetPublicKey().Encoded.ToArray(), ber.GetPublicKey().Encoded.ToArray());
    }

    // OneAsymmetricKey (RFC 5958) with its publicKey; the long form writes the algorithm identifier's length in two octets (BER).
    private static byte[] Ed25519Pkcs8(RecursiveAI.OneCrypto.Primitives.Ed25519PrivateKey key, bool longForm)
    {
        byte[] seed = new byte[32];
        key.ExportSeed(seed);
        byte[] algorithm = longForm ? [0x30, 0x81, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70] : [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
        byte[] body = [0x02, 0x01, 0x01, .. algorithm, 0x04, 0x22, 0x04, 0x20, .. seed, 0x81, 0x21, 0x00, .. key.PublicKey.ToArray()];
        return [0x30, (byte)body.Length, .. body];
    }
}
