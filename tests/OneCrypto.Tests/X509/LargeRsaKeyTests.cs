using System.Security.Cryptography;
using OneCrypto.Tests.Validation;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;
using static OneCrypto.Tests.Validation.RNode;

namespace OneCrypto.Tests.X509;

// A 16384-bit RSA key in received data. Some platforms import it and some do not (macOS): where one does not, the signature cannot be checked there, which is
// reported and is never a valid result.
public class LargeRsaKeyTests
{
    private const int Bits = 16384;

    private static readonly PublicKeyInfo Key = UnheldRsaKey.Create(Bits);

    private static SignatureStatus Expected()
    {
        try
        {
            using RSA rsa = Key.ToRsa();
            return SignatureStatus.Invalid;
        }
        catch (CryptographicException)
        {
            return SignatureStatus.AlgorithmNotSupported;
        }
    }

    private static X509Signer Claiming() =>
        X509Signer.FromDelegate(SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256).ToAlgorithmIdentifier(Key), Key, _ => UnheldRsaKey.Signature(Bits));

    private static Certificate Issue(string name, PublicKeyInfo key, Certificate issuer, X509Signer signer, params Extension[] extensions) => CertificateBuilder.Create(
        new CertificateOptions { Subject = DistinguishedName.FromString("CN=" + name), PublicKey = key, NotBefore = Now.AddYears(-1), NotAfter = Now.AddYears(1), Extensions = extensions },
        issuer, signer);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASignatureCheckReportsWhatThePlatformCanDo(bool pss)
    {
        SignatureSpec spec = pss ? SignatureSpec.RsaPss(HashAlgorithmName.SHA256) : SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256);
        byte[] data = [1, 2, 3], signature = UnheldRsaKey.Signature(Bits);
        SignatureStatus expected = Expected();

        SignatureVerification whole = Key.VerifySignature(spec.ToAlgorithmIdentifier(Key), data, signature);
        Assert.Equal(expected, whole.Status);
        Assert.NotEmpty(whole.Reason);
        Assert.Equal(expected, spec.Verify(Key, data, signature).Status);
        Assert.Equal(expected, spec.VerifyDigest(Key, SHA256.HashData(data), signature).Status);
    }

    [Fact]
    public void ACertificateAndAListSignedWithItAreNotAccepted()
    {
        using RNode root = Make("Root", null, true), leafKey = Make("other", null, false);
        Certificate ca = Issue("CA", Key, root.Certificate, root.Signer, CaBasic, CaUsage);
        Certificate leaf = Issue("leaf", leafKey.Certificate.PublicKey, ca, Claiming());
        CertificateRevocationList list = RevocationListBuilder.Create(
            new RevocationListOptions { ThisUpdate = Now.AddDays(-1), NextUpdate = Now.AddDays(1), Number = 1 }, Claiming(), ca);
        var options = new ValidationOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)],
            Intermediates = [ca],
            ReferenceTime = Now,
            Revocation = new RevocationData { Crls = [list] },
        };

        Assert.False(PathValidator.Validate(leaf, options).IsValid);
        Assert.False(list.VerifySignature(ca).IsValid);
        _ = ChainDiagnostics.Compare(leaf, options, PathValidator.Validate(leaf, options));
        _ = ca.TryToX509Certificate2(out _);
    }

    [Fact]
    public void ASignedMessageByItIsNotAccepted()
    {
        using RNode root = Make("Root", null, true);
        Certificate signer = Issue("signer", Key, root.Certificate, root.Signer);
        SignedData message = SignedData.Create([1, 2, 3], [new CmsSignerSpec { Certificate = signer, Signer = Claiming() }]);

        SignedDataReport report = message.Verify(new SignedDataVerifyOptions
        {
            Chain = new ValidationOptions { TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)], ReferenceTime = Now },
        });

        Assert.False(report.IsValid);
    }

    [Fact]
    public void ItIsReadAsAnSshKeyAndVerifiesNothing()
    {
        SshPublicKey ssh = SshPublicKey.FromPublicKeyInfo(Key);
        Assert.Equal(Bits, ssh.KeySizeBits);
        Assert.True(ssh.ToPublicKeyInfo().KeyBits.Span.SequenceEqual(Key.KeyBits.Span));

        using var blob = new MemoryStream();
        foreach (byte[] part in new[] { "rsa-sha2-256"u8.ToArray(), UnheldRsaKey.Signature(Bits) })
        {
            byte[] length = BitConverter.GetBytes(part.Length);
            Array.Reverse(length);
            blob.Write(length);
            blob.Write(part);
        }

        Assert.Equal(SshSignatureStatus.Invalid, ssh.VerifySignature(new byte[] { 1, 2, 3 }, blob.ToArray(), ["rsa-sha2-256"]).Status);
    }
}
