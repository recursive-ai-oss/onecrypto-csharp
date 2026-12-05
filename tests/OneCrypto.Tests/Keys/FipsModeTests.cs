using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.Keys;

/// <summary>FIPS mode sends post-quantum operations to the platform and never falls back to the library's own implementation.</summary>
public class FipsModeTests
{
    private static readonly CryptoPolicy Fips = CryptoPolicy.Standard with { FipsMode = true };
    private static readonly DateTimeOffset At = CmsKeys.SigningTime;

    [Fact]
    public void SlhDsaVerificationUsesOurOwnCodeByDefaultAndThePlatformInFipsMode()
    {
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(SlhDsaVariant.Sha2128f);
        Certificate cert = CmsKeys.SelfSigned("slh fips", X509Signer.FromKey(PrivateKey.FromSlhDsa(key)));
        AlgorithmIdentifier alg = cert.SignatureAlgorithm;

        long before = PostQuantum.OwnCalls;
        Assert.True(cert.PublicKey.VerifySignature(alg, cert.TbsCertificate.Span, cert.Signature.Span, CryptoPolicy.Standard, At).IsValid);
        Assert.True(PostQuantum.OwnCalls > before, "the default path should use the library's own SLH-DSA");

        before = PostQuantum.OwnCalls;
        SignatureVerification v = cert.PublicKey.VerifySignature(alg, cert.TbsCertificate.Span, cert.Signature.Span, Fips, At);
        Assert.Equal(before, PostQuantum.OwnCalls);
        if (PlatformPostQuantum.SlhDsaSupported)
        {
            Assert.True(v.IsValid, v.Reason);
        }
        else
        {
            Assert.Equal(SignatureStatus.AlgorithmNotSupported, v.Status);
            Assert.Contains("SLH-DSA", v.Reason, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void MlKemEncapsulationInFipsModeIsThePlatformsOrATypedFailure()
    {
        using MlKemDecapsulationKey kem = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        using PrivateKeyInfo info = PrivateKeyInfo.FromMlKemDecapsulationKey(kem);
        Certificate cert = RecipientKit.Issue("kem fips", info.GetPublicKey(), KeyUsages.KeyEncipherment);
        byte[] content = "fips"u8.ToArray();

        long before = PostQuantum.OwnCalls;
        if (PlatformPostQuantum.MlKemSupported)
        {
            EnvelopedData ed = EnvelopedData.Parse(EnvelopedData.Create(content, [CmsRecipient.Kem(cert, CmsIdentifierKind.IssuerAndSerialNumber, Fips)]).Encoded);
            Assert.Equal(before, PostQuantum.OwnCalls);
            using CmsDecryptionKey dk = CmsDecryptionKey.FromMlKemDecapsulationKey(kem, cert);
            Assert.Equal(content, ed.Decrypt(dk));
        }
        else
        {
            AlgorithmNotSupportedException e = Assert.Throws<AlgorithmNotSupportedException>(
                () => EnvelopedData.Create(content, [CmsRecipient.Kem(cert, CmsIdentifierKind.IssuerAndSerialNumber, Fips)]));
            Assert.Equal("ML-KEM", e.Algorithm);
            Assert.Equal(before, PostQuantum.OwnCalls);
        }
    }
}
