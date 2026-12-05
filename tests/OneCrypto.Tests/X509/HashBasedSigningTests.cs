using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.X509;

/// <summary>HSS/LMS (RFC 9708) and XMSS/XMSS^MT (RFC 9802) in certificates and CMS, signed through the state store.</summary>
public class HashBasedSigningTests
{
    private static readonly byte[] Doc = "hash-based test content"u8.ToArray();

    public static TheoryData<string> Kinds => ["hss", "xmss", "xmssmt"];

    private static ISigningKey NewKey(string kind, out IDisposable owner)
    {
        var store = new InMemorySignatureStateStore();
        switch (kind)
        {
            case "hss":
                HssPrivateKey h = HssPrivateKey.Generate([new LmsParameters(LmsType.Sha256M32H5, LmotsType.Sha256N32W4)], store);
                owner = h;
                return PrivateKey.FromHss(h);
            case "xmss":
                XmssPrivateKey x = XmssPrivateKey.Generate(XmssType.Sha2H10N256, store);
                owner = x;
                return PrivateKey.FromXmss(x);
            default:
                XmssMtPrivateKey m = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D2N256, store);
                owner = m;
                return PrivateKey.FromXmssMt(m);
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void CertificateAndCmsSignaturesVerifyAndTamperingIsRejected(string kind)
    {
        ISigningKey key = NewKey(kind, out IDisposable owner);
        using (owner)
        {
            Certificate cert = CmsKeys.SelfSigned("hash-based " + kind, X509Signer.FromKey(key));
            SignatureVerification v = cert.VerifySignature(cert.PublicKey);
            Assert.True(v.IsValid, v.Reason);
            Assert.Equal(kind == "hss" ? "RFC 9708" : "RFC 9802", v.Reference);

            SignedData sd = SignedData.Create(Doc, [new CmsSignerSpec { Certificate = cert, Key = key }]);
            Assert.True(sd.Verify(new SignedDataVerifyOptions { ReferenceTime = CmsKeys.SigningTime }).IsValid);

            byte[] bad = cert.Encoded.ToArray();
            bad[^3] ^= 1;
            Assert.False(Certificate.TryParse(bad, out Certificate? c) && c!.VerifySignature(cert.PublicKey).IsValid);
        }
    }

    [Fact]
    public void AnExhaustedStateStoreStopsSigningAndReleasesNoSignature()
    {
        var store = new InMemorySignatureStateStore();
        using HssPrivateKey h = HssPrivateKey.Generate([new LmsParameters(LmsType.Sha256M32H5, LmotsType.Sha256N32W4)], store);
        ISigningKey key = PrivateKey.FromHss(h);
        SignatureSpec spec = SignatureSpec.HashBased();
        for (int i = 0; i < 32; i++)
        {
            key.Sign(Doc, spec); // a height-5 tree has 32 one-time leaves
        }

        Assert.Throws<SignatureStateExhaustedException>(() => key.Sign(Doc, spec));
    }
}
