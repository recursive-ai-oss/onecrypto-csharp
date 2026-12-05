using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.X509;

/// <summary>SLH-DSA keys, certificates and CMS signatures made by the library, checked by itself and by OpenSSL.</summary>
public class SlhDsaSigningTests
{
    private static readonly byte[] Doc = "slh-dsa test content"u8.ToArray();

    [Theory]
    [InlineData(SlhDsaVariant.Sha2128f)]
    [InlineData(SlhDsaVariant.Shake192f)]
    public void Pkcs8RoundTripsAndOpenSslReadsOurKey(SlhDsaVariant set)
    {
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        using PrivateKeyInfo info = PrivateKeyInfo.FromSlhDsaPrivateKey(key);
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.ExportEncoded());
        using SlhDsaPrivateKey back = again.ToSlhDsaPrivateKey();
        Assert.Equal(key.PublicKey.ToArray(), back.PublicKey.ToArray());
        Assert.Equal(key.PublicKey.ToArray(), again.GetPublicKey().KeyBits.ToArray());

        string name = SlhDsaScheme.GetName(set);
        OpenSslTool.RequireOrSkip();
        Assert.SkipUnless(OpenSslTool.Has(name), "openssl lacks " + name);
        string dir = ToolRunner.TempDir("slh-pkcs8");
        string path = Path.Combine(dir, "k.pem");
        File.WriteAllText(path, info.ToPem());
        string spki = OpenSslTool.Run("pkey", "-in", path, "-pubout").Output.Replace("\r", string.Empty, StringComparison.Ordinal).Trim();
        Assert.Equal(RecursiveAI.OneCrypto.Pem.PemCodec.Write("PUBLIC KEY", info.GetPublicKey().Encoded.Span).Trim(), spki);
    }

    [Fact]
    public void OurCertificateAndCmsSignatureVerifyInOurselvesAndInOpenSsl()
    {
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(SlhDsaVariant.Sha2128f);
        ISigningKey signing = PrivateKey.FromSlhDsa(key);
        Certificate cert = CmsKeys.SelfSigned("slh signer", X509Signer.FromKey(signing));
        Assert.True(cert.VerifySignature(cert.PublicKey).IsValid);

        SignedData sd = SignedData.Create(Doc, [new CmsSignerSpec { Certificate = cert, Key = signing }]);
        SignedDataReport report = sd.Verify(new SignedDataVerifyOptions { ReferenceTime = CmsKeys.SigningTime });
        Assert.True(report.IsValid, report.ToString());

        OpenSslTool.RequireOrSkip();
        Assert.SkipUnless(OpenSslTool.Has("SLH-DSA-SHA2-128f"), "openssl lacks SLH-DSA");
        string dir = ToolRunner.TempDir("slh-sign");
        File.WriteAllText(Path.Combine(dir, "c.pem"), cert.ToPem());
        (int vc, string vo) = OpenSslTool.RunIn(dir, "verify", "-no_check_time", "-CAfile", "c.pem", "c.pem");
        Assert.True(vc == 0, vo);
        File.WriteAllBytes(Path.Combine(dir, "m.der"), sd.Encoded.ToArray());
        (int code, string output) = OpenSslTool.RunIn(dir, "cms", "-verify", "-inform", "DER", "-in", "m.der", "-noverify", "-binary", "-out", "o.bin");
        Assert.True(code == 0, output);
        Assert.Equal(Doc, File.ReadAllBytes(Path.Combine(dir, "o.bin")));
    }

    [Fact]
    public void ACorruptedSignatureIsRejected()
    {
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(SlhDsaVariant.Sha2128f);
        ISigningKey signing = PrivateKey.FromSlhDsa(key);
        byte[] sig = signing.Sign(Doc, SignatureSpec.SlhDsa());
        Assert.True(SignatureGlue_Verify(signing, sig, Doc));
        sig[10] ^= 1;
        Assert.False(SignatureGlue_Verify(signing, sig, Doc));
    }

    private static bool SignatureGlue_Verify(ISigningKey key, byte[] sig, byte[] data) =>
        key.PublicKey.VerifySignature(SignatureSpec.SlhDsa().ToAlgorithmIdentifier(key.PublicKey), data, sig).IsValid;
}
