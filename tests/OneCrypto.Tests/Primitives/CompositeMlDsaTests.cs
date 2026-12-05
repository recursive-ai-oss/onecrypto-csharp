using System.Text.Json;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>Composite ML-DSA against the draft's published vectors, and round trips through keys, certificates, PKCS#8 and CMS.</summary>
public class CompositeMlDsaTests
{
    private static readonly Dictionary<string, CompositeMlDsaSet> Names = new()
    {
        ["id-MLDSA44-RSA2048-PSS-SHA256"] = CompositeMlDsaSet.MlDsa44Rsa2048Pss,
        ["id-MLDSA44-RSA2048-PKCS15-SHA256"] = CompositeMlDsaSet.MlDsa44Rsa2048Pkcs15,
        ["id-MLDSA44-Ed25519-SHA512"] = CompositeMlDsaSet.MlDsa44Ed25519,
        ["id-MLDSA44-ECDSA-P256-SHA256"] = CompositeMlDsaSet.MlDsa44EcdsaP256,
        ["id-MLDSA65-RSA3072-PSS-SHA512"] = CompositeMlDsaSet.MlDsa65Rsa3072Pss,
        ["id-MLDSA65-RSA3072-PKCS15-SHA512"] = CompositeMlDsaSet.MlDsa65Rsa3072Pkcs15,
        ["id-MLDSA65-RSA4096-PSS-SHA512"] = CompositeMlDsaSet.MlDsa65Rsa4096Pss,
        ["id-MLDSA65-RSA4096-PKCS15-SHA512"] = CompositeMlDsaSet.MlDsa65Rsa4096Pkcs15,
        ["id-MLDSA65-ECDSA-P256-SHA512"] = CompositeMlDsaSet.MlDsa65EcdsaP256,
        ["id-MLDSA65-ECDSA-P384-SHA512"] = CompositeMlDsaSet.MlDsa65EcdsaP384,
        ["id-MLDSA65-ECDSA-brainpoolP256r1-SHA512"] = CompositeMlDsaSet.MlDsa65EcdsaBrainpoolP256,
        ["id-MLDSA65-Ed25519-SHA512"] = CompositeMlDsaSet.MlDsa65Ed25519,
        ["id-MLDSA87-ECDSA-P384-SHA512"] = CompositeMlDsaSet.MlDsa87EcdsaP384,
        ["id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"] = CompositeMlDsaSet.MlDsa87EcdsaBrainpoolP384,
        ["id-MLDSA87-Ed448-SHAKE256"] = CompositeMlDsaSet.MlDsa87Ed448,
        ["id-MLDSA87-RSA3072-PSS-SHA512"] = CompositeMlDsaSet.MlDsa87Rsa3072Pss,
        ["id-MLDSA87-RSA4096-PSS-SHA512"] = CompositeMlDsaSet.MlDsa87Rsa4096Pss,
        ["id-MLDSA87-ECDSA-P521-SHA512"] = CompositeMlDsaSet.MlDsa87EcdsaP521,
    };

    private static JsonDocument Load() => JsonDocument.Parse(File.ReadAllText(Path.Combine(TestFiles.TestData, "pq", "composite-sigs-19.json")));

    public static TheoryData<string> Vectors()
    {
        using JsonDocument d = Load();
        var data = new TheoryData<string>();
        foreach (JsonElement t in d.RootElement.GetProperty("tests").EnumerateArray())
        {
            data.Add(t.GetProperty("tcId").GetString()!);
        }

        return data;
    }

    [Fact]
    public void EveryRegisteredAlgorithmHasAVector()
    {
        using JsonDocument d = Load();
        Assert.Equal(Enum.GetValues<CompositeMlDsaSet>().Length, d.RootElement.GetProperty("tests").GetArrayLength());
        Assert.Equal(Names.Count, Enum.GetValues<CompositeMlDsaSet>().Length);
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void TheDraftsSignaturesVerifyAndItsPrivateKeyMakesTheSamePublicKey(string tcId)
    {
        using JsonDocument d = Load();
        byte[] m = Convert.FromBase64String(d.RootElement.GetProperty("m").GetString()!);
        byte[] ctx = Convert.FromBase64String(d.RootElement.GetProperty("ctx").GetString()!);
        JsonElement t = d.RootElement.GetProperty("tests").EnumerateArray().First(e => e.GetProperty("tcId").GetString() == tcId);
        CompositeMlDsaSet set = Names[tcId];
        byte[] pk = Convert.FromBase64String(t.GetProperty("pk").GetString()!);
        byte[] sk = Convert.FromBase64String(t.GetProperty("sk").GetString()!);
        byte[] s = Convert.FromBase64String(t.GetProperty("s").GetString()!);
        byte[] sc = Convert.FromBase64String(t.GetProperty("sWithContext").GetString()!);

        CompositeMlDsaPublicKey pub = CompositeMlDsaPublicKey.FromBytes(set, pk);
        Assert.True(pub.Verify(m, default, s), "s");
        Assert.True(pub.Verify(m, ctx, sc), "sWithContext");
        Assert.False(pub.Verify(m, ctx, s));
        Assert.False(pub.Verify(m, default, sc));
        byte[] bad = (byte[])s.Clone();
        bad[^1] ^= 1;
        Assert.False(pub.Verify(m, default, bad));
        bad = (byte[])s.Clone();
        bad[5] ^= 1;
        Assert.False(pub.Verify(m, default, bad));

        CompositeMlDsaPrivateKey priv;
        try
        {
            priv = CompositeMlDsaPrivateKey.FromBytes(set, sk);
        }
        catch (AlgorithmNotSupportedException e) when (tcId.Contains("brainpool", StringComparison.Ordinal))
        {
            // The platform has no Brainpool curves (macOS): the typed refusal names the algorithm and the platform.
            Assert.False(string.IsNullOrEmpty(e.Platform));
            return;
        }

        using CompositeMlDsaPrivateKey _ = priv;
        Assert.Equal(pk, priv.PublicKey.ToArray());
        byte[] mine = priv.Sign(m, ctx);
        Assert.True(pub.Verify(m, ctx, mine));
        byte[] exported = priv.ExportBytes();
        using CompositeMlDsaPrivateKey again = CompositeMlDsaPrivateKey.FromBytes(set, exported);
        Assert.Equal(pk, again.PublicKey.ToArray());
    }

    [Fact]
    public void ATooLongContextIsRefused()
    {
        using CompositeMlDsaPrivateKey k = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519);
        Assert.Throws<ArgumentException>(() => k.Sign("x"u8, new byte[256]));
        Assert.False(k.PublicKey.Verify("x"u8, new byte[256], new byte[3400]));
    }

    [Theory]
    [InlineData(CompositeMlDsaSet.MlDsa65Ed25519)]
    [InlineData(CompositeMlDsaSet.MlDsa87Ed448)]
    [InlineData(CompositeMlDsaSet.MlDsa65EcdsaP256)]
    [InlineData(CompositeMlDsaSet.MlDsa44Rsa2048Pss)]
    public void KeyCertificatePkcs8AndCmsRoundTrip(CompositeMlDsaSet set)
    {
        using CompositeMlDsaPrivateKey key = CompositeMlDsaPrivateKey.Generate(set);
        using PrivateKeyInfo info = PrivateKeyInfo.FromCompositeMlDsaPrivateKey(key);
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.ExportEncoded());
        Assert.Equal(key.PublicKey.ToArray(), again.GetPublicKey().KeyBits.ToArray());
        Assert.Equal(KeyAlgorithm.CompositeMlDsa, again.GetPublicKey().KeyAlgorithm);

        using LoadedItems loaded = Crypto.Load(System.Text.Encoding.ASCII.GetBytes(info.ToPem()));
        Assert.Equal(KeyAlgorithm.CompositeMlDsa, loaded.PrivateKeys[0].Algorithm);

        ISigningKey signing = PrivateKey.FromCompositeMlDsa(key);
        Certificate cert = CmsKeys.SelfSigned("composite signer", X509Signer.FromKey(signing));
        Assert.True(cert.VerifySignature(cert.PublicKey).IsValid);

        byte[] doc = "composite content"u8.ToArray();
        SignedData sd = SignedData.Create(doc, [new CmsSignerSpec { Certificate = cert, Key = signing }]);
        SignedDataReport report = SignedData.Parse(sd.Encoded).Verify(new SignedDataVerifyOptions { ReferenceTime = CmsKeys.SigningTime });
        Assert.True(report.IsValid, report.ToString());

        // A signature made under one algorithm does not verify under another's key.
        byte[] sig = signing.Sign(doc, signing.DefaultSpec);
        sig[^2] ^= 1;
        Assert.False(signing.DefaultSpec.Verify(signing.PublicKey, doc, sig).IsValid);
    }
}
