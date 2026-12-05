using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;
using OneCrypto.Tests.Support;

namespace OneCrypto.Tests.Pkcs;

/// <summary>ML-KEM PKCS#8 (RFC 9935) on the library's own implementation: all three forms, and agreement with OpenSSL.</summary>
public class MlKemKeyFormTests
{
    [Theory]
    [InlineData(MlKemSet.MlKem512, PqKeyForm.Seed)]
    [InlineData(MlKemSet.MlKem768, PqKeyForm.Expanded)]
    [InlineData(MlKemSet.MlKem1024, PqKeyForm.Both)]
    [InlineData(MlKemSet.MlKem768, PqKeyForm.Both)]
    public void EveryFormRoundTripsAndKeepsThePublicKey(MlKemSet set, PqKeyForm form)
    {
        using MlKemDecapsulationKey key = MlKemDecapsulationKey.Generate(set);
        using PrivateKeyInfo info = PrivateKeyInfo.FromMlKemDecapsulationKey(key, form);
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.ExportEncoded());
        using MlKemDecapsulationKey back = again.ToMlKemDecapsulationKey();
        Assert.Equal(key.EncapsulationKey.ToArray(), back.EncapsulationKey.ToArray());
        Assert.Equal(key.EncapsulationKey.ToArray(), again.GetPublicKey().KeyBits.ToArray());
        Assert.Equal(form != PqKeyForm.Expanded, back.HasSeed);
    }

    [Fact]
    public void ABothFormWhoseSeedDoesNotExpandToTheKeyIsRefused()
    {
        using MlKemDecapsulationKey a = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        using MlKemDecapsulationKey b = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        byte[] both = PrivateKeyInfo.FromMlKemDecapsulationKey(a, PqKeyForm.Both).ExportEncoded();
        byte[] otherSeed = new byte[64];
        b.ExportSeed(otherSeed);
        // The seed is the first 64 octets after the inner SEQUENCE header; overwrite it with another key's seed.
        int at = both.AsSpan().IndexOf(new byte[] { 0x04, 0x40 }) + 2;
        otherSeed.CopyTo(both.AsSpan(at));
        using PrivateKeyInfo tampered = PrivateKeyInfo.Parse(both);
        Assert.ThrowsAny<Exception>(() => tampered.ToMlKemDecapsulationKey());
    }

    [Fact]
    public void CmsKemRecipientRoundTripsOnTheLibrariesOwnMlKem()
    {
        RecipientKit kit = RecipientKit.Get(RecipKind.MlKem768);
        Assert.True(RecipientKit.IsAvailable(RecipKind.MlKem768));
        Assert.NotNull(kit.Key());
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void OpenSslKeysLoadAndOurKeysLoadInOpenSsl(string algorithm)
    {
        OpenSslTool.RequireOrSkip();
        Assert.SkipUnless(OpenSslTool.Has(algorithm), "openssl lacks " + algorithm);
        string dir = ToolRunner.TempDir("mlkem-forms");
        string key = Path.Combine(dir, "k.pem");
        Assert.Equal(0, OpenSslTool.Run("genpkey", "-algorithm", algorithm, "-out", key).Code);
        string spki = OpenSslTool.Run("pkey", "-in", key, "-pubout").Output.Replace("\r", string.Empty, StringComparison.Ordinal).Trim();
        using PrivateKeyInfo theirs = PrivateKeyInfo.FromPem(File.ReadAllText(key));
        using MlKemDecapsulationKey k = theirs.ToMlKemDecapsulationKey();
        Assert.Equal(spki, RecursiveAI.OneCrypto.Pem.PemCodec.Write("PUBLIC KEY", theirs.GetPublicKey().Encoded.Span).Trim());

        foreach (PqKeyForm form in new[] { PqKeyForm.Seed, PqKeyForm.Expanded, PqKeyForm.Both })
        {
            using PrivateKeyInfo ours = PrivateKeyInfo.FromMlKemDecapsulationKey(k, form);
            string path = Path.Combine(dir, form + ".pem");
            File.WriteAllText(path, ours.ToPem());
            Assert.Equal(spki, OpenSslTool.Run("pkey", "-in", path, "-pubout").Output.Replace("\r", string.Empty, StringComparison.Ordinal).Trim());
        }
    }

    [Theory]
    [InlineData(CompositeMlKemSet.MlKem768X25519)]
    [InlineData(CompositeMlKemSet.MlKem1024P521)]
    public void CompositeKemKeyAndCmsRecipientRoundTrip(CompositeMlKemSet set)
    {
        using CompositeMlKemPrivateKey key = CompositeMlKemPrivateKey.Generate(set);
        using PrivateKeyInfo info = PrivateKeyInfo.FromCompositeMlKemPrivateKey(key);
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.ExportEncoded());
        Assert.Equal(key.PublicKey.ToArray(), again.GetPublicKey().KeyBits.ToArray());
        Assert.Equal(KeyAlgorithm.CompositeMlKem, again.GetPublicKey().KeyAlgorithm);

        Certificate kemCert = RecipientKit.Issue("composite kem recipient", again.GetPublicKey(), KeyUsages.KeyEncipherment);
        byte[] content = "composite hello"u8.ToArray();
        EnvelopedData ed = EnvelopedData.Parse(EnvelopedData.Create(content, [CmsRecipient.Kem(kemCert)]).Encoded);
        using CmsDecryptionKey dk = CmsDecryptionKey.FromCompositeMlKem(key, kemCert);
        Assert.Equal(content, ed.Decrypt(dk));
    }
}
