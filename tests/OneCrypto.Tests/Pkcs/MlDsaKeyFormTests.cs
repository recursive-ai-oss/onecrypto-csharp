using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Pkcs;

/// <summary>ML-DSA on the library's own implementation: PKCS#8 (RFC 9881) in all three forms, Crypto.Load, and two-phase signing through an external mu.</summary>
public class MlDsaKeyFormTests
{
    [Theory]
    [InlineData(MlDsaParameterSet.MlDsa44, PqKeyForm.Seed)]
    [InlineData(MlDsaParameterSet.MlDsa65, PqKeyForm.Expanded)]
    [InlineData(MlDsaParameterSet.MlDsa87, PqKeyForm.Both)]
    [InlineData(MlDsaParameterSet.MlDsa65, PqKeyForm.Both)]
    public void EveryFormRoundTripsAndKeepsThePublicKey(MlDsaParameterSet set, PqKeyForm form)
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(set);
        using PrivateKeyInfo info = PrivateKeyInfo.FromMlDsaPrivateKey(key, form);
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.ExportEncoded());
        using MlDsaPrivateKey back = again.ToMlDsaPrivateKey();
        Assert.Equal(key.PublicKey.ToArray(), back.PublicKey.ToArray());
        Assert.Equal(key.PublicKey.ToArray(), again.GetPublicKey().KeyBits.ToArray());
        Assert.Equal(form != PqKeyForm.Expanded, back.HasSeed);
    }

    [Fact]
    public void ABothFormWhoseSeedDoesNotExpandToTheKeyIsRefused()
    {
        using MlDsaPrivateKey a = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        using MlDsaPrivateKey b = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        byte[] both = PrivateKeyInfo.FromMlDsaPrivateKey(a, PqKeyForm.Both).ExportEncoded();
        byte[] otherSeed = new byte[32];
        b.ExportSeed(otherSeed);
        int at = both.AsSpan().IndexOf(new byte[] { 0x04, 0x20 }) + 2;
        otherSeed.CopyTo(both.AsSpan(at));
        using PrivateKeyInfo tampered = PrivateKeyInfo.Parse(both);
        Assert.ThrowsAny<Exception>(() => tampered.ToMlDsaPrivateKey());
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void OpenSslKeysLoadAndOurKeysLoadInOpenSsl(string algorithm)
    {
        OpenSslTool.RequireOrSkip();
        Assert.SkipUnless(OpenSslTool.Has(algorithm), "openssl lacks " + algorithm);
        string dir = ToolRunner.TempDir("mldsa-forms");
        string key = Path.Combine(dir, "k.pem");
        Assert.Equal(0, OpenSslTool.Run("genpkey", "-algorithm", algorithm, "-out", key).Code);
        string spki = OpenSslTool.Run("pkey", "-in", key, "-pubout").Output.Replace("\r", string.Empty, StringComparison.Ordinal).Trim();
        using PrivateKeyInfo theirs = PrivateKeyInfo.FromPem(File.ReadAllText(key));
        using MlDsaPrivateKey k = theirs.ToMlDsaPrivateKey();
        Assert.Equal(spki, RecursiveAI.OneCrypto.Pem.PemCodec.Write("PUBLIC KEY", theirs.GetPublicKey().Encoded.Span).Trim());

        foreach (PqKeyForm form in new[] { PqKeyForm.Seed, PqKeyForm.Expanded, PqKeyForm.Both })
        {
            if (form != PqKeyForm.Expanded && !k.HasSeed)
            {
                continue;
            }

            using PrivateKeyInfo ours = PrivateKeyInfo.FromMlDsaPrivateKey(k, form);
            string path = Path.Combine(dir, form + ".pem");
            File.WriteAllText(path, ours.ToPem());
            Assert.Equal(spki, OpenSslTool.Run("pkey", "-in", path, "-pubout").Output.Replace("\r", string.Empty, StringComparison.Ordinal).Trim());
        }
    }

    [Fact]
    public void CryptoLoadReturnsAWorkingSigningKey()
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        using PrivateKeyInfo info = PrivateKeyInfo.FromMlDsaPrivateKey(key);
        using LoadedItems items = Crypto.Load(System.Text.Encoding.ASCII.GetBytes(info.ToPem()));
        ISigningKey s = items.PrivateKeys[0].Signing!;
        byte[] sig = s.Sign("m"u8, s.DefaultSpec);
        Assert.True(s.DefaultSpec.Verify(s.PublicKey, "m"u8, sig).IsValid);
        Assert.IsAssignableFrom<IMuSigningKey>(s);
    }

    [Fact]
    public void ATwoPhaseSignatureThroughExternalMuSurvivesSerialisationAndVerifiesAsAPlainSignature()
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        using ISigningKey signer = PrivateKey.FromMlDsaPrivateKey(key);
        byte[] doc = "two-phase document"u8.ToArray();
        SignatureSpec spec = SignatureSpec.MlDsa("ctx"u8);
        PreparedSignature p = PreparedSignature.PrepareMu(signer.PublicKey, spec, doc, CryptoPolicy.Standard, DateTimeOffset.UnixEpoch.AddYears(56));
        Assert.Equal(SigningInput.Mu, p.Input);
        Assert.Equal(64, p.ToSign.Length);

        // The second phase runs elsewhere: it sees only the serialised state, signs the 64-byte mu and returns the signature.
        PreparedSignature remote = PreparedSignature.Decode(p.Encode());
        byte[] sig = ((IMuSigningKey)signer).SignMu(remote.ToSign.Span, remote.Spec);
        Assert.Equal(sig.Length, p.Complete(sig).Length);
        Assert.True(spec.Verify(signer.PublicKey, doc, sig).IsValid);
        Assert.False(SignatureSpec.MlDsa().Verify(signer.PublicKey, doc, sig).IsValid);
        Assert.True(PreparedSignature.PrepareMu(signer.PublicKey, spec, doc, CryptoPolicy.Standard, DateTimeOffset.UnixEpoch.AddYears(56)).SignWith(signer).Length == sig.Length);

        // A state whose mu was swapped is refused when read.
        byte[] enc = p.Encode();
        enc[enc.AsSpan().LastIndexOf(p.ToSign.Span[..8])] ^= 1;
        Assert.False(PreparedSignature.TryDecode(enc, out _, out _));
    }
}
