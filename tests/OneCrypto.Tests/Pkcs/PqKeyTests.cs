using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Pkcs;

namespace OneCrypto.Tests.Pkcs;

public class PqKeyTests
{
    [Fact]
    public void MLDsaAndMLKemKeysRoundTrip()
    {
        using var dsa = RecursiveAI.OneCrypto.Primitives.MlDsaPrivateKey.Generate(RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa65);
        using PrivateKeyInfo k = PrivateKeyInfo.FromMlDsaPrivateKey(dsa);
        Assert.Equal(KeyAlgorithm.MlDsa, k.KeyAlgorithm);
        using var back = k.ToMlDsaPrivateKey();
        Assert.Equal(dsa.PublicKey.ToArray(), back.PublicKey.ToArray());
        Assert.Equal(KeyAlgorithm.MlDsa, k.GetPublicKey().KeyAlgorithm);

        using var kem = RecursiveAI.OneCrypto.Primitives.MlKemDecapsulationKey.Generate(RecursiveAI.OneCrypto.Primitives.MlKemSet.MlKem768);
        using PrivateKeyInfo kk = PrivateKeyInfo.FromMlKemDecapsulationKey(kem);
        using var kb = kk.ToMlKemDecapsulationKey();
        Assert.Equal(kem.EncapsulationKey.ToArray(), kb.EncapsulationKey.ToArray());
    }

    [Theory]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void OpenSslPostQuantumKeysLoad(string algorithm)
    {
        OpenSslTool.RequireOrSkip();
        Assert.SkipUnless(OpenSslTool.Has(algorithm), "openssl lacks " + algorithm);
        string dir = ToolRunner.TempDir("pkcs8-pq");
        string key = Path.Combine(dir, "k.pem");
        Assert.Equal(0, OpenSslTool.Run("genpkey", "-algorithm", algorithm, "-out", key).Code);
        string spki = OpenSslTool.Run("pkey", "-in", key, "-pubout").Output.Replace("\r", string.Empty, StringComparison.Ordinal).Trim();
        using PrivateKeyInfo k = PrivateKeyInfo.FromPem(File.ReadAllText(key));
        Assert.Equal(spki, RecursiveAI.OneCrypto.Pem.PemCodec.Write("PUBLIC KEY", k.GetPublicKey().Encoded.Span).Trim());
    }
}
