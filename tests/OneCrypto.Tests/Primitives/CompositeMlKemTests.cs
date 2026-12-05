using System.Text.Json;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>Composite ML-KEM (X25519, X448, ECDH) against the draft's published vectors, and round trips.</summary>
public class CompositeMlKemTests
{
    private static readonly Dictionary<string, CompositeMlKemSet> Names = new()
    {
        ["id-MLKEM768-X25519-SHA3-256"] = CompositeMlKemSet.MlKem768X25519,
        ["id-MLKEM768-ECDH-P256-SHA3-256"] = CompositeMlKemSet.MlKem768P256,
        ["id-MLKEM768-ECDH-P384-SHA3-256"] = CompositeMlKemSet.MlKem768P384,
        ["id-MLKEM1024-ECDH-P384-SHA3-256"] = CompositeMlKemSet.MlKem1024P384,
        ["id-MLKEM1024-X448-SHA3-256"] = CompositeMlKemSet.MlKem1024X448,
        ["id-MLKEM1024-ECDH-P521-SHA3-256"] = CompositeMlKemSet.MlKem1024P521,
    };

    public static TheoryData<string> Vectors()
    {
        using JsonDocument d = JsonDocument.Parse(File.ReadAllText(Path.Combine(OneCrypto.Tests.Support.TestFiles.TestData, "pq", "composite-kem-24.json")));
        var data = new TheoryData<string>();
        foreach (JsonElement t in d.RootElement.GetProperty("tests").EnumerateArray())
        {
            data.Add(t.GetProperty("tcId").GetString()!);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void PublishedVectorsDecapsulateAndRederiveTheirPublicKey(string tcId)
    {
        using JsonDocument d = JsonDocument.Parse(File.ReadAllText(Path.Combine(OneCrypto.Tests.Support.TestFiles.TestData, "pq", "composite-kem-24.json")));
        JsonElement t = d.RootElement.GetProperty("tests").EnumerateArray().First(x => x.GetProperty("tcId").GetString() == tcId);
        CompositeMlKemSet set = Names[tcId];
        byte[] ek = Convert.FromBase64String(t.GetProperty("ek").GetString()!);
        byte[] dk = Convert.FromBase64String(t.GetProperty("dk").GetString()!);
        using CompositeMlKemPrivateKey key = CompositeMlKemPrivateKey.FromBytes(set, dk);
        Assert.Equal(ek, key.PublicKey.ToArray());
        Assert.Equal(Convert.FromBase64String(t.GetProperty("k").GetString()!), key.Decapsulate(Convert.FromBase64String(t.GetProperty("c").GetString()!)));
        Assert.Equal(dk, key.ExportBytes());
    }

    [Theory]
    [InlineData(CompositeMlKemSet.MlKem768X25519)]
    [InlineData(CompositeMlKemSet.MlKem1024X448)]
    [InlineData(CompositeMlKemSet.MlKem768P256)]
    [InlineData(CompositeMlKemSet.MlKem1024P521)]
    public void EncapsulateThenDecapsulateAgreesAndATamperedCiphertextDoesNot(CompositeMlKemSet set)
    {
        using CompositeMlKemPrivateKey key = CompositeMlKemPrivateKey.Generate(set);
        byte[] ss = key.PublicKey.Encapsulate(out byte[] ct);
        Assert.Equal(CompositeMlKem.GetCiphertextSize(set), ct.Length);
        Assert.Equal(ss, key.Decapsulate(ct));
        ct[5] ^= 1;
        Assert.NotEqual(ss, key.Decapsulate(ct));
        using CompositeMlKemPrivateKey back = CompositeMlKemPrivateKey.FromBytes(set, key.ExportBytes());
        Assert.Equal(key.PublicKey.ToArray(), back.PublicKey.ToArray());
    }
}
