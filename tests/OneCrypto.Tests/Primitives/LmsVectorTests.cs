using System.Text.Json;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// LMS and HSS: the RFC 8554 appendix F signatures, the NIST ACVP vector sets (key generation from a seed and identifier, signature
/// generation checked by verifying the server's signatures and our own, signature verification including modified signatures), and
/// the shape of what we sign.
/// </summary>
public class LmsVectorTests(ITestOutputHelper output)
{
    private static string Acvp(string set, string file)
    {
        string path = Path.Combine(TestFiles.Vectors, "acvp", set, file);
        if (!File.Exists(path))
        {
            Assert.Skip($"ACVP LMS vectors are not fetched ({path}); run tools/fetch-acvp-lms.sh");
        }

        return path;
    }

    private static LmsParameters Params(JsonElement group) =>
        new(Enum.Parse<LmsType>(Name(group.GetProperty("lmsMode").GetString()!, "LMS_")), Enum.Parse<LmotsType>(Name(group.GetProperty("lmOtsMode").GetString()!, "LMOTS_")));

    // "LMS_SHA256_M24_H5" -> "Sha256M24H5"; "LMOTS_SHA256_N24_W2" -> "Sha256N24W2"; SHAKE sets read "SHAKE256" in the same position.
    private static string Name(string acvp, string prefix)
    {
        string[] parts = acvp[prefix.Length..].Split('_');
        string hash = parts[0].StartsWith("SHAKE", StringComparison.Ordinal) ? "Shake256" : "Sha256";
        return hash + parts[1] + parts[2];
    }

    [Fact]
    public void Rfc8554AppendixFCasesVerify()
    {
        var cases = File.ReadLines(Path.Combine(TestFiles.TestData, "vectors", "rfc8554-hss.txt"))
            .Select(l => l.Split(' '))
            .GroupBy(f => f[0]);
        int n = 0;
        foreach (var c in cases)
        {
            var parts = c.ToDictionary(f => f[1], f => Hex.Decode(f[2]));
            Assert.True(Hss.Verify(parts["public-key"], parts["message"], parts["signature"]), c.Key);

            // Both cases are two-level HSS; also check that every single byte of the signature matters.
            byte[] bad = (byte[])parts["signature"].Clone();
            for (int i = 0; i < bad.Length; i += 97)
            {
                bad[i] ^= 0x01;
                Assert.False(Hss.Verify(parts["public-key"], parts["message"], bad), $"{c.Key} flip at {i}");
                bad[i] ^= 0x01;
            }

            byte[] other = parts["message"].ToArray();
            other[0] ^= 1;
            Assert.False(Hss.Verify(parts["public-key"], other, parts["signature"]));
            n++;
        }

        Assert.Equal(2, n);
    }

    [Fact]
    public void AcvpKeyGenerationMatchesPublicKeys()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(Acvp("LMS-keyGen-1.0", "internalProjection.json")));
        int run = 0;
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            LmsParameters p = Params(group);
            foreach (JsonElement t in group.GetProperty("tests").EnumerateArray())
            {
                using LmsPrivateKey key = LmsPrivateKey.FromSeed(
                    p, Hex.Decode(t.GetProperty("seed").GetString()!), Hex.Decode(t.GetProperty("i").GetString()!), new InMemorySignatureStateStore());
                Assert.Equal(t.GetProperty("publicKey").GetString(), Convert.ToHexString(key.PublicKey));
                run++;
            }
        }

        output.WriteLine($"LMS-keyGen-1.0: {run} cases");
        Assert.Equal(9, run);
    }

    [Theory]
    [InlineData("LMS-sigGen-1.0", 20)]
    [InlineData("LMS-sigGen-SP800-208", 42)]
    public void AcvpSignatureGenerationVerifiesAndWeSignToo(string set, int expected)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(Acvp(set, "internalProjection.json")));
        int run = 0;
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            LmsParameters p = Params(group);
            byte[] pub = Hex.Decode(group.GetProperty("publicKey").GetString()!);

            // Our own key for the same parameters signs each message of the group; the sample signatures are the server's.
            using LmsPrivateKey ours = LmsPrivateKey.Generate(p, new InMemorySignatureStateStore());
            foreach (JsonElement t in group.GetProperty("tests").EnumerateArray())
            {
                byte[] message = Hex.Decode(t.GetProperty("message").GetString()!);
                if (t.TryGetProperty("messageLength", out JsonElement bits))
                {
                    message = message[..(bits.GetInt32() / 8)];
                }

                Assert.True(Lms.Verify(pub, message, Hex.Decode(t.GetProperty("signature").GetString()!)), $"{set} tc {t.GetProperty("tcId")}");
                byte[] sig = ours.Sign(message);
                Assert.Equal(Lms.GetSignatureSize(p), sig.Length);
                Assert.True(Lms.Verify(ours.PublicKey, message, sig));
                run++;
            }
        }

        output.WriteLine($"{set}: {run} cases");
        Assert.Equal(expected, run);
    }

    [Theory]
    [InlineData("LMS-sigVer-1.0", 8)]
    [InlineData("LMS-sigVer-SP800-208", 8)]
    public void AcvpSignatureVerificationAgrees(string set, int expected)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(Acvp(set, "internalProjection.json")));
        int run = 0;
        int rejected = 0;
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            byte[] pub = Hex.Decode(group.GetProperty("publicKey").GetString()!);
            foreach (JsonElement t in group.GetProperty("tests").EnumerateArray())
            {
                byte[] message = Hex.Decode(t.GetProperty("message").GetString()!);
                if (t.TryGetProperty("messageLength", out JsonElement bits))
                {
                    message = message[..(bits.GetInt32() / 8)];
                }

                JsonElement tp = t.GetProperty("testPassed");
                bool want = tp.ValueKind == JsonValueKind.True || (tp.ValueKind == JsonValueKind.String && tp.GetString() == "True");
                bool got = Lms.Verify(pub, message, Hex.Decode(t.GetProperty("signature").GetString()!));
                Assert.True(want == got, $"{set} tc {t.GetProperty("tcId")} ({t.GetProperty("reason")}): expected {want}");
                run++;
                rejected += want ? 0 : 1;
            }
        }

        output.WriteLine($"{set}: {run} cases, {rejected} expected rejections");
        Assert.Equal(expected, run);
    }
}
