using System.Text.Json;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>
/// Wycheproof's KMAC256 file (no customization string) against the KMAC256 behind the LibrePGP Kyber key combiner (NIST SP 800-185 §4).
/// A valid case must reproduce the listed tag, an invalid one carries a damaged tag and must not match. Skipped when the suite has not been
/// fetched (tools/fetch-wycheproof.sh, folder named by ONECRYPTO_VECTORS).
/// </summary>
public class KmacWycheproofTests
{
    [Fact]
    public void Kmac256NoCustomization()
    {
        string root = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
        string path = Path.Combine(root, "wycheproof", "testvectors_v1", "kmac256_no_customization_test.json");
        Assert.SkipUnless(File.Exists(path), "Wycheproof vectors not fetched (tools/fetch-wycheproof.sh)");
        JsonElement file = JsonDocument.Parse(File.ReadAllBytes(path)).RootElement;
        int run = 0, valid = 0;
        var failures = new List<string>();
        foreach (JsonElement g in file.GetProperty("testGroups").EnumerateArray())
        {
            int tagBytes = g.GetProperty("tagSize").GetInt32() / 8;
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                byte[] output = new byte[tagBytes];
                KyberKmac.Compute(Convert.FromHexString(t.GetProperty("key").GetString()!), Convert.FromHexString(t.GetProperty("msg").GetString()!), output, []);
                bool match = Convert.ToHexString(output).Equals(t.GetProperty("tag").GetString(), StringComparison.OrdinalIgnoreCase);
                bool expected = t.GetProperty("result").GetString() == "valid";
                run++;
                if (expected) { valid++; }
                if (match != expected)
                {
                    failures.Add($"tcId {t.GetProperty("tcId").GetInt32()} {t.GetProperty("comment").GetString()}");
                }
            }
        }

        Console.WriteLine($"kmac256_no_customization_test.json: run {run}, failed {failures.Count}, valid {valid}");
        Assert.True(failures.Count == 0, string.Join("; ", failures.Take(10)));
        Assert.Equal(file.GetProperty("numberOfTests").GetInt32(), run);
    }
}
