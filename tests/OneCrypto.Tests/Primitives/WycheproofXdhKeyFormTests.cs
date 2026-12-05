using System.Security.Cryptography;
using System.Text.Json;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// Wycheproof's X25519 and X448 files in their key encodings (<c>x25519_asn</c>, <c>x25519_pem</c>, <c>x448_asn</c>, <c>x448_pem</c>): the public key as
/// a SubjectPublicKeyInfo and the private key as a PKCS#8 PrivateKeyInfo, read through the library's models and then used for the key agreement.
/// A case marked valid must give the listed shared secret, an invalid one must be refused at the encoding or at the agreement, and an acceptable one
/// either agrees with the listed secret or is refused (the all-zero result of RFC 7748 §6.1).
/// </summary>
public class WycheproofXdhKeyFormTests
{
    [Theory]
    [InlineData("x25519_asn_test.json", 32, false)]
    [InlineData("x25519_pem_test.json", 32, true)]
    [InlineData("x448_asn_test.json", 56, false)]
    [InlineData("x448_pem_test.json", 56, true)]
    public void KeysInTheirEncodings(string file, int size, bool pem)
    {
        JsonElement root = JsonDocument.Parse(File.ReadAllBytes(TestFiles.Wycheproof(file))).RootElement;
        int run = 0, agreed = 0, refused = 0;
        var failures = new List<string>();
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                string result = t.GetProperty("result").GetString()!;
                string outcome = Agree(t, size, pem, out string why);
                run++;
                if (outcome == "agreed") { agreed++; } else if (outcome == "refused") { refused++; }
                bool bad = outcome == "wrong" || (result == "valid" && outcome != "agreed") || (result == "invalid" && outcome != "refused");
                if (bad)
                {
                    failures.Add($"tcId {t.GetProperty("tcId").GetInt32()} {t.GetProperty("comment").GetString()} expected {result}, got {outcome} {why}");
                }
            }
        }

        Console.WriteLine($"{file}: run {run}, failed {failures.Count}, agreed {agreed}, refused {refused}");
        Assert.True(failures.Count == 0, string.Join("; ", failures.Take(10)));
        Assert.Equal(root.GetProperty("numberOfTests").GetInt32(), run);
    }

    private static string Agree(JsonElement t, int size, bool pem, out string why)
    {
        why = "";
        try
        {
            byte[] publicDer = Decode(t.GetProperty("public").GetString()!, pem, "PUBLIC KEY");
            byte[] privateDer = Decode(t.GetProperty("private").GetString()!, pem, "PRIVATE KEY");
            if (!PublicKeyInfo.TryParse(publicDer, out PublicKeyInfo? spki) || spki is null)
            {
                return "refused";
            }

            if (!PrivateKeyInfo.TryParse(privateDer, out PrivateKeyInfo? pkcs8) || pkcs8 is null)
            {
                return "refused";
            }

            byte[] shared = new byte[size];
            bool ok;
            if (size == 32)
            {
                if (spki.KeyAlgorithm != KeyAlgorithm.X25519 || spki.KeyBits.Length != 32) { return "refused"; }
                using X25519PrivateKey key = pkcs8.ToX25519();
                ok = key.TryDeriveSharedSecret(X25519PublicKey.FromBytes(spki.KeyBits.Span), shared);
            }
            else
            {
                if (spki.KeyAlgorithm != KeyAlgorithm.X448 || spki.KeyBits.Length != 56) { return "refused"; }
                using X448PrivateKey key = pkcs8.ToX448();
                ok = key.TryDeriveSharedSecret(X448PublicKey.FromBytes(spki.KeyBits.Span), shared);
            }

            if (!ok)
            {
                return "refused";
            }

            return Convert.ToHexString(shared).Equals(t.GetProperty("shared").GetString(), StringComparison.OrdinalIgnoreCase) ? "agreed" : "wrong";
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException or InvalidOperationException)
        {
            why = e.GetType().Name;
            return "refused";
        }
    }

    private static byte[] Decode(string text, bool pem, string label)
    {
        if (!pem)
        {
            return Convert.FromHexString(text);
        }

        string body = text.Replace($"-----BEGIN {label}-----", "").Replace($"-----END {label}-----", "").Replace("\n", "").Replace("\r", "");
        return Convert.FromBase64String(body);
    }
}
