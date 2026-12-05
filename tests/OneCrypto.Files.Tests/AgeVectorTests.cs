using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace RecursiveAI.OneCrypto.Files.Tests;

/// <summary>
/// Runs the C2SP CCTV age test vectors (fetched by tools/fetch-age-vectors.sh into $ONECRYPTO_VECTORS): every file is decrypted with
/// its identities and passphrases and the outcome, and the plaintext released before any failure, must match the vector.
/// </summary>
public class AgeVectorTests
{
    private static string Dir
    {
        get
        {
            string root = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
            return Path.Combine(root, "CCTV", "age", "testdata");
        }
    }

    public static IEnumerable<TheoryDataRow<string>> Files() =>
        Directory.Exists(Dir) ? Directory.GetFiles(Dir).Select(f => new TheoryDataRow<string>(Path.GetFileName(f))) : [new TheoryDataRow<string>("(vectors not fetched)")];

    [Theory]
    [MemberData(nameof(Files))]
    public void Vector(string name)
    {
        if (!Directory.Exists(Dir))
        {
            Assert.Fail("age vectors are missing: run tools/fetch-age-vectors.sh");
        }

        byte[] all = File.ReadAllBytes(Path.Combine(Dir, name));
        int sep = IndexOf(all, "\n\n"u8);
        string head = Encoding.UTF8.GetString(all, 0, sep);
        byte[] body = all[(sep + 2)..];
        var kv = new List<(string, string)>();
        foreach (string line in head.Split('\n'))
        {
            int c = line.IndexOf(": ", StringComparison.Ordinal);
            if (c > 0)
            {
                kv.Add((line[..c], line[(c + 2)..]));
            }
        }

        string expect = kv.First(k => k.Item1 == "expect").Item2;
        string? payload = kv.FirstOrDefault(k => k.Item1 == "payload").Item2;
        if (kv.Any(k => k.Item1 == "compressed" && k.Item2 == "zlib"))
        {
            using var z = new ZLibStream(new MemoryStream(body), CompressionMode.Decompress);
            using var o = new MemoryStream();
            z.CopyTo(o);
            body = o.ToArray();
        }

        var ids = new List<AgeIdentity>();
        foreach ((string k, string v) in kv)
        {
            if (k == "identity")
            {
                ids.Add(AgeIdentity.Parse(v));
            }
            else if (k == "passphrase")
            {
                ids.Add(new AgeScryptIdentity(v));
            }
        }

        var released = new MemoryStream();
        string outcome = "success";
        try
        {
            using Stream s = AgeFile.OpenDecryptStream(new MemoryStream(body), ids);
            s.CopyTo(released);
        }
        catch (AgeException e)
        {
            outcome = e.Error switch
            {
                AgeError.HeaderMalformed or AgeError.UnsupportedVersion or AgeError.LimitExceeded or AgeError.KeyMalformed => "header failure",
                AgeError.NoMatchingIdentity => "no match",
                AgeError.HeaderMacInvalid => "HMAC failure",
                AgeError.PayloadInvalid => "payload failure",
                AgeError.ArmorMalformed => "armor failure",
                _ => "other: " + e.Error,
            };
        }

        Assert.Equal(expect, outcome);
        if (payload is not null)
        {
            Assert.Equal(payload, Convert.ToHexStringLower(SHA256.HashData(released.ToArray())));
        }
        else
        {
            Assert.Equal(0, released.Length);
        }
    }

    private static int IndexOf(byte[] data, ReadOnlySpan<byte> pattern) => data.AsSpan().IndexOf(pattern);
}
