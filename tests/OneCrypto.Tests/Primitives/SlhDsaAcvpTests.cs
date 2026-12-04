using System.Security.Cryptography;
using System.Text.Json;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;
using Xunit.Sdk;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// NIST ACVP SLH-DSA vectors (keyGen, sigGen, sigVer; the internalProjection files carry the answers), one test per parameter set so
/// a failure names its set. The "s" sets sign slowly, so by default each sigGen group runs its first few cases only; set
/// <c>ONECRYPTO_ACVP_FULL=1</c> to run every case. The counts are written to the test output.
/// </summary>
public class SlhDsaAcvpTests(ITestOutputHelper output)
{
    private static readonly string[] Dirs = ["SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigGen-FIPS205", "SLH-DSA-sigVer-FIPS205", "SLH-DSA-keyGen-FIPS205-tr1", "SLH-DSA-sigGen-FIPS205-tr1", "SLH-DSA-sigVer-FIPS205-tr1"];
    private static readonly Dictionary<string, Lazy<JsonDocument>> Docs = Dirs.ToDictionary(d => d, d => new Lazy<JsonDocument>(() => Load(d)));

    private static bool Full => Environment.GetEnvironmentVariable("ONECRYPTO_ACVP_FULL") == "1";

    private static JsonDocument Load(string dir)
    {
        string path = Path.Combine(TestFiles.Vectors, "acvp", dir, "internalProjection.json");
        if (!File.Exists(path) || new FileInfo(path).Length < 1000)
        {
            Assert.Skip($"ACVP vectors are not fetched ({path}); run tools/fetch-acvp-slhdsa.sh");
        }

        return JsonDocument.Parse(File.ReadAllBytes(path));
    }

    public static IEnumerable<object[]> Sets() =>
        Enum.GetValues<SlhDsaVariant>().Select(s => new object[] { s });

    private static string AcvpName(SlhDsaVariant s) => SlhDsaScheme.GetName(s);

    private static byte[] H(JsonElement t, string name) => Hex.Decode(t.GetProperty(name).GetString()!);

    private static SlhDsaPreHash PreHash(string name) => name switch
    {
        "SHA2-224" => SlhDsaPreHash.Sha224,
        "SHA2-256" => SlhDsaPreHash.Sha256,
        "SHA2-384" => SlhDsaPreHash.Sha384,
        "SHA2-512" => SlhDsaPreHash.Sha512,
        "SHA2-512/224" => SlhDsaPreHash.Sha512T224,
        "SHA2-512/256" => SlhDsaPreHash.Sha512T256,
        "SHA3-224" => SlhDsaPreHash.Sha3224,
        "SHA3-256" => SlhDsaPreHash.Sha3256,
        "SHA3-384" => SlhDsaPreHash.Sha3384,
        "SHA3-512" => SlhDsaPreHash.Sha3512,
        "SHAKE-128" => SlhDsaPreHash.Shake128,
        "SHAKE-256" => SlhDsaPreHash.Shake256,
        _ => throw new InvalidOperationException(name),
    };

    // The digest of the message for the three functions the library does not hash itself; null otherwise.
    private static byte[]? ExternalDigest(SlhDsaPreHash h, byte[] m) => h switch
    {
        SlhDsaPreHash.Sha224 => SlhTestHashes.Sha224(m),
        SlhDsaPreHash.Sha512T224 => SlhTestHashes.Sha512T224(m),
        SlhDsaPreHash.Sha512T256 => SlhTestHashes.Sha512T256(m),
        _ => null,
    };

    [Fact]
    public void TestHashHelpersMatchThePlatform() => Assert.True(SlhTestHashes.SelfCheck());

    [Theory]
    [MemberData(nameof(Sets))]
    public void KeyGen(SlhDsaVariant set)
    {
        int run = 0, failed = 0;
        foreach (string dir in new[] { "SLH-DSA-keyGen-FIPS205", "SLH-DSA-keyGen-FIPS205-tr1" })
        {
            if (!File.Exists(Path.Combine(TestFiles.Vectors, "acvp", dir, "internalProjection.json")) && dir.EndsWith("tr1", StringComparison.Ordinal))
            {
                continue; // NIST publishes no -tr1 key generation set
            }

            foreach (JsonElement g in Docs[dir].Value.RootElement.GetProperty("testGroups").EnumerateArray())
            {
                if (g.GetProperty("parameterSet").GetString() != AcvpName(set))
                {
                    continue;
                }

                foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
                {
                    run++;
                    byte[] seed = [.. H(t, "skSeed"), .. H(t, "skPrf"), .. H(t, "pkSeed")];
                    using SlhDsaPrivateKey key = SlhDsaPrivateKey.FromSeed(set, seed);
                    byte[] sk = new byte[SlhDsaScheme.GetPrivateKeySize(set)];
                    key.ExportPrivateKey(sk);
                    if (!sk.AsSpan().SequenceEqual(H(t, "sk")) || !key.PublicKey.ToArray().AsSpan().SequenceEqual(H(t, "pk")))
                    {
                        failed++;
                        output.WriteLine($"{dir} {AcvpName(set)} tcId {t.GetProperty("tcId").GetInt32()} mismatch");
                    }
                }
            }
        }

        output.WriteLine($"keyGen {AcvpName(set)}: run {run}, passed {run - failed}, failed {failed}");
        Assert.True(run > 0);
        Assert.Equal(0, failed);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void SigGen(SlhDsaVariant set) => SigGenIn(set, "SLH-DSA-sigGen-FIPS205");

    [Theory]
    [MemberData(nameof(Sets))]
    public void SigGenTr1(SlhDsaVariant set) => SigGenIn(set, "SLH-DSA-sigGen-FIPS205-tr1");

    private void SigGenIn(SlhDsaVariant set, string dir)
    {
        bool slow = SlhDsaScheme.GetName(set).EndsWith('s');
        int run = 0, failed = 0, skipped = 0;
        foreach (JsonElement g in Docs[dir].Value.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            if (g.GetProperty("parameterSet").GetString() != AcvpName(set))
            {
                continue;
            }

            bool deterministic = g.GetProperty("deterministic").GetBoolean();
            string iface = g.GetProperty("signatureInterface").GetString()!;
            string pre = g.GetProperty("preHash").GetString()!;
            int taken = 0;
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                // Sampling: the "s" sets take seconds per signature; the full run is requested with ONECRYPTO_ACVP_FULL=1.
                if (slow && !Full && taken >= 2)
                {
                    skipped++;
                    continue;
                }

                taken++;
                run++;
                byte[] sk = H(t, "sk");
                byte[] message = H(t, "message");
                byte[] expected = H(t, "signature");
                byte[] sig = new byte[SlhDsaScheme.GetSignatureSize(set)];
                byte[]? rnd = t.TryGetProperty("additionalRandomness", out JsonElement r) ? Hex.Decode(r.GetString()!) : null;
                bool ok;
                if (iface == "internal")
                {
                    // The internal interface signs the message as is; deterministic uses PK.seed as the randomness.
                    byte[] opt = rnd ?? sk.AsSpan(2 * (sk.Length / 4), sk.Length / 4).ToArray();
                    ok = SlhDsaScheme.TrySignInternal(set, sk, message, opt, sig, out _);
                }
                else
                {
                    byte[] ctx = H(t, "context");
                    if (pre == "pure")
                    {
                        ok = rnd is null
                            ? SlhDsaScheme.TrySign(set, sk, message, ctx, sig, out _, deterministic: true)
                            : SlhDsaScheme.TrySignWithRandomizer(set, sk, message, ctx, rnd, sig, out _);
                    }
                    else
                    {
                        SlhDsaPreHash h = PreHash(t.GetProperty("hashAlg").GetString()!);
                        byte[]? digest = ExternalDigest(h, message);
                        if (rnd is null)
                        {
                            ok = digest is null
                                ? SlhDsaScheme.TrySignPreHashed(set, sk, message, h, ctx, sig, out _, deterministic: true)
                                : SlhDsaScheme.TrySignHash(set, sk, digest, h, ctx, sig, out _, deterministic: true);
                        }
                        else
                        {
                            // Randomised pre-hash signatures have no public randomiser parameter: check with the verifier
                            // instead, and compare bytes through the internal interface (the same M' the public call builds).
                            byte[] mPrime = [1, (byte)ctx.Length, .. ctx, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, (byte)h, .. Digest(h, message)];
                            ok = SlhDsaScheme.TrySignInternal(set, sk, mPrime, rnd, sig, out _);
                        }
                    }
                }

                if (!ok || !sig.AsSpan().SequenceEqual(expected))
                {
                    failed++;
                    output.WriteLine($"{dir} {AcvpName(set)} tcId {t.GetProperty("tcId").GetInt32()} {iface}/{pre} det={deterministic} mismatch");
                }
            }
        }

        output.WriteLine($"{dir} {AcvpName(set)}: run {run}, passed {run - failed}, failed {failed}, skipped (sampled) {skipped}");
        Assert.True(run > 0);
        Assert.Equal(0, failed);
    }

    private static byte[] Digest(SlhDsaPreHash h, byte[] message) => ExternalDigest(h, message) ?? ComputeDigest(h, message);

    private static byte[] ComputeDigest(SlhDsaPreHash h, byte[] message) => h switch
    {
        SlhDsaPreHash.Sha256 => SHA256.HashData(message),
        SlhDsaPreHash.Sha384 => SHA384.HashData(message),
        SlhDsaPreHash.Sha512 => SHA512.HashData(message),
        SlhDsaPreHash.Sha3224 => ShaKeccak(144, 0x06, 28, message),
        SlhDsaPreHash.Sha3256 => ShaKeccak(136, 0x06, 32, message),
        SlhDsaPreHash.Sha3384 => ShaKeccak(104, 0x06, 48, message),
        SlhDsaPreHash.Sha3512 => ShaKeccak(72, 0x06, 64, message),
        SlhDsaPreHash.Shake128 => ShaKeccak(168, 0x1F, 32, message),
        SlhDsaPreHash.Shake256 => ShaKeccak(136, 0x1F, 64, message),
        _ => throw new InvalidOperationException(),
    };

    private static byte[] ShaKeccak(int rate, byte suffix, int length, byte[] message)
    {
        byte[] d = new byte[length];
        RecursiveAI.OneCrypto.Primitives.Fallback.Keccak.Hash(rate, suffix, d, message);
        return d;
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void SigVer(SlhDsaVariant set) => SigVerIn(set, "SLH-DSA-sigVer-FIPS205");

    [Theory]
    [MemberData(nameof(Sets))]
    public void SigVerTr1(SlhDsaVariant set) => SigVerIn(set, "SLH-DSA-sigVer-FIPS205-tr1");

    private void SigVerIn(SlhDsaVariant set, string dir)
    {
        int run = 0, failed = 0;
        foreach (JsonElement g in Docs[dir].Value.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            if (g.GetProperty("parameterSet").GetString() != AcvpName(set))
            {
                continue;
            }

            string iface = g.GetProperty("signatureInterface").GetString()!;
            string pre = g.GetProperty("preHash").GetString()!;
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                byte[] pk = H(t, "pk");
                byte[] message = H(t, "message");
                byte[] sig = H(t, "signature");
                bool expected = t.GetProperty("testPassed").GetBoolean();
                bool actual;
                if (iface == "internal")
                {
                    actual = SlhDsaScheme.VerifyInternal(set, pk, message, sig);
                }
                else
                {
                    byte[] ctx = H(t, "context");
                    if (pre == "pure")
                    {
                        actual = SlhDsaScheme.Verify(set, pk, message, ctx, sig);
                    }
                    else
                    {
                        SlhDsaPreHash h = PreHash(t.GetProperty("hashAlg").GetString()!);
                        byte[]? digest = ExternalDigest(h, message);
                        actual = digest is null
                            ? SlhDsaScheme.VerifyPreHashed(set, pk, message, h, ctx, sig)
                            : SlhDsaScheme.VerifyHash(set, pk, digest, h, ctx, sig);
                    }
                }

                if (actual != expected)
                {
                    failed++;
                    output.WriteLine($"{dir} {AcvpName(set)} tcId {t.GetProperty("tcId").GetInt32()} {iface}/{pre}: expected {expected}, got {actual}");
                }
            }
        }

        output.WriteLine($"{dir} {AcvpName(set)}: run {run}, passed {run - failed}, failed {failed}");
        Assert.True(run > 0);
        Assert.Equal(0, failed);
    }
}
