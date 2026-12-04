using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Fallback;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// ML-KEM against the published vectors: NIST ACVP (keyGen, encapDecap and its tr1 revision), Wycheproof (all four files per set)
/// and C2SP CCTV (intermediate values, modulus, strcmp, unlucky sampling and the accumulated runs). The suites are fetched by
/// tools/fetch-pq-vectors.sh into $ONECRYPTO_VECTORS and never committed; a test whose suite is absent is skipped and says so. Each
/// test reports its counts as a diagnostic message.
/// </summary>
public class MlKemVectorTests
{
    private static byte[] H(string hex) => Convert.FromHexString(hex);

    private static string? VectorFile(string relative)
    {
        string root = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
        string path = Path.Combine(root, relative);
        return File.Exists(path) ? path : null;
    }

    private static string Need(string relative)
    {
        string? p = VectorFile(relative);
        Assert.SkipWhen(p is null, relative + " not fetched (tools/fetch-pq-vectors.sh)");
        return p!;
    }

    private static JsonElement Load(string path) => JsonDocument.Parse(File.ReadAllText(path)).RootElement;

    private static void Report(string what, int run, int failed, int skipped)
    {
        TestContext.Current.SendDiagnosticMessage($"{what}: run {run}, passed {run - failed - skipped}, failed {failed}, skipped {skipped}");
        Assert.Equal(0, failed);
    }

    private static MlKemSet SetOf(string name) => name switch
    {
        "ML-KEM-512" => MlKemSet.MlKem512,
        "ML-KEM-768" => MlKemSet.MlKem768,
        "ML-KEM-1024" => MlKemSet.MlKem1024,
        _ => throw new InvalidOperationException(name),
    };

    private static bool Throws<T>(Action a)
        where T : Exception
    {
        try
        {
            a();
            return false;
        }
        catch (T)
        {
            return true;
        }
    }

    public static TheoryData<string> Sets => new() { "512", "768", "1024" };

    // ---- NIST ACVP ----

    [Fact]
    public void AcvpKeyGen()
    {
        JsonElement root = Load(Need("acvp/ML-KEM-keyGen-FIPS203/internalProjection.json"));
        int run = 0, failed = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlKemSet set = SetOf(g.GetProperty("parameterSet").GetString()!);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                byte[] seed = [.. H(t.GetProperty("d").GetString()!), .. H(t.GetProperty("z").GetString()!)];
                byte[] ek = new byte[MlKemFips203.EncapsulationKeySize(set)];
                byte[] dk = new byte[MlKemFips203.DecapsulationKeySize(set)];
                MlKemFips203.TryDeriveKeyPair(set, seed, ek, dk);
                if (!ek.AsSpan().SequenceEqual(H(t.GetProperty("ek").GetString()!)) || !dk.AsSpan().SequenceEqual(H(t.GetProperty("dk").GetString()!)))
                {
                    failed++;
                }
            }
        }

        Report("ACVP ML-KEM-keyGen-FIPS203", run, failed, 0);
    }

    [Theory]
    [InlineData("ML-KEM-encapDecap-FIPS203")]
    [InlineData("ML-KEM-encapDecap-FIPS203-tr1")]
    public void AcvpEncapDecap(string dir)
    {
        JsonElement root = Load(Need($"acvp/{dir}/internalProjection.json"));
        int run = 0, failed = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlKemSet set = SetOf(g.GetProperty("parameterSet").GetString()!);
            string function = g.GetProperty("function").GetString()!;
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                bool ok;
                switch (function)
                {
                    case "encapsulation":
                    {
                        byte[] c = new byte[MlKemFips203.CiphertextSize(set)];
                        byte[] k = new byte[32];
                        ok = MlKemFips203.TryEncapsulateDerandomized(H(t.GetProperty("ek").GetString()!), H(t.GetProperty("m").GetString()!), c, k) &&
                             c.AsSpan().SequenceEqual(H(t.GetProperty("c").GetString()!)) && k.AsSpan().SequenceEqual(H(t.GetProperty("k").GetString()!));
                        break;
                    }

                    case "decapsulation":
                    {
                        byte[] k = new byte[32];
                        byte[] dk = H(t.GetProperty("dk").GetString()!);
                        ok = MlKemFips203.TryDecapsulate(dk, H(t.GetProperty("c").GetString()!), k) && k.AsSpan().SequenceEqual(H(t.GetProperty("k").GetString()!));
                        if (ok && g.TryGetProperty("keyFormat", out JsonElement format) && format.GetString() == "seed" && t.TryGetProperty("d", out JsonElement d))
                        {
                            // the seed form: the same decapsulation through a key built from d || z
                            using var key = MlKemDecapsulationKey.FromSeed(set, [.. H(d.GetString()!), .. H(t.GetProperty("z").GetString()!)]);
                            byte[] k2 = new byte[32];
                            ok = key.TryDecapsulate(H(t.GetProperty("c").GetString()!), k2) && k2.AsSpan().SequenceEqual(k);
                        }

                        break;
                    }

                    case "encapsulationKeyCheck":
                        ok = MlKemFips203.CheckEncapsulationKey(set, H(t.GetProperty("ek").GetString()!)) == t.GetProperty("testPassed").GetBoolean();
                        break;
                    case "decapsulationKeyCheck":
                        ok = MlKemFips203.CheckDecapsulationKey(set, H(t.GetProperty("dk").GetString()!)) == t.GetProperty("testPassed").GetBoolean();
                        break;
                    default:
                        throw new InvalidOperationException(function);
                }

                if (!ok)
                {
                    failed++;
                    TestContext.Current.SendDiagnosticMessage($"{dir} group {g.GetProperty("tgId")} {function} tcId {t.GetProperty("tcId")} ({(t.TryGetProperty("reason", out JsonElement why) ? why.GetString() : "")}) failed");
                }
            }
        }

        Report("ACVP " + dir, run, failed, 0);
    }

    // ---- Wycheproof ----

    [Theory]
    [MemberData(nameof(Sets))]
    public void WycheproofRoundTrip(string size)
    {
        JsonElement root = Load(Need($"wycheproof/testvectors_v1/mlkem_{size}_test.json"));
        int run = 0, failed = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlKemSet set = SetOf(g.GetProperty("parameterSet").GetString()!);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                bool valid = t.GetProperty("result").GetString() == "valid";
                byte[] ct = H(t.GetProperty("c").GetString()!);
                byte[] seedBytes = H(t.GetProperty("seed").GetString()!);
                if (seedBytes.Length != MlKemFips203.SeedSize)
                {
                    // a seed of the wrong length must be refused
                    failed += Throws<ArgumentException>(() => MlKemDecapsulationKey.FromSeed(set, seedBytes)) && !valid ? 0 : 1;
                    continue;
                }

                using var key = MlKemDecapsulationKey.FromSeed(set, seedBytes);
                byte[] k = new byte[32];
                bool ran = key.TryDecapsulate(ct, k);
                byte[] ek = key.EncapsulationKey.ToArray();
                bool ok = valid
                    ? ran && k.AsSpan().SequenceEqual(H(t.GetProperty("K").GetString()!)) && ek.AsSpan().SequenceEqual(H(t.GetProperty("ek").GetString()!))
                    : !ran;
                if (!ok)
                {
                    TestContext.Current.SendDiagnosticMessage($"mlkem_{size}_test tcId {t.GetProperty("tcId")} {t.GetProperty("flags")} valid={valid} ran={ran}");
                }

                failed += ok ? 0 : 1;
            }
        }

        Report($"Wycheproof mlkem_{size}_test", run, failed, 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void WycheproofEncaps(string size)
    {
        JsonElement root = Load(Need($"wycheproof/testvectors_v1/mlkem_{size}_encaps_test.json"));
        int run = 0, failed = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlKemSet set = SetOf(g.GetProperty("parameterSet").GetString()!);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                bool valid = t.GetProperty("result").GetString() == "valid";
                byte[] c = new byte[MlKemFips203.CiphertextSize(set)];
                byte[] k = new byte[32];
                bool ran = MlKemFips203.TryEncapsulateDerandomized(H(t.GetProperty("ek").GetString()!), H(t.GetProperty("m").GetString()!), c, k);
                bool ok = valid
                    ? ran && c.AsSpan().SequenceEqual(H(t.GetProperty("c").GetString()!)) && k.AsSpan().SequenceEqual(H(t.GetProperty("K").GetString()!))
                    : !ran;
                failed += ok ? 0 : 1;
            }
        }

        Report($"Wycheproof mlkem_{size}_encaps_test", run, failed, 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void WycheproofKeyGenSeed(string size)
    {
        JsonElement root = Load(Need($"wycheproof/testvectors_v1/mlkem_{size}_keygen_seed_test.json"));
        int run = 0, failed = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlKemSet set = SetOf(g.GetProperty("parameterSet").GetString()!);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                byte[] ek = new byte[MlKemFips203.EncapsulationKeySize(set)];
                byte[] dk = new byte[MlKemFips203.DecapsulationKeySize(set)];
                bool ok = MlKemFips203.TryDeriveKeyPair(set, H(t.GetProperty("seed").GetString()!), ek, dk) &&
                          ek.AsSpan().SequenceEqual(H(t.GetProperty("ek").GetString()!)) && dk.AsSpan().SequenceEqual(H(t.GetProperty("dk").GetString()!));
                failed += ok ? 0 : 1;
            }
        }

        Report($"Wycheproof mlkem_{size}_keygen_seed_test", run, failed, 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void WycheproofSemiExpandedDecaps(string size)
    {
        JsonElement root = Load(Need($"wycheproof/testvectors_v1/mlkem_{size}_semi_expanded_decaps_test.json"));
        int run = 0, failed = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlKemSet set = SetOf(g.GetProperty("parameterSet").GetString()!);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                run++;
                bool valid = t.GetProperty("result").GetString() == "valid";
                byte[] k = new byte[32];
                bool ran = MlKemFips203.TryDecapsulate(H(t.GetProperty("dk").GetString()!), H(t.GetProperty("c").GetString()!), k);
                bool ok = valid ? ran && k.AsSpan().SequenceEqual(H(t.GetProperty("K").GetString()!)) : !ran;
                if (!ok)
                {
                    TestContext.Current.SendDiagnosticMessage($"semi_expanded {size} tcId {t.GetProperty("tcId")} ({t.GetProperty("comment")}) failed");
                }

                failed += ok ? 0 : 1;
            }
        }

        Report($"Wycheproof mlkem_{size}_semi_expanded_decaps_test", run, failed, 0);
    }

    // ---- C2SP CCTV ----

    private static List<Dictionary<string, string>> ReadBlocks(string path)
    {
        // One "name = value" per line; a block ends when a name repeats.
        var blocks = new List<Dictionary<string, string>>();
        var cur = new Dictionary<string, string>();
        foreach (string line in File.ReadLines(path))
        {
            int eq = line.IndexOf(" = ", StringComparison.Ordinal);
            if (eq < 0)
            {
                continue;
            }

            string name = line[..eq];
            if (cur.ContainsKey(name))
            {
                blocks.Add(cur);
                cur = [];
            }

            cur[name] = line[(eq + 3)..];
        }

        if (cur.Count > 0)
        {
            blocks.Add(cur);
        }

        return blocks;
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void CctvStrcmp(string size)
    {
        var set = SetOf("ML-KEM-" + size);
        int run = 0, failed = 0;
        foreach (var b in ReadBlocks(Need($"CCTV-pq/ML-KEM/strcmp/ML-KEM-{size}.txt")))
        {
            run++;
            byte[] k = new byte[32];
            bool ok = MlKemFips203.TryDecapsulate(H(b["dk"]), H(b["c"]), k) && k.AsSpan().SequenceEqual(H(b["K"]));
            failed += ok ? 0 : 1;
        }

        Assert.NotEqual(0, run);
        Report($"CCTV strcmp {size} ({set})", run, failed, 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void CctvUnluckySample(string size)
    {
        var set = SetOf("ML-KEM-" + size);
        int run = 0, failed = 0;
        foreach (var b in ReadBlocks(Need($"CCTV-pq/ML-KEM/unluckysample/ML-KEM-{size}.txt")))
        {
            run++;
            byte[] seed = [.. H(b["d"]), .. H(b["z"])];
            byte[] ek = new byte[MlKemFips203.EncapsulationKeySize(set)];
            byte[] dk = new byte[MlKemFips203.DecapsulationKeySize(set)];
            MlKemCore.TryGetParams(set, out MlKemCore.Params up);
            MlKemCore.KeyGen(up, seed.AsSpan(0, 32), seed.AsSpan(32, 32), ek, dk, appendParameterByte: false);
            byte[] c = new byte[MlKemFips203.CiphertextSize(set)];
            byte[] k = new byte[32];
            byte[] k2 = new byte[32];
            bool ok = ek.AsSpan().SequenceEqual(H(b["ek"])) && dk.AsSpan().SequenceEqual(H(b["dk"])) &&
                      MlKemFips203.TryEncapsulateDerandomized(ek, H(b["m"]), c, k) && c.AsSpan().SequenceEqual(H(b["c"])) &&
                      k.AsSpan().SequenceEqual(H(b["K"])) && MlKemFips203.TryDecapsulate(dk, c, k2) && k2.AsSpan().SequenceEqual(k);
            failed += ok ? 0 : 1;
        }

        Assert.NotEqual(0, run);
        Report($"CCTV unluckysample {size}", run, failed, 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void CctvModulusRejectsEveryInvalidKey(string size)
    {
        var set = SetOf("ML-KEM-" + size);
        string path = Need($"CCTV-pq/ML-KEM/modulus/ML-KEM-{size}.txt.gz");
        int run = 0, failed = 0;
        using var gz = new GZipStream(File.OpenRead(path), CompressionMode.Decompress);
        using var reader = new StreamReader(gz);
        byte[] c = new byte[MlKemFips203.CiphertextSize(set)];
        byte[] k = new byte[32];
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0)
            {
                continue;
            }

            run++;
            byte[] ek = H(line);
            bool ok = !MlKemFips203.CheckEncapsulationKey(set, ek) && !MlKemEncapsulationKey.TryFromBytes(set, ek, out _) &&
                      !MlKemFips203.TryEncapsulate(ek, c, k);
            failed += ok ? 0 : 1;
        }

        Assert.NotEqual(0, run);
        Report($"CCTV modulus {size}", run, failed, 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void CctvIntermediateValues(string size)
    {
        var set = SetOf("ML-KEM-" + size);
        MlKemCore.TryGetParams(set, out MlKemCore.Params p);
        // The file lists some names twice (z, dkPKE, r, ...), so take the first of each where the name is unambiguous.
        var kv = new Dictionary<string, List<string>>();
        foreach (string line in File.ReadLines(Need($"CCTV-pq/ML-KEM/intermediate/ML-KEM-{size}.txt")))
        {
            int eq = line.IndexOf(" = ", StringComparison.Ordinal);
            if (eq > 0)
            {
                (kv.TryGetValue(line[..eq], out var l) ? l : kv[line[..eq]] = []).Add(line[(eq + 3)..]);
            }
        }

        int run = 0, failed = 0;
        void Check(string what, ReadOnlySpan<byte> got, string expectedHex)
        {
            run++;
            if (!got.SequenceEqual(H(expectedHex)))
            {
                failed++;
                TestContext.Current.SendDiagnosticMessage($"CCTV intermediate {size}: {what} differs");
            }
        }

        byte[] d = H(kv["d"][0]);
        byte[] z = H(kv["z"][0]);
        byte[] ek = new byte[p.EncapsulationKeySize];
        byte[] dk = new byte[p.DecapsulationKeySize];
        MlKemCore.KeyGen(p, d, z, ek, dk, appendParameterByte: false); // these vectors follow the draft standard
        Span<byte> g = stackalloc byte[64];
        Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, g, d, default);
        Check("rho", g[..32], kv["ρ"][0]);
        Check("sigma", g[32..], kv["σ"][0]);
        Check("ek", ek, kv["ek"][0]);
        Check("dk", dk, kv["dk"][0]);
        byte[] h = new byte[32];
        Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, h, ek);
        Check("H(ek)", h, kv["H(ek)"][0]);

        // The secret vector s before and after the NTT, and e, sampled from sigma as K-PKE.KeyGen does.
        byte[] sBefore = new byte[p.K * MlKemCore.PolyBytes];
        byte[] eBefore = new byte[p.K * MlKemCore.PolyBytes];
        ushort[] f = new ushort[256];
        byte[] prf = new byte[64 * 3];
        for (int i = 0; i < 2 * p.K; i++)
        {
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, prf.AsSpan(0, 64 * p.Eta1), g[32..], new byte[] { (byte)i });
            MlKemCore.SamplePolyCbd(prf, p.Eta1, f);
            MlKemCore.ByteEncode(f, 12, (i < p.K ? sBefore : eBefore).AsSpan((i % p.K) * MlKemCore.PolyBytes, MlKemCore.PolyBytes));
        }

        Check("s", sBefore, kv["s"][0]);
        Check("e", eBefore, kv["e"][0]);

        byte[] m = H(kv["m"][0]);
        byte[] c = new byte[p.CiphertextSize];
        byte[] k = new byte[32];
        MlKemCore.Encaps(p, ek, m, c, k);
        Check("K", k, kv["K"][0]);
        Check("c", c, kv["c"][0]);
        Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, g, m, h);
        Check("r", g[32..], kv["r"][0]);
        byte[] k2 = new byte[32];
        MlKemCore.Decaps(p, dk, c, k2);
        Check("decaps K", k2, kv["K"][0]);
        byte[] kBar = new byte[32];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, kBar, z, c);
        Check("KBar", kBar, kv["KBar"][0]);
        Report($"CCTV intermediate {size}", run, failed, 0);
    }

    private static string AccumulatedHash(MlKemSet set, int count)
    {
        MlKemCore.TryGetParams(set, out MlKemCore.Params p);
        var rng = new KeccakXof(Keccak.RateShake128, Keccak.SuffixShake);
        var sink = new KeccakXof(Keccak.RateShake128, Keccak.SuffixShake);
        byte[] seed = new byte[64];
        byte[] m = new byte[32];
        byte[] ct = new byte[p.CiphertextSize];
        byte[] ek = new byte[p.EncapsulationKeySize];
        byte[] dk = new byte[p.DecapsulationKeySize];
        byte[] c = new byte[p.CiphertextSize];
        byte[] k = new byte[32];
        byte[] kd = new byte[32];
        byte[] kr = new byte[32];
        rng.Absorb([]);
        for (int i = 0; i < count; i++)
        {
            rng.Squeeze(seed);
            rng.Squeeze(m);
            rng.Squeeze(ct);
            MlKemCore.KeyGen(p, seed.AsSpan(0, 32), seed.AsSpan(32, 32), ek, dk, appendParameterByte: false);
            MlKemCore.Encaps(p, ek, m, c, k);
            MlKemCore.Decaps(p, dk, c, kd);
            Assert.True(k.AsSpan().SequenceEqual(kd));
            MlKemCore.Decaps(p, dk, ct, kr);
            sink.Absorb(ek);
            sink.Absorb(dk);
            sink.Absorb(c);
            sink.Absorb(k);
            sink.Absorb(kr);
        }

        byte[] digest = new byte[32];
        sink.Squeeze(digest);
        return Convert.ToHexStringLower(digest);
    }

    public static TheoryData<string, string> Accumulated10k => new()
    {
        { "ML-KEM-512", "845913ea5a308b803c764a9ed8e9d814ca1fd9c82ba43c7b1e64b79c7a6ec8e4" },
        { "ML-KEM-768", "f7db260e1137a742e05fe0db9525012812b004d29040a5b606aad3d134b548d3" },
        { "ML-KEM-1024", "47ac888fe61544efc0518f46094b4f8a600965fc89822acb06dc7169d24f3543" },
    };

    public static TheoryData<string, string> Accumulated1M => new()
    {
        { "ML-KEM-512", "578eeaa1156848cbf7a15bafef963b4ccabe3308ddfb7dbdd20ad965f634e81d" },
        { "ML-KEM-768", "70090cc5842aad0ec43d5042c783fae9bc320c047b5dafcb6e134821db02384d" },
        { "ML-KEM-1024", "7ccc6d803739d3db3c5ce39c7130f459db32a199c6605e3be210e5a89d4c4b95" },
    };

    [Theory]
    [MemberData(nameof(Accumulated10k))]
    public void CctvAccumulated10000(string set, string expected)
    {
        Assert.Equal(expected, AccumulatedHash(SetOf(set), 10_000));
        TestContext.Current.SendDiagnosticMessage($"CCTV accumulated {set} 10000 tests: hash matches");
    }

    [Theory]
    [MemberData(nameof(Accumulated1M))]
    public void CctvAccumulatedOneMillion(string set, string expected)
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("ONECRYPTO_LONG") == "1", "set ONECRYPTO_LONG=1 to run the million-iteration loops");
        Assert.Equal(expected, AccumulatedHash(SetOf(set), 1_000_000));
        TestContext.Current.SendDiagnosticMessage($"CCTV accumulated {set} 1000000 tests: hash matches");
    }
}
