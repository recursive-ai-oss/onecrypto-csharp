using System.Security.Cryptography;
using System.Text.Json;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// ML-DSA against the published vectors: NIST ACVP (key generation, signature generation including the second revision, signature
/// verification), Wycheproof (verify, sign from seed, sign from expanded key) and the C2SP accumulated tests. The suites are fetched
/// by tools/fetch-mldsa-vectors.sh and tools/fetch-wycheproof.sh and never committed; a test whose suite is absent is skipped.
/// </summary>
public class MlDsaVectorTests
{
    private static MlDsaParameterSet ParseSet(string name) => name switch
    {
        "ML-DSA-44" => MlDsaParameterSet.MlDsa44,
        "ML-DSA-65" => MlDsaParameterSet.MlDsa65,
        "ML-DSA-87" => MlDsaParameterSet.MlDsa87,
        _ => throw new InvalidOperationException(name),
    };

    private static JsonElement Acvp(string directory)
    {
        string path = Path.Combine(TestFiles.Vectors, "acvp", directory, "internalProjection.json");
        Assert.SkipUnless(File.Exists(path), $"ACVP vectors are not fetched ({path}); run tools/fetch-mldsa-vectors.sh");
        return JsonDocument.Parse(File.ReadAllBytes(path)).RootElement;
    }

    private static byte[] Hx(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) ? Hex.Decode(v.GetString()!) : [];

    private static void Note(string text) => TestContext.Current.TestOutputHelper?.WriteLine(text);

    // The pre-hash digest of an ACVP message. SHA-224 and SHA-512/t are not computed by the library (nothing in the platform
    // offers them), so the test gets those from the openssl program; null when it is not available.
    private static byte[]? Digest(string algorithm, byte[] message, out MlDsaPreHash hash)
    {
        hash = algorithm switch
        {
            "SHA2-224" => MlDsaPreHash.Sha224,
            "SHA2-256" => MlDsaPreHash.Sha256,
            "SHA2-384" => MlDsaPreHash.Sha384,
            "SHA2-512" => MlDsaPreHash.Sha512,
            "SHA2-512/224" => MlDsaPreHash.Sha512T224,
            "SHA2-512/256" => MlDsaPreHash.Sha512T256,
            "SHA3-224" => MlDsaPreHash.Sha3D224,
            "SHA3-256" => MlDsaPreHash.Sha3D256,
            "SHA3-384" => MlDsaPreHash.Sha3D384,
            "SHA3-512" => MlDsaPreHash.Sha3D512,
            "SHAKE-128" => MlDsaPreHash.Shake128,
            "SHAKE-256" => MlDsaPreHash.Shake256,
            _ => throw new InvalidOperationException(algorithm),
        };
        if (hash is MlDsaPreHash.Sha224 or MlDsaPreHash.Sha512T224 or MlDsaPreHash.Sha512T256)
        {
            if (!OpenSslTool.Available)
            {
                return null;
            }

            string file = Path.Combine(OpenSslTool.TempDir("mldsa"), "prehash.bin");
            File.WriteAllBytes(file, message);
            string flag = hash switch { MlDsaPreHash.Sha224 => "-sha224", MlDsaPreHash.Sha512T224 => "-sha512-224", _ => "-sha512-256" };
            (int code, string output) = OpenSslTool.Run("dgst", flag, "-hex", file);
            string trimmed = output.Trim();
            return code == 0 ? Hex.Decode(trimmed[(trimmed.LastIndexOf("= ", StringComparison.Ordinal) + 2)..]) : null;
        }

        byte[] digest = new byte[MlDsaScheme.GetDigestSize(hash)];
        MlDsaScheme.PreHash(hash, message, digest);
        return digest;
    }

    [Fact]
    public void AcvpKeyGen()
    {
        JsonElement root = Acvp("ML-DSA-keyGen-FIPS204");
        int run = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlDsaParameterSet set = ParseSet(g.GetProperty("parameterSet").GetString()!);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                byte[] seed = Hx(t, "seed");
                byte[] pk = new byte[MlDsaScheme.GetPublicKeySize(set)];
                byte[] sk = new byte[MlDsaScheme.GetSecretKeySize(set)];
                MlDsaScheme.DeriveKeyPair(set, seed, pk, sk);
                Assert.Equal(Hx(t, "pk"), pk);
                Assert.Equal(Hx(t, "sk"), sk);
                using MlDsaPrivateKey key = MlDsaPrivateKey.FromSeed(set, seed);
                Assert.Equal(pk, key.PublicKey.ToArray());
                run++;
            }
        }

        Note($"ACVP keyGen: {run} cases, 0 failures");
        Assert.Equal(75, run);
    }

    [Theory]
    [InlineData("ML-DSA-sigGen-FIPS204", 360)]
    [InlineData("ML-DSA-sigGen-FIPS204-tr1", 720)]
    public void AcvpSigGen(string directory, int expectedCases)
    {
        JsonElement root = Acvp(directory);
        int run = 0;
        int skipped = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlDsaParameterSet set = ParseSet(g.GetProperty("parameterSet").GetString()!);
            MlDsaParameters p = MlDsaScheme.Parameters(set);
            bool deterministic = g.GetProperty("deterministic").GetBoolean();
            string iface = g.GetProperty("signatureInterface").GetString()!;
            string preHash = g.GetProperty("preHash").GetString()!;
            bool externalMu = g.GetProperty("externalMu").GetBoolean();
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                byte[] sk = Hx(t, "sk");
                byte[] pk = Hx(t, "pk");
                byte[] expected = Hx(t, "signature");
                byte[] rnd = deterministic ? new byte[32] : Hx(t, "rnd");
                byte[] sig = new byte[p.SignatureSize];
                byte[] mu = new byte[64];
                byte[] tr = sk.AsSpan(64, 64).ToArray();
                var publicKey = MlDsaPublicKey.FromBytes(set, pk);
                if (iface == "external" && preHash == "pure")
                {
                    byte[] message = Hx(t, "message");
                    byte[] ctx = Hx(t, "context");
                    Assert.True(MlDsaScheme.TrySign(set, sk, message, ctx, rnd, sig, out _));
                    Assert.Equal(expected, sig);
                    Assert.True(publicKey.Verify(message, ctx, expected));
                }
                else if (iface == "external")
                {
                    byte[] message = Hx(t, "message");
                    byte[] ctx = Hx(t, "context");
                    byte[]? digest = Digest(t.GetProperty("hashAlg").GetString()!, message, out MlDsaPreHash hash);
                    if (digest is null)
                    {
                        skipped++;
                        continue;
                    }

                    publicKey.ComputeMuDigest(hash, digest, ctx, mu);
                    MlDsaCore.Sign(p, sk, mu, rnd, sig);
                    Assert.Equal(expected, sig);
                    Assert.True(publicKey.VerifyDigest(hash, digest, ctx, expected));
                    if (hash is not (MlDsaPreHash.Sha224 or MlDsaPreHash.Sha512T224 or MlDsaPreHash.Sha512T256))
                    {
                        Assert.True(publicKey.VerifyPreHash(hash, message, ctx, expected));
                    }
                }
                else if (externalMu)
                {
                    Assert.True(MlDsaCore.Sign(p, sk, Hx(t, "mu"), rnd, sig));
                    Assert.Equal(expected, sig);
                    Assert.True(publicKey.VerifyMu(Hx(t, "mu"), expected));
                }
                else
                {
                    // Sign_internal: the message is M' itself.
                    MlDsaCore.ComputeMu(tr, default, Hx(t, "message"), mu);
                    Assert.True(MlDsaCore.Sign(p, sk, mu, rnd, sig));
                    Assert.Equal(expected, sig);
                    Assert.True(publicKey.VerifyMu(mu, expected));
                }

                if (t.TryGetProperty("seed", out JsonElement seed))
                {
                    byte[] pk2 = new byte[p.PublicKeySize];
                    byte[] sk2 = new byte[p.SecretKeySize];
                    MlDsaScheme.DeriveKeyPair(set, Hex.Decode(seed.GetString()!), pk2, sk2);
                    Assert.Equal(sk, sk2);
                }

                run++;
            }
        }

        Note($"ACVP {directory}: {run} run, {skipped} skipped, 0 failures");
        Assert.Equal(expectedCases, run + skipped);
        Assert.True(skipped == 0 || !OpenSslTool.Available, "digests need openssl");
    }

    [Fact]
    public void AcvpSigVer()
    {
        JsonElement root = Acvp("ML-DSA-sigVer-FIPS204");
        int run = 0;
        int skipped = 0;
        int rejected = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlDsaParameterSet set = ParseSet(g.GetProperty("parameterSet").GetString()!);
            MlDsaParameters p = MlDsaScheme.Parameters(set);
            string iface = g.GetProperty("signatureInterface").GetString()!;
            string preHash = g.GetProperty("preHash").GetString()!;
            bool externalMu = g.GetProperty("externalMu").GetBoolean();
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                byte[] pk = Hx(t, "pk");
                byte[] sig = Hx(t, "signature");
                bool expected = t.GetProperty("testPassed").GetBoolean();
                var publicKey = MlDsaPublicKey.FromBytes(set, pk);
                bool actual;
                if (iface == "external" && preHash == "pure")
                {
                    actual = publicKey.Verify(Hx(t, "message"), Hx(t, "context"), sig);
                }
                else if (iface == "external")
                {
                    byte[]? digest = Digest(t.GetProperty("hashAlg").GetString()!, Hx(t, "message"), out MlDsaPreHash hash);
                    if (digest is null)
                    {
                        skipped++;
                        continue;
                    }

                    actual = publicKey.VerifyDigest(hash, digest, Hx(t, "context"), sig);
                }
                else if (externalMu)
                {
                    actual = publicKey.VerifyMu(Hx(t, "mu"), sig);
                }
                else
                {
                    byte[] tr = new byte[64];
                    MlDsaCore.ComputeTr(pk, tr);
                    byte[] mu = new byte[64];
                    MlDsaCore.ComputeMu(tr, default, Hx(t, "message"), mu);
                    actual = MlDsaCore.Verify(p, pk, mu, sig);
                }

                Assert.True(expected == actual, $"tcId {t.GetProperty("tcId").GetInt32()}: expected {expected}, {t.GetProperty("reason").GetString()}");
                if (!expected)
                {
                    rejected++;
                }

                run++;
            }
        }

        Note($"ACVP sigVer: {run} run ({rejected} expected rejections), {skipped} skipped, 0 failures");
        Assert.Equal(180, run + skipped);
    }

    [Theory]
    [InlineData("44")]
    [InlineData("65")]
    [InlineData("87")]
    public void WycheproofVerify(string bits)
    {
        string path = TestFiles.Wycheproof($"mldsa_{bits}_verify_test.json");
        JsonElement root = JsonDocument.Parse(File.ReadAllBytes(path)).RootElement;
        MlDsaParameterSet set = ParseSet("ML-DSA-" + bits);
        int run = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            byte[] pk = Hx(g, "publicKey");
            bool keyOk = MlDsaPublicKey.TryFromBytes(set, pk, out MlDsaPublicKey? key);
            foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
            {
                bool expected = t.GetProperty("result").GetString() == "valid";
                bool actual = keyOk && key!.Verify(Hx(t, "msg"), Hx(t, "ctx"), Hx(t, "sig"));
                Assert.True(expected == actual, $"tcId {t.GetProperty("tcId").GetInt32()}: {t.GetProperty("comment").GetString()}");
                run++;
            }
        }

        Note($"Wycheproof mldsa_{bits}_verify_test: {run} cases, 0 failures");
        Assert.Equal(root.GetProperty("numberOfTests").GetInt32(), run);
    }

    [Theory]
    [InlineData("44", true)]
    [InlineData("65", true)]
    [InlineData("87", true)]
    [InlineData("44", false)]
    [InlineData("65", false)]
    [InlineData("87", false)]
    public void WycheproofSign(string bits, bool fromSeed)
    {
        string path = TestFiles.Wycheproof($"mldsa_{bits}_sign_{(fromSeed ? "seed" : "noseed")}_test.json");
        JsonElement root = JsonDocument.Parse(File.ReadAllBytes(path)).RootElement;
        MlDsaParameterSet set = ParseSet("ML-DSA-" + bits);
        MlDsaParameters p = MlDsaScheme.Parameters(set);
        int run = 0;
        int invalid = 0;
        foreach (JsonElement g in root.GetProperty("testGroups").EnumerateArray())
        {
            MlDsaPrivateKey? key;
            try
            {
                key = fromSeed ? MlDsaPrivateKey.FromSeed(set, Hx(g, "privateSeed")) : MlDsaPrivateKey.FromExpanded(set, Hx(g, "privateKey"));
            }
            catch (Exception e) when (e is ArgumentException or CryptographicException)
            {
                key = null;
            }

            using (key)
            {
                foreach (JsonElement t in g.GetProperty("tests").EnumerateArray())
                {
                    bool expectValid = t.GetProperty("result").GetString() == "valid";
                    byte[] rnd = t.TryGetProperty("rnd", out JsonElement r) ? Hex.Decode(r.GetString()!) : new byte[32];
                    byte[] sig = new byte[p.SignatureSize];
                    bool produced = false;
                    if (key is not null)
                    {
                        try
                        {
                            if (t.TryGetProperty("msg", out JsonElement msg))
                            {
                                byte[] ctx = Hx(t, "ctx");
                                produced = key.TrySign(Hex.Decode(msg.GetString()!), ctx, rnd, sig, out _);
                                if (produced && t.TryGetProperty("mu", out JsonElement mu0))
                                {
                                    byte[] mu = new byte[64];
                                    key.PublicKey.ComputeMu(Hex.Decode(msg.GetString()!), ctx, mu);
                                    Assert.Equal(Hex.Decode(mu0.GetString()!), mu);
                                }
                            }
                            else
                            {
                                produced = key.TrySignMu(Hx(t, "mu"), rnd, sig, out _);
                            }
                        }
                        catch (ArgumentException)
                        {
                            produced = false; // a context over 255 bytes
                        }
                    }

                    Assert.True(expectValid == produced, $"tcId {t.GetProperty("tcId").GetInt32()}: {t.GetProperty("comment").GetString()}");
                    if (expectValid)
                    {
                        Assert.Equal(Hx(t, "sig"), sig);
                        Assert.True(key!.PublicKey.VerifyMu(t.TryGetProperty("mu", out JsonElement m) ? Hex.Decode(m.GetString()!) : ComputeMu(key, t), sig));
                    }
                    else
                    {
                        invalid++;
                    }

                    run++;
                }
            }
        }

        Note($"Wycheproof mldsa_{bits}_sign_{(fromSeed ? "seed" : "noseed")}_test: {run} cases ({invalid} expected failures), 0 failures");
        Assert.Equal(root.GetProperty("numberOfTests").GetInt32(), run);
    }

    private static byte[] ComputeMu(MlDsaPrivateKey key, JsonElement t)
    {
        byte[] mu = new byte[64];
        key.PublicKey.ComputeMu(Hx(t, "msg"), Hx(t, "ctx"), mu);
        return mu;
    }

    // ---- C2SP accumulated tests ----

    private static string CctvReadme()
    {
        string path = Path.Combine(TestFiles.Vectors, "CCTV-pq", "ML-DSA", "accumulated", "README.md");
        Assert.SkipUnless(File.Exists(path), $"CCTV ML-DSA files are not fetched ({path}); run tools/fetch-mldsa-vectors.sh");
        return File.ReadAllText(path);
    }

    // The README lists, per set, "- <n> iterations: `<hex>`". Returns the digest for the set and iteration count.
    private static byte[] CctvDigest(string readme, string set, int iterations)
    {
        int start = readme.IndexOf("### " + set, StringComparison.Ordinal);
        string section = readme[start..];
        string marker = $"- {iterations:N0} iterations: `".Replace(',', ' ');
        int at = section.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(at >= 0, marker);
        return Convert.FromHexString(section.AsSpan(at + marker.Length, 64));
    }

    private static void Accumulated(int iterations)
    {
        Assert.SkipUnless(Shake128.IsSupported, "the platform has no SHAKE128 to drive the generator");
        string readme = CctvReadme();
        foreach (string name in new[] { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" })
        {
            MlDsaParameterSet set = ParseSet(name);
            byte[] seeds = Shake128.HashData([], 32 * iterations);
            using var accumulator = new Shake128();
            byte[] pk = new byte[MlDsaScheme.GetPublicKeySize(set)];
            byte[] sk = new byte[MlDsaScheme.GetSecretKeySize(set)];
            byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];
            for (int i = 0; i < iterations; i++)
            {
                ReadOnlySpan<byte> seed = seeds.AsSpan(32 * i, 32);
                MlDsaScheme.DeriveKeyPair(set, seed, pk, sk);
                accumulator.AppendData(pk);
                Assert.True(MlDsaScheme.TrySign(set, sk, default, default, MlDsaScheme.DeterministicRandomness, sig, out _));
                accumulator.AppendData(sig);
                Assert.True(MlDsaScheme.Verify(set, pk, default, default, sig));
            }

            Assert.Equal(CctvDigest(readme, name, iterations), accumulator.GetHashAndReset(32));
        }

        Note($"CCTV accumulated {iterations} iterations: 3 sets, 0 failures");
    }

    [Fact]
    public void CctvAccumulated100() => Accumulated(100);

    [Fact]
    public void CctvAccumulated10000() => Accumulated(10_000);

    /// <summary>
    /// The C2SP exhaustive field-operation test: for every r in Z_q, r mod+-q, its norm, Power2Round, and (for each gamma2) HighBits,
    /// UseHint(1, r), LowBits and its norm, written as decimal lines into a SHAKE128 whose output is compared with the published
    /// digest. This checks the library's rounding and hint functions on every input.
    /// </summary>
    [Fact]
    public void CctvFieldOperations()
    {
        Assert.SkipUnless(Shake128.IsSupported, "the platform has no SHAKE128 to drive the generator");
        string readme = CctvReadme();
        int at = readme.IndexOf("```\nf9", StringComparison.Ordinal);
        Assert.True(at >= 0);
        string expected = readme.Substring(at + 4, 64);
        using var h = new Shake128();
        var sb = new System.Text.StringBuilder(1 << 20);
        int g32 = (MlDsaRing.Q - 1) / 32;
        int g88 = (MlDsaRing.Q - 1) / 88;
        for (int r = 0; r < MlDsaRing.Q; r++)
        {
            int centred = MlDsaRing.Centred(r);
            MlDsaRing.Power2Round(r, out int r1p, out int r0p);
            sb.Append(centred).Append('\n').Append(Math.Abs(centred)).Append('\n').Append(r1p).Append('\n')
                .Append(r0p < 0 ? r0p + MlDsaRing.Q : r0p).Append('\n');
            foreach (int gamma2 in new[] { g88, g32 })
            {
                MlDsaRing.Decompose(r, gamma2, out int hi, out int lo);
                int used = MlDsaRing.UseHint(1, r, gamma2);
                sb.Append(hi).Append('\n').Append(used).Append('\n').Append(lo).Append('\n').Append(Math.Abs(lo)).Append('\n');
            }

            if (sb.Length > (1 << 20) - 400)
            {
                h.AppendData(System.Text.Encoding.ASCII.GetBytes(sb.ToString()));
                sb.Clear();
            }
        }

        h.AppendData(System.Text.Encoding.ASCII.GetBytes(sb.ToString()));
        Assert.Equal(expected, Convert.ToHexString(h.GetHashAndReset(32)), ignoreCase: true);
        Note("CCTV field operations: digest matched for all 8,380,417 values of r");
    }
}
