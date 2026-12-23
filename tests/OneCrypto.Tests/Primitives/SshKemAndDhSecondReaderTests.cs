using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// sntrup761's implicit rejection and sorting, and finite-field Diffie-Hellman against the NIST ACVP safe-prime vectors and
/// against the edges of the peer value and exponent ranges.
/// </summary>
public class SshKemAndDhSecondReaderTests
{
    private static byte[] Hash(byte prefix, params byte[][] parts) =>
        SHA512.HashData([prefix, .. parts.SelectMany(p => p)])[..32];

    // NTRU Prime round 3, section 3.1: a rejected ciphertext C gives Hash_0(Hash_3(rho), C), an accepted one Hash_1(Hash_3(r), C).
    [Fact]
    public void Sntrup761RejectionIsTheSpecifiedHashForEveryAlteredByte()
    {
        using Sntrup761DecapsulationKey key = Sntrup761DecapsulationKey.Generate();
        byte[] secretKey = new byte[Sntrup761.SecretKeySize];
        key.Export(secretKey);
        byte[] rho = secretKey.AsSpan(382 + Sntrup761.PublicKeySize, 191).ToArray();
        byte[] ciphertext = new byte[Sntrup761.CiphertextSize], shared = new byte[32], got = new byte[32];
        Assert.True(key.EncapsulationKey.TryEncapsulate(ciphertext, shared));
        Assert.True(key.TryDecapsulate(ciphertext, got));
        Assert.Equal(shared, got);

        for (int i = 0; i < ciphertext.Length; i++)
        {
            byte[] altered = (byte[])ciphertext.Clone();
            altered[i] ^= (byte)(1 << (i % 8));
            Assert.True(key.TryDecapsulate(altered, got));
            Assert.Equal(Hash(0, Hash(3, rho), altered), got);
        }

        foreach (byte fill in new byte[] { 0x00, 0xFF })
        {
            byte[] altered = new byte[Sntrup761.CiphertextSize];
            altered.AsSpan().Fill(fill);
            Assert.True(key.TryDecapsulate(altered, got));
            Assert.Equal(Hash(0, Hash(3, rho), altered), got);

            // A public key from a peer is any 1158 bytes; the decoder reduces every value into range.
            byte[] publicKey = new byte[Sntrup761.PublicKeySize];
            publicKey.AsSpan().Fill(fill);
            Assert.True(Sntrup761.TryEncapsulate(publicKey, altered, got));
        }
    }

    [Fact]
    public void Sntrup761SortSortsEveryLength()
    {
        var r = new Random(6);
        for (int n = 0; n <= 900; n++)
        {
            for (int kind = 0; kind < 4; kind++)
            {
                uint[] values = new uint[n];
                for (int i = 0; i < n; i++)
                {
                    values[i] = kind switch
                    {
                        0 => (uint)r.NextInt64(0, 1L << 32),
                        1 => (uint)r.Next(2),
                        2 => (uint)(n - i),
                        _ => r.Next(2) == 0 ? (uint)r.Next(3) : uint.MaxValue - (uint)r.Next(3),
                    };
                }

                uint[] expected = (uint[])values.Clone();
                Array.Sort(expected);
                Sntrup761Core.Sort(values);
                Assert.Equal(expected, values);
            }
        }
    }

    private static JsonDocument Acvp(string folder)
    {
        string root = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
        string path = Path.Combine(root, "acvp", folder, "internalProjection.json");
        Assert.SkipUnless(File.Exists(path), "NIST ACVP finite-field vectors not fetched (tools/fetch-acvp-ffc.sh)");
        return JsonDocument.Parse(File.ReadAllBytes(path));
    }

    private static byte[] Hex(JsonElement e, string name)
    {
        string s = e.GetProperty(name).GetString()!;
        return Convert.FromHexString(s.Length % 2 == 0 ? s : "0" + s);
    }

    private static byte[] Trim(byte[] b) => b.AsSpan().TrimStart((byte)0).ToArray();

    [Theory]
    [InlineData("safePrimes-keyGen-1.0")]
    [InlineData("safePrimes-keyVer-1.0")]
    public void NistSafePrimeKeyPairs(string folder)
    {
        using JsonDocument doc = Acvp(folder);
        int count = 0;
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            FiniteFieldDhGroup dh = group.GetProperty("safePrimeGroup").GetString() switch
            {
                "MODP-2048" => FiniteFieldDhGroup.Modp2048,
                "ffdhe2048" => Ffdhe2048(),
                _ => throw new InvalidOperationException("Unknown group."),
            };
            foreach (JsonElement t in group.GetProperty("tests").EnumerateArray())
            {
                // keyVer's failing cases carry a wrong x or y on purpose.
                bool passes = !t.TryGetProperty("testPassed", out JsonElement p) || p.GetBoolean();
                using FiniteFieldDiffieHellman key = FiniteFieldDiffieHellman.FromPrivateExponent(dh, Hex(t, "x"));
                Assert.Equal(passes, Trim(key.ExportPublicKey()).AsSpan().SequenceEqual(Trim(Hex(t, "y"))));
                count++;
            }
        }

        Assert.True(count >= 6, count.ToString());
    }

    // RFC 7919 appendix A.1, read from the ACVP file's own parameters would not be an independent check of the named prime.
    private static FiniteFieldDhGroup Ffdhe2048()
    {
        using JsonDocument doc = Acvp("KAS-FFC-SSC-Sp800-56Ar3");
        JsonElement group = doc.RootElement.GetProperty("testGroups").EnumerateArray()
            .First(g => g.GetProperty("domainParameterGenerationMode").GetString() == "ffdhe2048");
        return FiniteFieldDhGroup.FromSafePrime(Hex(group, "p"), Hex(group, "g"));
    }

    [Fact]
    public void NistSharedSecretsOverFfdhe2048()
    {
        using JsonDocument doc = Acvp("KAS-FFC-SSC-Sp800-56Ar3");
        int count = 0;
        foreach (JsonElement group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            // The other ffdhe2048 group is MQV, which is not plain Diffie-Hellman.
            if (group.GetProperty("domainParameterGenerationMode").GetString() != "ffdhe2048" || group.GetProperty("scheme").GetString() != "dhEphem")
            {
                continue;
            }

            FiniteFieldDhGroup dh = Ffdhe2048();
            foreach (JsonElement t in group.GetProperty("tests").EnumerateArray())
            {
                using FiniteFieldDiffieHellman key = FiniteFieldDiffieHellman.FromPrivateExponent(dh, Hex(t, "ephemeralPrivateIut"));
                byte[] z = new byte[dh.Size];
                key.DeriveSharedSecret(Hex(t, "ephemeralPublicServer"), z);
                bool passes = !t.TryGetProperty("testPassed", out JsonElement p) || p.GetBoolean();
                Assert.True(passes == Trim(z).AsSpan().SequenceEqual(Trim(Hex(t, "z"))), $"tcId {t.GetProperty("tcId")}");
                count++;
            }
        }

        Assert.True(count > 0);
    }

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(8192)]
    public void PeerValueEdgesAndExponentLengths(int bits)
    {
        FiniteFieldDhGroup dh = bits switch { 2048 => FiniteFieldDhGroup.Modp2048, 3072 => FiniteFieldDhGroup.Modp3072, _ => FiniteFieldDhGroup.Modp8192 };
        BigInteger p = new(dh.ExportPrime(), isUnsigned: true, isBigEndian: true);
        static byte[] Bytes(BigInteger v) => v.ToByteArray(isUnsigned: true, isBigEndian: true);
        using FiniteFieldDiffieHellman key = FiniteFieldDiffieHellman.Generate(dh);
        byte[] z = new byte[dh.Size];
        foreach (byte[] bad in new[] { [], [0], [1], new byte[dh.Size + 9], Bytes(p - 1), Bytes(p), Bytes(p + 1), Bytes((p * 2) - 2), [1, .. new byte[dh.Size]] })
        {
            z.AsSpan().Fill(0xAA);
            Assert.Throws<FiniteFieldDhPublicKeyException>(() => key.DeriveSharedSecret(bad, z));
            Assert.All(z, v => Assert.Equal(0, v));
        }

        foreach (byte[] good in new[] { Bytes(2), Bytes(p - 2), [0, 0, .. Bytes(p - 2)] })
        {
            key.DeriveSharedSecret(good, z);
        }

        // The shortest and, at 2048 bits, the longest exponent: the public value is g^x with x in range.
        foreach (int exponentBits in bits == 2048 ? new[] { dh.MinPrivateExponentBits, 225, dh.MaxPrivateExponentBits } : [dh.MinPrivateExponentBits])
        {
            for (int i = 0; i < 8; i++)
            {
                using FiniteFieldDiffieHellman k = FiniteFieldDiffieHellman.Generate(dh, exponentBits);
                Assert.Equal(exponentBits, k.PrivateExponentBits);
                using FiniteFieldDiffieHellman other = FiniteFieldDiffieHellman.Generate(dh);
                byte[] one = new byte[dh.Size], two = new byte[dh.Size];
                k.DeriveSharedSecret(other.ExportPublicKey(), one);
                other.DeriveSharedSecret(k.ExportPublicKey(), two);
                Assert.Equal(one, two);
                if (bits > 2048)
                {
                    break;
                }
            }
        }
    }
}
