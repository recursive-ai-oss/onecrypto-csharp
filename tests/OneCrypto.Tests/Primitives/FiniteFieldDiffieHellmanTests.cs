using System.Numerics;
using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

public class FiniteFieldDiffieHellmanTests
{
    // A 2080-bit safe prime with generator 2, generated for these tests with `openssl dhparam 2080` (OpenSSL 3.6.2). Its size is not a
    // multiple of 64, so the top limb is half used.
    private const string Prime2080 =
        "F43A30EE2CC6EB055DB521BF705D306FADBC417F6E873430F43A0EE9D0DF595CF14D9185602DB08F04B38501A6DDC5BA" +
        "7030DEBE737DFFF3C0F04EC4FA398710B6ED0A498FE2C6E19AAB2EEC1E132FEB19F01C89424FBF3625D4FB42755FBD50" +
        "C825D111AA30576E2205A30DF60099A09940D921AFB4BAD98DDDE02C41854B05A31060B7FF377B86D2D4E0AE4361A0A3" +
        "43DB76C035DA1FDFA442535D7FCEE01111740D222335E415CDA24FEF311E9728A10BD334CD649AAE7A9CE325FF62508A" +
        "EF173C45FB761FA86ED2140945CD9E30179B37F88970A16127AEE8F10EC75E7B327B5892B590D9FBCC509ABD1188C628" +
        "7E73CFCD8473919B640E52EEB4F55E4041EA2657";

    public static TheoryData<int> NamedBits => [768, 1024, 1536, 2048, 3072, 4096, 6144, 8192];

    private static FiniteFieldDhGroup Named(int bits) => bits switch
    {
        768 => FiniteFieldDhGroup.LegacyModp768,
        1024 => FiniteFieldDhGroup.LegacyModp1024,
        1536 => FiniteFieldDhGroup.Modp1536,
        2048 => FiniteFieldDhGroup.Modp2048,
        3072 => FiniteFieldDhGroup.Modp3072,
        4096 => FiniteFieldDhGroup.Modp4096,
        6144 => FiniteFieldDhGroup.Modp6144,
        _ => FiniteFieldDhGroup.Modp8192,
    };

    private static BigInteger Number(ReadOnlySpan<byte> bigEndian) => new(bigEndian, isUnsigned: true, isBigEndian: true);

    private static byte[] Bytes(BigInteger value) => value.ToByteArray(isUnsigned: true, isBigEndian: true);

    // floor(2^bits * pi) by Machin's formula, with 64 guard bits.
    private static BigInteger ScaledPi(int bits)
    {
        BigInteger one = BigInteger.One << (bits + 64);
        BigInteger Arctan(int x)
        {
            BigInteger sum = 0, power = one / x;
            for (int n = 1; !power.IsZero; n += 2, power /= x * x)
            {
                sum += (n & 2) == 0 ? power / n : -(power / n);
            }

            return sum;
        }

        return ((16 * Arctan(5)) - (4 * Arctan(239))) >> 64;
    }

    [Theory]
    [InlineData(768, 1, 149686)]
    [InlineData(1024, 2, 129093)]
    [InlineData(1536, 5, 741804)]
    [InlineData(2048, 14, 124476)]
    [InlineData(3072, 15, 1690314)]
    [InlineData(4096, 16, 240904)]
    [InlineData(6144, 17, 929484)]
    [InlineData(8192, 18, 4743158)]
    public void NamedPrimesMatchTheRfcFormula(int bits, int number, int k)
    {
        // RFC 2409 section 6 and RFC 3526: 2^n - 2^(n-64) - 1 + 2^64 * ([2^(n-130) pi] + k), generator 2.
        BigInteger p = (BigInteger.One << bits) - (BigInteger.One << (bits - 64)) - 1 + ((ScaledPi(bits - 130) + k) << 64);
        FiniteFieldDhGroup group = Named(bits);

        Assert.Equal(Bytes(p), group.ExportPrime());
        Assert.Equal(new byte[] { 2 }, group.ExportGenerator());
        Assert.Equal(number, group.GroupNumber);
        Assert.Equal(bits, group.BitLength);
        Assert.Equal(bits / 8, group.Size);
    }

    [Theory]
    [MemberData(nameof(NamedBits))]
    public void ExponentiationMatchesBigInteger(int bits)
    {
        FiniteFieldDhGroup group = Named(bits);
        BigInteger p = Number(group.ExportPrime());

        // Exponents of several shapes: random, with long runs of zero windows, all ones, and the smallest.
        byte[] sparse = new byte[64];
        sparse[0] = 0x80;
        sparse[^1] = 3;
        byte[] ones = Enumerable.Repeat((byte)0xFF, 29).ToArray();
        foreach (byte[] x in new[] { RandomNumberGenerator.GetBytes(64), sparse, ones, [2] })
        {
            using var pair = FiniteFieldDiffieHellman.FromPrivateExponent(group, x);
            Assert.Equal(BigInteger.ModPow(2, Number(x), p), Number(pair.ExportPublicKey()));

            foreach (BigInteger y in new[] { 2, p - 2, Number(RandomNumberGenerator.GetBytes(group.Size)) % (p - 3) + 2 })
            {
                byte[] secret = new byte[group.Size];
                BigInteger expected = BigInteger.ModPow(y, Number(x), p);
                if (expected.IsOne || expected == p - 1)
                {
                    continue;
                }

                pair.DeriveSharedSecret(Bytes(y), secret);
                Assert.Equal(expected, Number(secret));
            }
        }
    }

    [Theory]
    [MemberData(nameof(NamedBits))]
    public void AgreesWithOpenSslOnNamedGroups(int bits) => AgreeWithOpenSsl(Named(bits));

    [Theory]
    [InlineData("ffdhe2048")]
    [InlineData("ffdhe3072")]
    [InlineData("ffdhe4096")]
    [InlineData("ffdhe6144")]
    [InlineData("ffdhe8192")]
    [InlineData("2080")]
    public void AgreesWithOpenSslOnCallerSuppliedGroups(string name)
    {
        byte[] prime, generator;
        if (name == "2080")
        {
            (prime, generator) = (Convert.FromHexString(Prime2080), [2]);
        }
        else
        {
            // RFC 7919's safe primes, which are not among the named groups here; OpenSSL knows them by name.
            prime = FfdhePrime(name);
            generator = [2];
        }

        FiniteFieldDhGroup group = FiniteFieldDhGroup.FromSafePrime(prime, generator);
        Assert.Null(group.GroupNumber);
        AgreeWithOpenSsl(group);
    }

    // RFC 7919 appendix A: 2^b - 2^(b-64) + 2^64 * ([2^(b-130) e] + X) - 1. The RFC gives X for each size.
    private static byte[] FfdhePrime(string name)
    {
        (int bits, int x) = name switch
        {
            "ffdhe2048" => (2048, 560316),
            "ffdhe3072" => (3072, 2625351),
            "ffdhe4096" => (4096, 5736041),
            "ffdhe6144" => (6144, 15705020),
            _ => (8192, 10965728),
        };
        BigInteger one = BigInteger.One << (bits - 130 + 64), term = one, e = 0;
        for (int n = 1; !term.IsZero; n++)
        {
            e += term;
            term /= n;
        }

        return Bytes((BigInteger.One << bits) - (BigInteger.One << (bits - 64)) + (((e >> 64) + x) << 64) - 1);
    }

    // Both directions at once: each side derives from its own private key and the other's public value.
    private static void AgreeWithOpenSsl(FiniteFieldDhGroup group)
    {
        OpenSslTool.RequireOrSkip(3, 0, "pkeyutl dh_pad");
        string dir = OpenSslTool.TempDir("dh");
        byte[] parameters = DerWriter.Sequence(DerWriter.UnsignedInteger(group.ExportPrime()), DerWriter.UnsignedInteger(group.ExportGenerator()));
        File.WriteAllText(Path.Combine(dir, "p.pem"), new string(PemEncoding.Write("DH PARAMETERS", parameters)));
        var (code, output) = OpenSslTool.RunIn(dir, "genpkey", "-paramfile", "p.pem", "-out", "k.pem");
        Assert.True(code == 0, output);
        (code, output) = OpenSslTool.RunIn(dir, "pkey", "-in", "k.pem", "-pubout", "-outform", "DER", "-out", "theirs.der");
        Assert.True(code == 0, output);

        var spki = new Asn1Reader(File.ReadAllBytes(Path.Combine(dir, "theirs.der"))).ReadSequence();
        Asn1Reader algorithm = spki.ReadSequence();
        algorithm.ReadObjectIdentifier();
        Asn1Reader theirParameters = algorithm.ReadSequence();
        Assert.Equal(Number(group.ExportPrime()), theirParameters.ReadInteger());
        byte[] theirs = Bytes(new Asn1Reader(spki.ReadBitString(out _)).ReadInteger());

        using var ours = FiniteFieldDiffieHellman.Generate(group);
        byte[] publicKey = DerWriter.Sequence(
            DerWriter.Sequence(DerWriter.Oid("1.2.840.113549.1.3.1"), parameters), // PKCS #3 dhKeyAgreement
            DerWriter.Tlv(0x03, [0], DerWriter.UnsignedInteger(ours.ExportPublicKey())));
        File.WriteAllBytes(Path.Combine(dir, "ours.der"), publicKey);
        (code, output) = OpenSslTool.RunIn(dir, "pkeyutl", "-derive", "-inkey", "k.pem", "-peerkey", "ours.der", "-peerform", "DER", "-pkeyopt", "dh_pad:1", "-out", "secret");
        Assert.True(code == 0, output);

        byte[] secret = new byte[group.Size];
        ours.DeriveSharedSecret(theirs, secret);
        Assert.Equal(File.ReadAllBytes(Path.Combine(dir, "secret")), secret);
    }

    [Theory]
    [InlineData(1024)]
    [InlineData(2048)]
    public void PeerValuesOutside2ToPMinus2AreRefused(int bits)
    {
        FiniteFieldDhGroup group = Named(bits);
        BigInteger p = Number(group.ExportPrime());
        using var pair = FiniteFieldDiffieHellman.Generate(group);
        byte[] secret = new byte[group.Size];

        foreach (BigInteger y in new[] { 0, 1, p - 1, p, p + 1, p + 2, BigInteger.One << bits, BigInteger.One << 100_000 })
        {
            secret.AsSpan().Fill(1);
            Assert.Throws<FiniteFieldDhPublicKeyException>(() => pair.DeriveSharedSecret(Bytes(y), secret));
            Assert.False(secret.AsSpan().ContainsAnyExcept((byte)0));
        }

        Assert.Throws<FiniteFieldDhPublicKeyException>(() => pair.DeriveSharedSecret([], secret));
        pair.DeriveSharedSecret(new byte[] { 0, 0, 2 }, secret); // leading zeros are ignored
        pair.DeriveSharedSecret(Bytes(p - 2), secret);
    }

    [Fact]
    public void ADegenerateSecretFromACompositeModulusIsRefused()
    {
        // p = a b with y = 1 mod a and -1 mod b: y^2 = 1, so an even exponent gives 1. p passes the cheap checks; it is not prime.
        BigInteger a = (BigInteger.One << 1100) - ((BigInteger.One << 1100) % 12) + 1;
        BigInteger b = (BigInteger.One << 1000) - ((BigInteger.One << 1000) % 12) + 11;
        while (!BigInteger.GreatestCommonDivisor(a, b).IsOne)
        {
            b += 12;
        }

        BigInteger p = a * b;
        BigInteger aInverse = Inverse(a, b);
        BigInteger y = 1 + (a * ((b - 2) * aInverse % b));
        Assert.Equal(BigInteger.One, BigInteger.ModPow(y, 2, p));

        using var pair = FiniteFieldDiffieHellman.FromPrivateExponent(FiniteFieldDhGroup.FromSafePrime(Bytes(p), [2]), [4]);
        byte[] secret = new byte[Bytes(p).Length];
        Assert.Throws<FiniteFieldDhPublicKeyException>(() => pair.DeriveSharedSecret(Bytes(y), secret));
    }

    private static BigInteger Inverse(BigInteger value, BigInteger modulus)
    {
        BigInteger r0 = modulus, r1 = value % modulus, t0 = 0, t1 = 1;
        while (!r1.IsZero)
        {
            BigInteger q = r0 / r1;
            (r0, r1) = (r1, r0 - (q * r1));
            (t0, t1) = (t1, t0 - (q * t1));
        }

        return t0 < 0 ? t0 + modulus : t0;
    }

    [Fact]
    public void MalformedAndOutOfSizeGroupsAreRefused()
    {
        byte[] good = FiniteFieldDhGroup.Modp2048.ExportPrime();
        BigInteger p = Number(good);
        static void Refused(byte[] prime, byte[] generator) =>
            Assert.Throws<FiniteFieldDhGroupException>(() => FiniteFieldDhGroup.FromSafePrime(prime, generator));

        Refused([], [2]);
        Refused(FiniteFieldDhGroup.Modp1536.ExportPrime(), [2]); // undersized
        Refused(Bytes(p >> 1), [2]); // 2047 bits
        Refused(Bytes((BigInteger.One << 8192) + 11), [2]); // 8193 bits
        Refused(new byte[1_000_000].Select(_ => (byte)0xFF).ToArray(), [2]);
        Refused(Bytes(p - 1), [2]); // even
        Refused(Bytes(p - 4), [2]); // 7 mod 12
        foreach (BigInteger g in new[] { 0, 1, p - 1, p, p + 2 })
        {
            Refused(good, Bytes(g));
        }

        FiniteFieldDhGroup padded = FiniteFieldDhGroup.FromSafePrime([0, .. good], [0, 2]);
        Assert.Equal(good, padded.ExportPrime());
        Assert.Equal(new byte[] { 2 }, padded.ExportGenerator());
        FiniteFieldDhGroup.FromSafePrime(good, Bytes(p - 2));
        FiniteFieldDhGroup.FromSafePrime(FiniteFieldDhGroup.Modp8192.ExportPrime(), [2]);
    }

    [Fact]
    public void PrivateExponentLengthAndDisposalAreChecked()
    {
        FiniteFieldDhGroup group = FiniteFieldDhGroup.Modp2048;
        Assert.Equal(224, group.MinPrivateExponentBits);
        Assert.Throws<ArgumentOutOfRangeException>(() => FiniteFieldDiffieHellman.Generate(group, 223));
        Assert.Throws<ArgumentOutOfRangeException>(() => FiniteFieldDiffieHellman.Generate(group, 2047));
        using (var shortest = FiniteFieldDiffieHellman.Generate(group, 225))
        {
            Assert.Equal(225, shortest.PrivateExponentBits);
        }

        FiniteFieldDiffieHellman pair = FiniteFieldDiffieHellman.Generate(FiniteFieldDhGroup.LegacyModp768, FiniteFieldDhGroup.LegacyModp768.MaxPrivateExponentBits);
        byte[] peer = pair.ExportPublicKey();
        Assert.Throws<ArgumentException>(() => pair.DeriveSharedSecret(peer, new byte[95]));
        pair.Dispose();
        pair.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pair.DeriveSharedSecret(peer, new byte[96]));
    }
}
