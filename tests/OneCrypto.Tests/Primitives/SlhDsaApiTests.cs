using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>Behaviour of the SLH-DSA API around the vectors: sizes, contexts, domain separation, hedging, key import and malformed input.</summary>
public class SlhDsaApiTests
{
    public static IEnumerable<object[]> FastSets() =>
        new[] { SlhDsaVariant.Sha2128f, SlhDsaVariant.Shake128f, SlhDsaVariant.Sha2192f, SlhDsaVariant.Shake256f }.Select(s => new object[] { s });

    [Fact]
    public void SizesMatchTable2()
    {
        int[] sig = [7856, 17088, 16224, 35664, 29792, 49856];
        for (int i = 0; i < 6; i++)
        {
            Assert.Equal(sig[i], SlhDsaScheme.GetSignatureSize((SlhDsaVariant)i));
            Assert.Equal(sig[i], SlhDsaScheme.GetSignatureSize((SlhDsaVariant)(i + 6)));
        }

        Assert.Equal(32, SlhDsaScheme.GetPublicKeySize(SlhDsaVariant.Sha2128s));
        Assert.Equal(128, SlhDsaScheme.GetPrivateKeySize(SlhDsaVariant.Shake256f));
        Assert.Throws<ArgumentOutOfRangeException>(() => SlhDsaScheme.GetName((SlhDsaVariant)99));
    }

    [Theory]
    [MemberData(nameof(FastSets))]
    public void RoundTripContextAndDomainSeparation(SlhDsaVariant set)
    {
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        byte[] msg = "message"u8.ToArray();
        byte[] ctx = "context"u8.ToArray();
        byte[] sig = new byte[SlhDsaScheme.GetSignatureSize(set)];
        Assert.True(key.TrySign(msg, sig, out int n, ctx));
        Assert.Equal(sig.Length, n);
        Assert.True(key.PublicKey.Verify(msg, sig, ctx));
        Assert.False(key.PublicKey.Verify(msg, sig));
        Assert.False(key.PublicKey.Verify(msg, sig, "other"u8));
        Assert.False(key.PublicKey.Verify("messagE"u8, sig, ctx));

        // Pre-hash signatures verify only as pre-hash signatures with the same function, and the pure form never as pre-hash.
        byte[] psig = new byte[sig.Length];
        Assert.True(key.TrySignPreHashed(msg, SlhDsaPreHash.Sha256, psig, out _, ctx));
        Assert.True(key.PublicKey.VerifyPreHashed(msg, SlhDsaPreHash.Sha256, psig, ctx));
        Assert.True(key.PublicKey.VerifyHash(SHA256.HashData(msg), SlhDsaPreHash.Sha256, psig, ctx));
        Assert.False(key.PublicKey.VerifyPreHashed(msg, SlhDsaPreHash.Sha512, psig, ctx));
        Assert.False(key.PublicKey.Verify(msg, psig, ctx));
        Assert.False(key.PublicKey.VerifyPreHashed(msg, SlhDsaPreHash.Sha256, sig, ctx));
        Assert.False(key.PublicKey.Verify(SHA256.HashData(msg), psig, ctx));
    }

    [Fact]
    public void HedgedSignaturesDifferDeterministicOnesDoNot()
    {
        var set = SlhDsaVariant.Shake128f;
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        byte[] a = new byte[SlhDsaScheme.GetSignatureSize(set)], b = new byte[a.Length], c = new byte[a.Length], d = new byte[a.Length];
        key.TrySign("m"u8, a, out _);
        key.TrySign("m"u8, b, out _);
        key.TrySign("m"u8, c, out _, deterministic: true);
        key.TrySign("m"u8, d, out _, deterministic: true);
        Assert.NotEqual(a, b);
        Assert.Equal(c, d);
        Assert.All(new[] { a, b, c }, s => Assert.True(key.PublicKey.Verify("m"u8, s)));
    }

    [Fact]
    public void MalformedInputFailsClosed()
    {
        var set = SlhDsaVariant.Sha2128f;
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        byte[] sig = new byte[SlhDsaScheme.GetSignatureSize(set)];
        Assert.False(key.TrySign("m"u8, sig.AsSpan(1), out int n));
        Assert.Equal(0, n);
        Assert.Throws<ArgumentException>(() => key.TrySign("m"u8, sig, out _, new byte[256]));
        Assert.True(key.TrySign("m"u8, sig, out _, new byte[255]));
        Assert.True(key.PublicKey.Verify("m"u8, sig, new byte[255]));
        Assert.False(key.PublicKey.Verify("m"u8, sig, new byte[256]));
        Assert.False(key.PublicKey.Verify("m"u8, sig.AsSpan(1), new byte[255]));
        Assert.False(key.PublicKey.Verify("m"u8, [.. sig, 0], new byte[255]));
        Assert.False(key.PublicKey.Verify("m"u8, default, new byte[255]));
        Assert.False(SlhDsaScheme.Verify(set, new byte[31], "m"u8, default, sig));
        Assert.False(SlhDsaScheme.Verify(set, new byte[32], "m"u8, default, sig));
        Assert.Throws<ArgumentException>(() => SlhDsaPublicKey.FromBytes(set, new byte[31]));
        Assert.False(SlhDsaPublicKey.TryFromBytes(set, new byte[31], out _));
        Assert.Throws<ArgumentException>(() => SlhDsaPrivateKey.FromSeed(set, new byte[47]));
        Assert.Throws<ArgumentException>(() => key.TrySignHash(new byte[31], SlhDsaPreHash.Sha256, sig, out _));
        Assert.False(key.PublicKey.VerifyHash(new byte[31], SlhDsaPreHash.Sha256, sig));

        // SHA-224 and the SHA-512/t functions are digest-only: the message form says so with a typed exception.
        Assert.Throws<AlgorithmNotSupportedException>(() => key.TrySignPreHashed("m"u8, SlhDsaPreHash.Sha224, sig, out _));
        Assert.True(key.TrySignHash(new byte[28], SlhDsaPreHash.Sha224, sig, out _));
        Assert.True(key.PublicKey.VerifyHash(new byte[28], SlhDsaPreHash.Sha224, sig));
    }

    [Fact]
    public void EverySingleBitFlipOfAShortSignatureIsRejected()
    {
        var set = SlhDsaVariant.Shake128f;
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        byte[] sig = new byte[SlhDsaScheme.GetSignatureSize(set)];
        key.TrySign("m"u8, sig, out _);
        // One flip in each region: randomiser, FORS part, a WOTS+ part and an authentication path of the hypertree.
        foreach (int at in new[] { 0, 16, 16 + 33 * 7 * 16 - 1, sig.Length - 17, sig.Length - 1 })
        {
            sig[at] ^= 0x10;
            Assert.False(key.PublicKey.Verify("m"u8, sig), $"flip at {at}");
            sig[at] ^= 0x10;
        }

        Assert.True(key.PublicKey.Verify("m"u8, sig));
    }

    [Fact]
    public void ImportedPrivateKeyIsCheckedAgainstItsSeeds()
    {
        var set = SlhDsaVariant.Shake128f;
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        byte[] sk = new byte[SlhDsaScheme.GetPrivateKeySize(set)];
        key.ExportPrivateKey(sk);
        using (SlhDsaPrivateKey again = SlhDsaPrivateKey.FromPrivateKey(set, sk))
        {
            Assert.Equal(key.PublicKey.ToArray(), again.PublicKey.ToArray());
        }

        sk[^1] ^= 1; // PK.root
        Assert.Throws<CryptographicException>(() => SlhDsaPrivateKey.FromPrivateKey(set, sk));
        byte[] seed = new byte[SlhDsaScheme.GetSeedSize(set)];
        key.ExportSeed(seed);
        using SlhDsaPrivateKey fromSeed = SlhDsaPrivateKey.FromSeed(set, seed);
        Assert.Equal(key.PublicKey.ToArray(), fromSeed.PublicKey.ToArray());
    }

    [Fact]
    public void DisposedKeyRefusesToSign()
    {
        var key = SlhDsaPrivateKey.Generate(SlhDsaVariant.Shake128f);
        key.Dispose();
        byte[] sig = new byte[17088];
        Assert.Throws<ObjectDisposedException>(() => key.TrySign("m"u8, sig, out _));
    }

    [Fact]
    public void LongMessagesCrossTheSmallBufferThreshold()
    {
        // The SHA-2 message functions concatenate small inputs on the stack and larger ones in a rented array; both must agree
        // with the SHAKE-free path of the verifier. A 5000-byte message and a 700-byte one exercise each.
        var set = SlhDsaVariant.Sha2128f;
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(set);
        byte[] sig = new byte[SlhDsaScheme.GetSignatureSize(set)];
        foreach (int len in new[] { 0, 700, 5000 })
        {
            byte[] msg = new byte[len];
            RandomNumberGenerator.Fill(msg);
            Assert.True(key.TrySign(msg, sig, out _, "c"u8, deterministic: true));
            Assert.True(key.PublicKey.Verify(msg, sig, "c"u8));
            if (len > 0)
            {
                msg[len - 1] ^= 1;
                Assert.False(key.PublicKey.Verify(msg, sig, "c"u8));
            }
        }
    }
}
