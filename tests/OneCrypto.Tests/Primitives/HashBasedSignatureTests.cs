using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>Signing and verifying with LMS, HSS, XMSS and XMSS^MT keys of our own, and what a signature does and does not tolerate.</summary>
public class HashBasedSignatureTests
{
    private static readonly byte[] Message = "stateful hash-based signatures"u8.ToArray();

    private static void Tamper(Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, ReadOnlySpan<byte>, bool> verify, byte[] pub, byte[] sig)
    {
        Assert.True(verify(pub, Message, sig));
        Assert.False(verify(pub, "other"u8, sig));
        Assert.False(verify(pub, Message, sig.AsSpan(0, sig.Length - 1)));
        Assert.False(verify(pub, Message, [.. sig, 0]));
        for (int i = 0; i < sig.Length; i += Math.Max(1, sig.Length / 23))
        {
            sig[i] ^= 0x80;
            Assert.False(verify(pub, Message, sig), $"flipped byte {i}");
            sig[i] ^= 0x80;
        }

        for (int i = 0; i < pub.Length; i += 5)
        {
            pub[i] ^= 1;
            Assert.False(verify(pub, Message, sig), $"flipped public key byte {i}");
            pub[i] ^= 1;
        }
    }

    [Theory]
    [InlineData(LmsType.Sha256M32H5, LmotsType.Sha256N32W8)]
    [InlineData(LmsType.Sha256M32H5, LmotsType.Sha256N32W4)]
    [InlineData(LmsType.Sha256M24H5, LmotsType.Sha256N24W2)]
    [InlineData(LmsType.Shake256M32H5, LmotsType.Shake256N32W4)]
    [InlineData(LmsType.Shake256M24H5, LmotsType.Shake256N24W8)]
    [InlineData(LmsType.Shake256M24H5, LmotsType.Shake256N24W1)]
    public void LmsRoundTripAndTamper(LmsType lms, LmotsType ots)
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(new LmsParameters(lms, ots), new InMemorySignatureStateStore());
        byte[] sig = key.Sign(Message);
        Assert.Equal(Lms.GetSignatureSize(new LmsParameters(lms, ots)), sig.Length);
        Assert.Equal(Lms.GetPublicKeySize(lms), key.PublicKey.Length);
        Tamper(Lms.Verify, key.PublicKey.ToArray(), sig);

        // Every leaf of the tree signs and verifies, in order.
        for (int i = 1; i < 32; i++)
        {
            Assert.True(Lms.Verify(key.PublicKey, Message, key.Sign(Message)));
            Assert.Equal(31UL - (ulong)i, key.RemainingSignatures);
        }
    }

    [Theory]
    [InlineData(LmsType.Sha256M32H5, LmotsType.Sha256N32W8, LmsType.Sha256M32H5, LmotsType.Sha256N32W4)]
    [InlineData(LmsType.Sha256M24H5, LmotsType.Sha256N24W1, LmsType.Sha256M24H5, LmotsType.Sha256N24W2)]
    public void HssTwoLevelsRunPastTheFirstLowerTree(LmsType a, LmotsType b, LmsType c, LmotsType d)
    {
        LmsParameters[] levels = [new(a, b), new(c, d)];
        using HssPrivateKey key = HssPrivateKey.Generate(levels, new InMemorySignatureStateStore());
        Assert.Equal(1024UL, key.RemainingSignatures);
        Assert.Equal(Hss.GetSignatureSize(levels), key.SignatureSize);
        byte[] first = key.Sign(Message);
        Tamper(Hss.Verify, key.PublicKey.ToArray(), first);

        // 32 signatures fill the first lower tree; the next ones come from the second and are signed by the next root leaf.
        for (int i = 0; i < 40; i++)
        {
            byte[] sig = key.Sign(Message);
            Assert.True(Hss.Verify(key.PublicKey, Message, sig));
        }

        Assert.Equal(1024UL - 41, key.RemainingSignatures);
    }

    [Fact]
    public void HssKeyDerivedFromTheSameSeedsAlwaysGivesTheSamePublicKey()
    {
        LmsParameters[] levels = [new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1)];
        byte[] seed = RandomNumberGenerator.GetBytes(24);
        byte[] id = RandomNumberGenerator.GetBytes(16);
        using HssPrivateKey a = HssPrivateKey.FromSeed(levels, seed, id, new InMemorySignatureStateStore());
        using HssPrivateKey b = HssPrivateKey.FromSeed(levels, seed, id, new InMemorySignatureStateStore());
        Assert.Equal(a.PublicKey.ToArray(), b.PublicKey.ToArray());

        // The lower trees derive from the seed and position, so a restored key makes the same signature on the same leaf's tree path.
        byte[] x = a.Sign(Message);
        byte[] y = b.Sign(Message);
        Assert.True(Hss.Verify(a.PublicKey, Message, x));
        Assert.True(Hss.Verify(b.PublicKey, Message, y));
        Assert.Equal(x.AsSpan(4, 4).ToArray(), y.AsSpan(4, 4).ToArray()); // both used leaf 0 of the root tree
    }

    [Fact]
    public void LmsRejectsParameterMismatchAndBadKeys()
    {
        var store = new InMemorySignatureStateStore();
        Assert.Throws<ArgumentException>(() => LmsPrivateKey.Generate(new LmsParameters(LmsType.Sha256M32H5, LmotsType.Sha256N24W4), store));
        Assert.Throws<ArgumentException>(() => LmsPrivateKey.Generate(new LmsParameters(LmsType.Sha256M32H5, LmotsType.Shake256N32W4), store));
        Assert.Throws<ArgumentException>(() => LmsPrivateKey.Generate(new LmsParameters((LmsType)99, LmotsType.Sha256N32W4), store));
        Assert.False(Lms.Verify(new byte[10], Message, new byte[10]));
        Assert.False(Hss.Verify(new byte[60], Message, new byte[100]));
        Assert.False(Hss.Verify([], [], []));
        Assert.Equal(-1, Lms.GetSignatureSize(new LmsParameters(LmsType.Sha256M32H5, LmotsType.Sha256N24W4)));
    }

    [Theory]
    [InlineData(XmssType.Sha2H10N256)]
    [InlineData(XmssType.Sha2H10N192)]
    [InlineData(XmssType.Shake256H10N256)]
    [InlineData(XmssType.Shake256H10N192)]
    public void XmssRoundTripAndTamper(XmssType type)
    {
        using XmssPrivateKey key = XmssPrivateKey.Generate(type, new InMemorySignatureStateStore());
        Assert.Equal(1024UL, key.RemainingSignatures);
        byte[] sig = key.Sign(Message);
        Assert.Equal(Xmss.GetSignatureSize(type), sig.Length);
        Assert.Equal(Xmss.GetPublicKeySize(type), key.PublicKey.Length);
        Tamper(Xmss.Verify, key.PublicKey.ToArray(), sig);
        byte[] second = key.Sign(Message);
        Assert.NotEqual(sig, second);
        Assert.True(Xmss.Verify(key.PublicKey, Message, second));
        Assert.Equal(1022UL, key.RemainingSignatures);
    }

    [Theory]
    [InlineData(XmssMtType.Sha2H20D4N256)]
    [InlineData(XmssMtType.Sha2H40D8N192)]
    [InlineData(XmssMtType.Shake256H60D12N256)]
    [InlineData(XmssMtType.Shake256H40D8N192)]
    public void XmssMtRoundTripAcrossLowerTrees(XmssMtType type)
    {
        using XmssMtPrivateKey key = XmssMtPrivateKey.Generate(type, new InMemorySignatureStateStore());
        byte[] first = key.Sign(Message);
        Assert.Equal(XmssMt.GetSignatureSize(type), first.Length);
        Tamper(XmssMt.Verify, key.PublicKey.ToArray(), first);

        // The bottom tree has 32 leaves: signature 33 is the first one made under a new second tree.
        for (int i = 1; i < 34; i++)
        {
            Assert.True(XmssMt.Verify(key.PublicKey, Message, key.Sign(Message)), $"signature {i}");
        }
    }

    [Fact]
    public void XmssKeysFromTheSameSecretsAgree()
    {
        byte[] s = RandomNumberGenerator.GetBytes(32);
        byte[] p = RandomNumberGenerator.GetBytes(32);
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        using XmssMtPrivateKey a = XmssMtPrivateKey.FromSeeds(XmssMtType.Sha2H20D4N256, s, p, seed, new InMemorySignatureStateStore());
        using XmssMtPrivateKey b = XmssMtPrivateKey.FromSeeds(XmssMtType.Sha2H20D4N256, s, p, seed, new InMemorySignatureStateStore());
        Assert.Equal(a.PublicKey.ToArray(), b.PublicKey.ToArray());
        Assert.Equal(a.Sign(Message), b.Sign(Message)); // XMSS signing is deterministic for a given leaf
    }

    [Fact]
    public void XmssRejectsTheWrongFamilyOrLength()
    {
        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D4N256, new InMemorySignatureStateStore());
        byte[] sig = mt.Sign(Message);
        Assert.False(Xmss.Verify(mt.PublicKey, Message, sig)); // an XMSS^MT code is not an XMSS code (and the sizes differ)
        Assert.False(XmssMt.Verify(mt.PublicKey[..^1], Message, sig));
        Assert.Equal(-1, Xmss.GetPublicKeySize((XmssType)0));
        Assert.Equal(-1, XmssMt.GetSignatureSize((XmssMtType)57));
        Assert.Throws<ArgumentException>(() => XmssPrivateKey.Generate((XmssType)22, new InMemorySignatureStateStore()));
        Assert.Throws<ArgumentException>(() => XmssPrivateKey.FromSeeds(XmssType.Sha2H10N256, new byte[31], new byte[32], new byte[32], new InMemorySignatureStateStore()));
    }

    [Fact]
    public void LargeIndexAndShortInputsNeverThrow()
    {
        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D4N256, new InMemorySignatureStateStore());
        byte[] sig = mt.Sign(Message);
        sig[0] = 0xFF; // the index is above 2^20
        Assert.False(XmssMt.Verify(mt.PublicKey, Message, sig));
        for (int len = 0; len < 40; len++)
        {
            Assert.False(XmssMt.Verify(mt.PublicKey, Message, new byte[len]));
            Assert.False(Xmss.Verify(new byte[len], Message, sig));
        }
    }

    [Fact]
    public void WipedKeyRefusesToSign()
    {
        LmsPrivateKey key = LmsPrivateKey.Generate(new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), new InMemorySignatureStateStore());
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.Sign(Message));
        Assert.Throws<ObjectDisposedException>(() => key.Export());
    }

    [Fact]
    public void SmallBufferIsRejectedWithoutSpendingALeaf()
    {
        using LmsPrivateKey key = LmsPrivateKey.Generate(new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), new InMemorySignatureStateStore());
        ulong before = key.RemainingSignatures;
        Assert.Throws<ArgumentException>(() => key.Sign(Message, new byte[10]));
        Assert.Equal(before, key.RemainingSignatures);
        _ = BinaryPrimitives.ReadUInt32BigEndian(key.Sign(Message));
    }

    [Fact]
    public void RandomlyDamagedInputNeverThrows()
    {
        using HssPrivateKey hss = HssPrivateKey.Generate([new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), new(LmsType.Sha256M24H5, LmotsType.Sha256N24W1)], new InMemorySignatureStateStore());
        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D4N192, new InMemorySignatureStateStore());
        byte[] hssSig = hss.Sign(Message);
        byte[] mtSig = mt.Sign(Message);
        var rng = new Random(57);
        int rounds = int.TryParse(Environment.GetEnvironmentVariable("ONECRYPTO_MUTATION_ROUNDS"), out int r) ? r : 3000;
        for (int round = 0; round < rounds; round++)
        {
            byte[] a = (byte[])hssSig.Clone();
            byte[] b = (byte[])mtSig.Clone();
            for (int k = rng.Next(1, 4); k > 0; k--)
            {
                a[rng.Next(a.Length)] = (byte)rng.Next(256);
                b[rng.Next(b.Length)] = (byte)rng.Next(256);
            }

            byte[] pub = hss.PublicKey.ToArray();
            pub[rng.Next(pub.Length)] ^= (byte)(1 << rng.Next(8));
            _ = Hss.Verify(pub, Message, a);
            _ = Hss.Verify(pub.AsSpan(0, rng.Next(pub.Length)), Message, a);
            int cut = rng.Next(a.Length);
            Assert.False(Hss.Verify(hss.PublicKey, Message, a.AsSpan(0, round % 2 == 0 ? a.Length : cut)) && round % 2 == 1);
            _ = Lms.Verify(hss.PublicKey[4..], Message, a);
            _ = XmssMt.Verify(mt.PublicKey, Message, b.AsSpan(0, round % 2 == 0 ? b.Length : rng.Next(b.Length)));
        }
    }
}
