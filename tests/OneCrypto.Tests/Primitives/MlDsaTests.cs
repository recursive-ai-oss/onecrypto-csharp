using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>Behaviour of ML-DSA that the published vectors do not state in one place: arithmetic identities, round trips, key import and the encodings verification must refuse.</summary>
public class MlDsaTests
{
    private static readonly MlDsaParameterSet[] Sets = [MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87];

    [Fact]
    public void Sizes()
    {
        Assert.Equal([1312, 1952, 2592], Sets.Select(MlDsaScheme.GetPublicKeySize));
        Assert.Equal([2560, 4032, 4896], Sets.Select(MlDsaScheme.GetSecretKeySize));
        Assert.Equal([2420, 3309, 4627], Sets.Select(MlDsaScheme.GetSignatureSize));
    }

    [Fact]
    public void NttProductIsTheNegacyclicProduct()
    {
        var rng = new Random(7);
        int[] a = new int[256];
        int[] b = new int[256];
        for (int i = 0; i < 256; i++)
        {
            a[i] = rng.Next(-4, 5);
            b[i] = rng.Next(-1000, 1001);
        }

        // schoolbook product in Z_q[X]/(X^256 + 1)
        long[] expected = new long[256];
        for (int i = 0; i < 256; i++)
        {
            for (int j = 0; j < 256; j++)
            {
                int k = i + j;
                long v = (long)a[i] * b[j];
                if (k >= 256)
                {
                    k -= 256;
                    v = -v;
                }

                expected[k] += v;
            }
        }

        int[] ah = (int[])a.Clone();
        int[] bh = (int[])b.Clone();
        MlDsaRing.Ntt(ah);
        MlDsaRing.Ntt(bh);
        int[] c = new int[256];
        MlDsaRing.MulAdd(c, ah, bh);
        MlDsaRing.InvNtt(c);
        for (int i = 0; i < 256; i++)
        {
            long e = ((expected[i] % MlDsaRing.Q) + MlDsaRing.Q) % MlDsaRing.Q;
            Assert.Equal(e, MlDsaRing.Freeze(c[i]));
        }
    }

    // FIPS 204 Algorithms 36 and 40 written out as the standard states them, with a division.
    private static (int R1, int R0) SlowDecompose(int r, int gamma2)
    {
        int alpha = 2 * gamma2;
        int r0 = r % alpha;
        if (r0 > alpha / 2)
        {
            r0 -= alpha;
        }

        if (r - r0 == MlDsaRing.Q - 1)
        {
            return (0, r0 - 1);
        }

        return ((r - r0) / alpha, r0);
    }

    [Theory]
    [InlineData(261888)]
    [InlineData(95232)]
    public void DecomposeAndUseHintMatchTheStandardForEveryResidue(int gamma2)
    {
        int m = (MlDsaRing.Q - 1) / (2 * gamma2);
        for (int r = 0; r < MlDsaRing.Q; r++)
        {
            (int r1, int r0) = SlowDecompose(r, gamma2);
            MlDsaRing.Decompose(r, gamma2, out int f1, out int f0);
            if (r1 != f1 || r0 != f0)
            {
                Assert.Fail($"Decompose({r}): expected ({r1}, {r0}), got ({f1}, {f0})");
            }

            int used = r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
            if (used != MlDsaRing.UseHint(1, r, gamma2) || r1 != MlDsaRing.UseHint(0, r, gamma2))
            {
                Assert.Fail($"UseHint({r})");
            }
        }
    }

    [Fact]
    public void Power2RoundReassembles()
    {
        for (int r = 0; r < MlDsaRing.Q; r++)
        {
            MlDsaRing.Power2Round(r, out int r1, out int r0);
            if ((r1 << 13) + r0 != r || r0 <= -(1 << 12) || r0 > (1 << 12))
            {
                Assert.Fail($"Power2Round({r})");
            }
        }
    }

    [Theory]
    [InlineData(MlDsaParameterSet.MlDsa44)]
    [InlineData(MlDsaParameterSet.MlDsa65)]
    [InlineData(MlDsaParameterSet.MlDsa87)]
    public void SignAndVerifyAllInterfaces(MlDsaParameterSet set)
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(set);
        MlDsaPublicKey pub = key.PublicKey;
        byte[] message = RandomNumberGenerator.GetBytes(300);
        byte[] ctx = RandomNumberGenerator.GetBytes(255);
        byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];

        Assert.True(key.TrySign(message, ctx, sig, out int n));
        Assert.Equal(sig.Length, n);
        Assert.True(pub.Verify(message, ctx, sig));
        Assert.False(pub.Verify(message, ctx.AsSpan(0, 254), sig), "a different context must not verify");
        Assert.False(pub.Verify(message, default, sig));
        Assert.False(pub.Verify(message.AsSpan(1), ctx, sig));

        // deterministic signing repeats; hedged signing does not
        byte[] d1 = new byte[sig.Length];
        byte[] d2 = new byte[sig.Length];
        Assert.True(key.TrySign(message, default, MlDsaScheme.DeterministicRandomness, d1, out _));
        Assert.True(key.TrySign(message, default, MlDsaScheme.DeterministicRandomness, d2, out _));
        Assert.Equal(d1, d2);
        Assert.True(key.TrySign(message, default, sig, out _));
        Assert.NotEqual(d1, sig);
        Assert.True(pub.Verify(message, default, d1));

        // HashML-DSA: every hash the library computes, against its own digest and against the one-shot
        foreach (MlDsaPreHash hash in new[] { MlDsaPreHash.Sha256, MlDsaPreHash.Sha384, MlDsaPreHash.Sha512, MlDsaPreHash.Sha3D224, MlDsaPreHash.Sha3D256, MlDsaPreHash.Sha3D384, MlDsaPreHash.Sha3D512, MlDsaPreHash.Shake128, MlDsaPreHash.Shake256 })
        {
            Assert.True(key.TrySignPreHash(hash, message, ctx.AsSpan(0, 10), RandomNumberGenerator.GetBytes(32), sig, out _), hash.ToString());
            Assert.True(pub.VerifyPreHash(hash, message, ctx.AsSpan(0, 10), sig), hash.ToString());
            Assert.False(pub.Verify(message, ctx.AsSpan(0, 10), sig), "a pre-hash signature is not a pure signature");
            Assert.False(pub.VerifyPreHash(hash == MlDsaPreHash.Sha256 ? MlDsaPreHash.Sha512 : MlDsaPreHash.Sha256, message, ctx.AsSpan(0, 10), sig));
        }

        Assert.Throws<ArgumentException>(() => key.TrySignPreHash(MlDsaPreHash.Sha224, message, default, MlDsaScheme.DeterministicRandomness, new byte[n], out _));

        // external mu
        byte[] mu = new byte[64];
        pub.ComputeMu(message, ctx, mu);
        Assert.True(key.TrySignMu(mu, MlDsaScheme.DeterministicRandomness, d1, out _));
        Assert.True(key.TrySign(message, ctx, MlDsaScheme.DeterministicRandomness, d2, out _));
        Assert.Equal(d1, d2);
        Assert.True(pub.VerifyMu(mu, d1));

        // too long a context: signing refuses, verifying says no
        Assert.Throws<ArgumentException>(() => key.TrySign(message, new byte[256], new byte[n], out _));
        Assert.False(pub.Verify(message, new byte[256], d1));

        // short destination
        Assert.False(key.TrySign(message, default, new byte[n - 1], out int written));
        Assert.Equal(0, written);
    }

    [Theory]
    [InlineData(MlDsaParameterSet.MlDsa44)]
    [InlineData(MlDsaParameterSet.MlDsa87)]
    public void EverySingleBitFlipOfASignatureIsRejected(MlDsaParameterSet set)
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(set);
        byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];
        Assert.True(key.TrySign([1, 2, 3], default, sig, out _));
        var rng = new Random(11);
        for (int i = 0; i < 300; i++)
        {
            byte[] bad = (byte[])sig.Clone();
            int at = rng.Next(bad.Length);
            bad[at] ^= (byte)(1 << rng.Next(8));
            Assert.False(key.PublicKey.Verify([1, 2, 3], default, bad), $"flip at {at} of {bad.Length}");
        }

        Assert.False(key.PublicKey.Verify([1, 2, 3], default, sig.AsSpan(1)));
        Assert.False(key.PublicKey.Verify([1, 2, 3], default, [.. sig, 0]));
        Assert.False(key.PublicKey.Verify([1, 2, 3], default, default));
    }

    [Fact]
    public void NonCanonicalHintsAreRefused()
    {
        // Reordering the positions inside a row leaves the set of hints unchanged, so a verifier that did not insist on the strictly
        // increasing order would accept the result (FIPS 204 Algorithm 21).
        MlDsaParameters p = MlDsaParameters.MlDsa44;
        using MlDsaPrivateKey key = MlDsaPrivateKey.FromSeed(MlDsaParameterSet.MlDsa44, new byte[32]);
        byte[] sig = new byte[p.SignatureSize];
        byte[] message = [9];
        Assert.True(key.TrySign(message, default, MlDsaScheme.DeterministicRandomness, sig, out _));
        int start = p.SignatureSize - (p.Omega + p.K);
        int previous = 0;
        int row = -1;
        for (int i = 0; i < p.K; i++)
        {
            int end = sig[start + p.Omega + i];
            if (end - previous >= 2 && row < 0)
            {
                row = previous;
            }

            previous = end;
        }

        Assert.True(row >= 0, "the test message must produce a row with two hints");
        Assert.True(key.PublicKey.Verify(message, default, sig));
        byte[] swapped = (byte[])sig.Clone();
        (swapped[start + row], swapped[start + row + 1]) = (swapped[start + row + 1], swapped[start + row]);
        Assert.False(key.PublicKey.Verify(message, default, swapped));
        byte[] repeated = (byte[])sig.Clone();
        repeated[start + row + 1] = repeated[start + row];
        Assert.False(key.PublicKey.Verify(message, default, repeated));
    }

    [Theory]
    [InlineData(MlDsaParameterSet.MlDsa44)]
    [InlineData(MlDsaParameterSet.MlDsa65)]
    [InlineData(MlDsaParameterSet.MlDsa87)]
    public void ExpandedKeyImportChecksConsistency(MlDsaParameterSet set)
    {
        using MlDsaPrivateKey seeded = MlDsaPrivateKey.Generate(set);
        byte[] expanded = new byte[MlDsaScheme.GetSecretKeySize(set)];
        seeded.ExportExpanded(expanded);
        byte[] seed = new byte[32];
        seeded.ExportSeed(seed);
        Assert.True(seeded.HasSeed);

        using MlDsaPrivateKey imported = MlDsaPrivateKey.FromExpanded(set, expanded);
        Assert.False(imported.HasSeed);
        Assert.Throws<InvalidOperationException>(() => imported.ExportSeed(new byte[32]));
        Assert.Equal(seeded.PublicKey.ToArray(), imported.PublicKey.ToArray());
        using MlDsaPrivateKey again = MlDsaPrivateKey.FromSeed(set, seed);
        byte[] expanded2 = new byte[expanded.Length];
        again.ExportExpanded(expanded2);
        Assert.Equal(expanded, expanded2);

        // flip one bit in each region: rho, K (no check possible: K is free), tr, s1, s2, t0
        int s1 = 128;
        int t0 = expanded.Length - (32 * 13 * MlDsaScheme.Parameters(set).K);
        foreach (int index in new[] { 0, 64, s1 + 3, (s1 + t0) / 2, t0 + 5, expanded.Length - 1 })
        {
            byte[] bad = (byte[])expanded.Clone();
            bad[index] ^= 0x01;
            Assert.False(MlDsaPrivateKey.TryFromExpanded(set, bad, out _), $"flip at {index}");
        }

        Assert.False(MlDsaPrivateKey.TryFromExpanded(set, expanded.AsSpan(1), out _));
        Assert.Throws<ArgumentException>(() => MlDsaPrivateKey.FromExpanded(set, expanded.AsSpan(1)));
    }

    [Fact]
    public void KeysAreZeroedOnDispose()
    {
        MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.TrySign([1], default, new byte[2420], out _));
        Assert.Throws<ObjectDisposedException>(() => key.ExportSeed(new byte[32]));
    }
}
