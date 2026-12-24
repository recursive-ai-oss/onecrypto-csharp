using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

public class Sntrup761Tests
{
    private const int P = Sntrup761Core.P;
    private const int Q = Sntrup761Core.Q;

    [Fact]
    public void SizesAreThoseOfTheSubmission()
    {
        Assert.Equal(1158, Sntrup761.PublicKeySize);
        Assert.Equal(1763, Sntrup761.SecretKeySize);
        Assert.Equal(1039, Sntrup761.CiphertextSize);
        Assert.Equal(32, Sntrup761.SharedSecretSize);
    }

    [Fact]
    public void RoundTripAndImplicitRejection()
    {
        for (int run = 0; run < 10; run++)
        {
            using var key = Sntrup761DecapsulationKey.Generate();
            byte[] ct = new byte[Sntrup761.CiphertextSize];
            byte[] sent = new byte[32];
            byte[] received = new byte[32];
            Assert.True(key.EncapsulationKey.TryEncapsulate(ct, sent));
            Assert.True(key.TryDecapsulate(ct, received));
            Assert.Equal(sent, received);

            byte[] sk = new byte[Sntrup761.SecretKeySize];
            key.Export(sk);
            using var again = Sntrup761DecapsulationKey.FromBytes(sk);
            Assert.Equal(key.EncapsulationKey.ToArray(), again.EncapsulationKey.ToArray());

            // A bit flip in the rounded polynomial and one in the confirmation hash: each gives Hash_0(Hash_3(rho), C).
            foreach (int position in new[] { run * 97, Sntrup761.CiphertextSize - 1 - run })
            {
                byte[] bad = (byte[])ct.Clone();
                bad[position] ^= (byte)(1 << (run % 8));
                byte[] rejected = new byte[32];
                Assert.True(again.TryDecapsulate(bad, rejected));
                Assert.NotEqual(sent, rejected);
                byte[] rho = sk[(Sntrup761Core.PublicKeyOffset + Sntrup761.PublicKeySize)..^32];
                Assert.Equal(Hash(0, [.. Hash(3, rho), .. bad]), rejected);
            }
        }
    }

    // A secret key written down by hand (f and v from a repeating pattern, a public key of arbitrary bytes): the answer pins decoding,
    // both multiplications, the encodings and the hashes, so a build cannot pass by only agreeing with itself. The same answer is
    // checked in the AOT and browser smoke apps.
    [Fact]
    public void ConstructedKeyGivesTheRecordedSecret() => Assert.True(OneCrypto.Smoke.Sntrup761Smoke.Run());

    [Fact]
    public void WrongSizesAndMalformedSecretKeysAreRefused()
    {
        byte[] pk = new byte[Sntrup761.PublicKeySize];
        byte[] sk = new byte[Sntrup761.SecretKeySize];
        byte[] ct = new byte[Sntrup761.CiphertextSize];
        byte[] ss = new byte[32];
        Assert.False(Sntrup761.TryGenerateKeyPair(pk.AsSpan(1), sk));
        Assert.False(Sntrup761.TryGenerateKeyPair(pk, sk.AsSpan(1)));
        Assert.True(Sntrup761.TryGenerateKeyPair(pk, sk));
        Assert.False(Sntrup761.TryEncapsulate(pk.AsSpan(1), ct, ss));
        Assert.False(Sntrup761.TryEncapsulate(pk, ct.AsSpan(1), ss));
        Assert.False(Sntrup761.TryEncapsulate(pk, ct, ss.AsSpan(1)));
        Assert.True(Sntrup761.TryEncapsulate(pk, ct, ss));
        Assert.False(Sntrup761.TryDecapsulate(sk.AsSpan(1), ct, ss));
        Assert.False(Sntrup761.TryDecapsulate(sk, ct.AsSpan(1), ss));
        Assert.False(Sntrup761.TryDecapsulate(sk, ct, ss.AsSpan(1)));
        Assert.Throws<ArgumentException>(() => Sntrup761EncapsulationKey.FromBytes(pk.AsSpan(1)));

        byte[] digit = (byte[])sk.Clone();
        digit[200] |= 0x30;
        Assert.False(Sntrup761.CheckSecretKey(digit));
        Assert.False(Sntrup761.TryDecapsulate(digit, ct, ss));
        byte[] hash = (byte[])sk.Clone();
        hash[500] ^= 1; // in the stored public key, so the stored hash no longer matches
        Assert.False(Sntrup761DecapsulationKey.TryFromBytes(hash, out _));
        Assert.Throws<ArgumentException>(() => Sntrup761DecapsulationKey.FromBytes(hash));

        var key = Sntrup761DecapsulationKey.FromBytes(sk);
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.TryDecapsulate(ct, ss));
        Assert.Throws<ObjectDisposedException>(() => key.Export(sk));
    }

    [Fact]
    public void EncapsulateAndDecapsulateAllocateNothing()
    {
        using var key = Sntrup761DecapsulationKey.Generate();
        byte[] pk = key.EncapsulationKey.ToArray();
        byte[] ct = new byte[Sntrup761.CiphertextSize];
        byte[] ss = new byte[32];
        Sntrup761.TryEncapsulate(pk, ct, ss);
        key.TryDecapsulate(ct, ss);
        // The smallest of several measurements: a collection forced by another thread can add to this thread's counter.
        long allocated = long.MaxValue;
        for (int attempt = 0; attempt < 10 && allocated != 0; attempt++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 20; i++)
            {
                Sntrup761.TryEncapsulate(pk, ct, ss);
                key.TryDecapsulate(ct, ss);
            }

            allocated = Math.Min(allocated, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        Assert.Equal(0, allocated);
    }

    [Fact]
    public void SortOrdersLikeTheLibrarySort()
    {
        // Zero-one principle: a network that sorts every 0/1 input of a length sorts every input of that length.
        for (int n = 0; n <= 16; n++)
        {
            for (int bits = 0; bits < 1 << n; bits++)
            {
                uint[] values = [.. Enumerable.Range(0, n).Select(i => (uint)(bits >> i) & 1)];
                Sntrup761Core.Sort(values);
                for (int i = 1; i < n; i++)
                {
                    Assert.True(values[i - 1] <= values[i]);
                }
            }
        }

        var random = new Random(761);
        for (int run = 0; run < 50; run++)
        {
            uint[] values = [.. Enumerable.Range(0, run < 25 ? P : 17 + (run * 13)).Select(_ => (uint)random.NextInt64(0, 1L << 32))];
            uint[] expected = [.. values.Order()];
            Sntrup761Core.Sort(values);
            Assert.Equal(expected, values);
        }
    }

    [Fact]
    public void ShortElementsHaveWeightW()
    {
        int[] a = new int[P];
        for (int run = 0; run < 20; run++)
        {
            Sntrup761Core.RandomShort(a);
            Assert.All(a, c => Assert.InRange(c, -1, 1));
            Assert.Equal(Sntrup761Core.W, a.Count(c => c != 0));
            int[] same = (int[])a.Clone();
            Sntrup761Core.SelectWeightW(same);
            Assert.Equal(a, same);
        }

        int[] wrong = new int[P];
        wrong[700] = -1;
        Sntrup761Core.SelectWeightW(wrong);
        Assert.Equal(Enumerable.Range(0, P).Select(i => i < Sntrup761Core.W ? 1 : 0), wrong);
    }

    [Fact]
    public void ReductionsAreExactOverTheirRanges()
    {
        for (int x = -12_000_000; x <= 12_000_000; x++)
        {
            int q = Sntrup761Core.ModQ(x);
            int three = Sntrup761Core.Mod3(x % (1 << 23));
            if (q is < -2295 or > 2295 || (x - q) % Q != 0 || three is < -1 or > 1 || ((x % (1 << 23)) - three) % 3 != 0)
            {
                Assert.Fail($"wrong at {x}");
            }
        }
    }

    [Fact]
    public void LazyReductionStaysWithinItsBound()
    {
        const int Bound = 4600;
        int[] lanes = new int[Vector<int>.Count];
        for (int x = -2 * Bound * Bound; x <= 2 * Bound * Bound; x += lanes.Length)
        {
            for (int i = 0; i < lanes.Length; i++)
            {
                lanes[i] = x + i;
            }

            Vector<int> reduced = Sntrup761Core.ReduceLazily(new Vector<int>(lanes));
            for (int i = 0; i < lanes.Length; i++)
            {
                if (Math.Abs(reduced[i]) > Bound || (lanes[i] - reduced[i]) % Q != 0)
                {
                    Assert.Fail($"wrong at {lanes[i]}: {reduced[i]}");
                }
            }
        }
    }

    [Fact]
    public void InversesMultiplyBackToOne()
    {
        var random = new Random(3);
        int[] inverse = new int[P];
        int[] product = new int[P];
        int[] one = new int[P];
        one[0] = 1;
        int invertible = 0;
        for (int run = 0; run < 25; run++)
        {
            int[] small = [.. Enumerable.Range(0, P).Select(_ => random.Next(-1, 2))];
            if (Sntrup761Core.InvertMod3(small, inverse))
            {
                invertible++;
                Sntrup761Core.MultiplyMod3(small, inverse, product);
                Assert.Equal(one, product);
            }

            // InvertTimes3ModQ gives 1/(3a), so a times it is 1/3.
            Assert.True(Sntrup761Core.InvertTimes3ModQ(small, inverse));
            Sntrup761Core.MultiplyModQ(inverse, small, product);
            Assert.Equal(one, product.Select(c => Sntrup761Core.ModQ(3 * c)));
        }

        Assert.NotEqual(0, invertible);
        Assert.False(Sntrup761Core.InvertMod3(new int[P], inverse));
    }

    private static byte[] Hash(byte prefix, ReadOnlySpan<byte> input) => SHA512.HashData([prefix, .. input])[..32];
}
