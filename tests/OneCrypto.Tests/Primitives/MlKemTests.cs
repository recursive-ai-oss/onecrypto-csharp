using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Fallback;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

/// <summary>ML-KEM arithmetic and behaviour checks that need no vector files.</summary>
public class MlKemTests
{
    public static TheoryData<MlKemSet> AllSets => new() { MlKemSet.MlKem512, MlKemSet.MlKem768, MlKemSet.MlKem1024 };

    [Fact]
    public void DivisionByMultiplicationIsExactOverTheWholeRange()
    {
        // The reductions and compressions never divide by a variable; they multiply and shift. Prove that equals real division
        // for every numerator the code can produce (the largest is a base-case sum, 2 * 3328^2 + 3328).
        for (uint n = 0; n <= 22_157_056u; n++)
        {
            if (MlKemCore.Div(n) != n / 3329)
            {
                Assert.Fail($"Div({n})");
            }
        }
    }

    [Fact]
    public void CompressAndDecompressMatchTheDefinition()
    {
        foreach (int d in new[] { 1, 4, 5, 10, 11 })
        {
            for (uint x = 0; x < 3329; x++)
            {
                // round(2^d x / q) mod 2^d, rounding half up, in integers
                uint want = (uint)(((((ulong)x << d) * 2) + 3329) / (2 * 3329)) & ((1u << d) - 1);
                Assert.Equal(want, MlKemCore.Compress(x, d));
            }

            for (uint y = 0; y < (1u << d); y++)
            {
                uint want = (uint)((((ulong)y * 3329 * 2) + (1u << d)) / (2u << d));
                Assert.Equal(want, MlKemCore.Decompress(y, d));
            }
        }
    }

    [Fact]
    public void NttRoundTripsAndMultipliesLikeSchoolbook()
    {
        var rng = new Random(7);
        ushort[] a = new ushort[256];
        ushort[] b = new ushort[256];
        for (int i = 0; i < 256; i++)
        {
            a[i] = (ushort)rng.Next(3329);
            b[i] = (ushort)rng.Next(3329);
        }

        // schoolbook product in Z_q[X]/(X^256 + 1)
        long[] prod = new long[256];
        for (int i = 0; i < 256; i++)
        {
            for (int j = 0; j < 256; j++)
            {
                int k = i + j;
                long v = (long)a[i] * b[j];
                if (k >= 256)
                {
                    prod[k - 256] -= v;
                }
                else
                {
                    prod[k] += v;
                }
            }
        }

        ushort[] x = (ushort[])a.Clone();
        MlKemCore.Ntt(x);
        ushort[] y = (ushort[])b.Clone();
        MlKemCore.Ntt(y);
        ushort[] acc = new ushort[256];
        MlKemCore.MultiplyAccumulate(acc, x, y);
        MlKemCore.InvNtt(acc);
        for (int i = 0; i < 256; i++)
        {
            Assert.Equal((int)(((prod[i] % 3329) + 3329) % 3329), acc[i]);
        }

        MlKemCore.InvNtt(x);
        Assert.Equal(a, x);
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void RoundTripAndSizes(MlKemSet set)
    {
        using var key = MlKemDecapsulationKey.Generate(set);
        byte[] ct = new byte[MlKemFips203.CiphertextSize(set)];
        byte[] ss1 = new byte[32];
        byte[] ss2 = new byte[32];
        Assert.Equal(MlKemFips203.EncapsulationKeySize(set), key.EncapsulationKey.Size);
        Assert.True(key.EncapsulationKey.TryEncapsulate(ct, ss1));
        Assert.True(key.TryDecapsulate(ct, ss2));
        Assert.Equal(ss1, ss2);

        // a flipped ciphertext bit gives an unrelated secret and no error (implicit rejection)
        ct[5] ^= 1;
        Assert.True(key.TryDecapsulate(ct, ss2));
        Assert.NotEqual(ss1, ss2);
        byte[] again = new byte[32];
        Assert.True(key.TryDecapsulate(ct, again));
        Assert.Equal(ss2, again);

        // wrong sizes
        Assert.False(key.TryDecapsulate(ct.AsSpan(1), ss2));
        Assert.False(key.TryDecapsulate(ct, new byte[31]));
        Assert.False(key.EncapsulationKey.TryEncapsulate(new byte[ct.Length - 1], ss1));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void SeedAndExpandedFormsAgree(MlKemSet set)
    {
        byte[] seed = RandomNumberGenerator.GetBytes(64);
        using var fromSeed = MlKemDecapsulationKey.FromSeed(set, seed);
        byte[] expanded = new byte[MlKemFips203.DecapsulationKeySize(set)];
        fromSeed.ExportExpanded(expanded);
        using var fromExpanded = MlKemDecapsulationKey.FromExpanded(set, expanded);
        Assert.False(fromExpanded.HasSeed);
        Assert.Throws<InvalidOperationException>(() => fromExpanded.ExportSeed(new byte[64]));
        byte[] back = new byte[64];
        fromSeed.ExportSeed(back);
        Assert.Equal(seed, back);
        Assert.Equal(fromSeed.EncapsulationKey.ToArray(), fromExpanded.EncapsulationKey.ToArray());

        byte[] ct = new byte[MlKemFips203.CiphertextSize(set)];
        byte[] a = new byte[32];
        byte[] b = new byte[32];
        fromSeed.EncapsulationKey.TryEncapsulate(ct, a);
        fromExpanded.TryDecapsulate(ct, b);
        Assert.Equal(a, b);

        // hash check: a changed H(ek) or a changed ek is refused
        byte[] bad = (byte[])expanded.Clone();
        bad[^40] ^= 1;
        Assert.Throws<ArgumentException>(() => MlKemDecapsulationKey.FromExpanded(set, bad));
        Assert.False(MlKemFips203.TryDecapsulate(bad, ct, b));
        Assert.Throws<ArgumentException>(() => MlKemDecapsulationKey.FromExpanded(set, expanded.AsSpan(1)));
        Assert.Throws<ArgumentException>(() => MlKemDecapsulationKey.FromSeed(set, new byte[63]));
    }

    [Fact]
    public void DisposedKeyRefuses()
    {
        var key = MlKemDecapsulationKey.Generate(MlKemSet.MlKem512);
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.TryDecapsulate(new byte[768], new byte[32]));
    }

    [Fact]
    public void UndefinedSetIsRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => MlKemFips203.EncapsulationKeySize((MlKemSet)3));
    }

    [Fact]
    public void FourWayKeccakMatchesTheSinglePermutation()
    {
        var rng = new Random(11);
        ulong[] four = new ulong[100];
        for (int i = 0; i < 100; i++)
        {
            four[i] = ((ulong)(uint)rng.Next() << 32) | (uint)rng.Next();
        }

        ulong[] expected = (ulong[])four.Clone();
        for (int j = 0; j < 4; j++)
        {
            ulong[] one = new ulong[25];
            for (int i = 0; i < 25; i++)
            {
                one[i] = expected[(4 * i) + j];
            }

            Keccak.Permute(one);
            for (int i = 0; i < 25; i++)
            {
                expected[(4 * i) + j] = one[i];
            }
        }

        bool before = Keccak4.UseVectors;
        try
        {
            foreach (bool vectors in new[] { true, false })
            {
                Keccak4.UseVectors = vectors;
                ulong[] got = (ulong[])four.Clone();
                Keccak4.Permute(got);
                Assert.Equal(expected, got);
            }
        }
        finally
        {
            Keccak4.UseVectors = before;
        }

        // the 128-bit two-way form (the arm64 path) runs on any machine with Vector128, so it is checked everywhere
        ulong[] two = (ulong[])four.Clone();
        Keccak4.PermuteAdvSimd(two, 0);
        Keccak4.PermuteAdvSimd(two, 1);
        Assert.Equal(expected, two);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void MatrixGenerationAgreesBetweenTheFourWayAndSinglePaths(int k)
    {
        byte[] rho = RandomNumberGenerator.GetBytes(32);
        ushort[] a = new ushort[k * k * 256];
        ushort[] b = new ushort[k * k * 256];
        bool before = Keccak4.UseVectors;
        try
        {
            foreach (bool transposed in new[] { false, true })
            {
                Keccak4.UseVectors = true;
                MlKemCore.GenerateMatrix(a, rho, k, transposed);
                Keccak4.UseVectors = false;
                MlKemCore.GenerateMatrix(b, rho, k, transposed);
                Assert.Equal(a, b);
            }
        }
        finally
        {
            Keccak4.UseVectors = before;
        }
    }
}
