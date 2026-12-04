using System.Buffers;
using System.Runtime.CompilerServices;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// Arithmetic in R_q = Z_q[X]/(X^256 + 1) for ML-DSA (FIPS 204 section 2.5 and 7): Montgomery multiplication, the number theoretic
/// transform, Power2Round, Decompose and the hint functions. Coefficients are 32-bit integers. Every routine runs the same
/// instructions on any coefficient values: reductions and the rounding functions use shifts, multiplications and masks, never a
/// branch or a table indexed by data.
/// </summary>
internal static class MlDsaRing
{
    public const int Q = MlDsaParameters.Q;
    public const int N = MlDsaParameters.N;

    // q^-1 mod 2^32 (checked by a test).
    private const int QInv = 58728449;

    // FIPS 204 Appendix B: the powers of the 512th root of unity 1753, in bit-reversed order, in Montgomery form and centred.
    private static readonly int[] s_zetas = BuildZetas();

    // 2^64 / 256 mod q. The final Montgomery multiplication of InvNtt by this value multiplies by 2^32 / 256: the 1/256 normalises the
    // inverse transform and the 2^32 undoes the 2^-32 that the Montgomery pointwise product leaves on its result.
    private static readonly int s_invNttScale = BuildInvNttScale();

    private static int[] BuildZetas()
    {
        var zetas = new int[N];
        for (int i = 0; i < N; i++)
        {
            int reversed = 0;
            for (int bit = 0; bit < 8; bit++)
            {
                reversed |= ((i >> bit) & 1) << (7 - bit);
            }

            long z = PowMod(1753, reversed);
            zetas[i] = Centre((int)((z << 32) % Q));
        }

        return zetas;
    }

    private static int BuildInvNttScale()
    {
        // 2^64 / 256 mod q, so MontMul(scale, x) = x * 2^32 / 256 mod q.
        long r = (1L << 32) % Q;
        long r2 = r * r % Q;
        long inv256 = PowMod(256, Q - 2);
        return Centre((int)(r2 * inv256 % Q));
    }

    private static long PowMod(long b, long e)
    {
        long result = 1;
        b %= Q;
        while (e > 0)
        {
            if ((e & 1) != 0)
            {
                result = result * b % Q;
            }

            b = b * b % Q;
            e >>= 1;
        }

        return result;
    }

    // Public-value helper used only while building tables.
    private static int Centre(int a) => a > (Q - 1) / 2 ? a - Q : a;

    /// <summary>Montgomery reduction: a * 2^-32 mod q, in (-q, q) for |a| &lt; q * 2^31.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MontReduce(long a)
    {
        int t = unchecked((int)a * QInv);
        return (int)((a - ((long)t * Q)) >> 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MontMul(int a, int b) => MontReduce((long)a * b);

    /// <summary>Returns a value congruent to <paramref name="a"/> in about [-6.3e6, 6.3e6].</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Reduce32(int a)
    {
        int t = (a + (1 << 22)) >> 23;
        return a - (t * Q);
    }

    /// <summary>Adds q when negative, by mask.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int CAddQ(int a) => a + ((a >> 31) & Q);

    /// <summary>The representative of <paramref name="a"/> in [0, q).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Freeze(int a) => CAddQ(Reduce32(a));

    /// <summary>The representative of a value in [0, q) in [-(q-1)/2, (q-1)/2] (r mod+- q).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Centred(int a) => a - ((((Q - 1) / 2) - a) >> 31 & Q);

    /// <summary>All ones when |<paramref name="a"/>| is at least <paramref name="bound"/>, else zero.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int AbsAtLeast(int a, int bound)
    {
        int sign = a >> 31;
        int abs = (a ^ sign) - sign;
        return (bound - 1 - abs) >> 31;
    }

    /// <summary>Forward NTT in place (FIPS 204 Algorithm 41). Input magnitude up to about 2^26; output magnitude below 2^27.</summary>
    public static void Ntt(Span<int> a)
    {
        ReadOnlySpan<int> zetas = s_zetas;
        int m = 0;
        for (int len = 128; len > 0; len >>= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int z = zetas[++m];
                for (int j = start; j < start + len; j++)
                {
                    int t = MontMul(z, a[j + len]);
                    a[j + len] = a[j] - t;
                    a[j] += t;
                }
            }
        }
    }

    /// <summary>
    /// Inverse NTT in place (FIPS 204 Algorithm 42), leaving a factor 2^32 so that a pointwise Montgomery product feeding it comes out
    /// exact. Input magnitude must stay below about 8e6 (reduce with <see cref="Reduce32"/> first).
    /// </summary>
    public static void InvNtt(Span<int> a)
    {
        ReadOnlySpan<int> zetas = s_zetas;
        int m = N;
        for (int len = 1; len < N; len <<= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int z = -zetas[--m];
                for (int j = start; j < start + len; j++)
                {
                    int t = a[j];
                    a[j] = t + a[j + len];
                    a[j + len] = MontMul(z, t - a[j + len]);
                }
            }
        }

        int scale = s_invNttScale;
        for (int j = 0; j < N; j++)
        {
            a[j] = MontMul(scale, a[j]);
        }
    }

    /// <summary>acc += a * b, coefficient by coefficient (the NTT-domain product, scaled by 2^-32).</summary>
    public static void MulAdd(Span<int> acc, ReadOnlySpan<int> a, ReadOnlySpan<int> b)
    {
        for (int i = 0; i < N; i++)
        {
            acc[i] += MontMul(a[i], b[i]);
        }
    }

    /// <summary>Power2Round (FIPS 204 Algorithm 35) of a value in [0, q): r1 and r0 with r = r1 * 2^13 + r0, r0 in (-2^12, 2^12].</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Power2Round(int r, out int r1, out int r0)
    {
        r1 = (r + (1 << 12) - 1) >> 13;
        r0 = r - (r1 << 13);
    }

    /// <summary>
    /// Decompose (FIPS 204 Algorithm 36) of a value in [0, q): r1 = HighBits and r0 = LowBits in (-gamma2, gamma2]. The division by
    /// 2 gamma2 is a multiplication by a precomputed reciprocal; the wrap-around case r - r0 = q - 1 is a mask.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Decompose(int r, int gamma2, out int r1, out int r0)
    {
        int a1 = (r + 127) >> 7;
        if (gamma2 == (Q - 1) / 32)
        {
            a1 = ((a1 * 1025) + (1 << 21)) >> 22;
            a1 &= 15;
        }
        else
        {
            a1 = ((a1 * 11275) + (1 << 23)) >> 24;
            a1 ^= ((43 - a1) >> 31) & a1;
        }

        int a0 = r - (a1 * 2 * gamma2);
        a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
        r1 = a1;
        r0 = a0;
    }

    /// <summary>HighBits (FIPS 204 Algorithm 37) of a value in [0, q).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int HighBits(int r, int gamma2)
    {
        Decompose(r, gamma2, out int r1, out _);
        return r1;
    }

    /// <summary>UseHint (FIPS 204 Algorithm 40): the high bits of r nudged by one when the hint bit is set. Verification only: public data.</summary>
    public static int UseHint(int h, int r, int gamma2)
    {
        Decompose(r, gamma2, out int r1, out int r0);
        if (h == 0)
        {
            return r1;
        }

        int m = (Q - 1) / (2 * gamma2);
        if (r0 > 0)
        {
            return r1 == m - 1 ? 0 : r1 + 1;
        }

        return r1 == 0 ? m - 1 : r1 - 1;
    }
}

/// <summary>A scratch area of polynomials in a pooled array; the pool clears it on return, so secrets never linger in it.</summary>
internal ref struct MlDsaWork
{
    private int[]? _array;

    public MlDsaWork(int polynomials)
    {
        _array = ArrayPool<int>.Shared.Rent(polynomials * MlDsaRing.N);
    }

    /// <summary>The polynomial at index <paramref name="index"/>.</summary>
    public readonly Span<int> Poly(int index) => _array.AsSpan(index * MlDsaRing.N, MlDsaRing.N);

    /// <summary><paramref name="count"/> consecutive polynomials from <paramref name="index"/>.</summary>
    public readonly Span<int> Polys(int index, int count) => _array.AsSpan(index * MlDsaRing.N, count * MlDsaRing.N);

    public void Dispose()
    {
        int[]? array = _array;
        _array = null;
        if (array is not null)
        {
            ArrayPool<int>.Shared.Return(array, clearArray: true);
        }
    }
}
