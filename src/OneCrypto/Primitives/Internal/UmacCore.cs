using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// The arithmetic of UMAC's first two layers (RFC 4418 sections 5.2 and 5.3): the NH hash, with AVX2, SSE2 and AdvSimd paths, and
/// the polynomial steps mod 2^64 - 59 and 2^128 - 159. Additions and multiplications only, with masked selections: nothing branches
/// or indexes on the key or the data.
/// </summary>
internal static class UmacCore
{
    /// <summary>
    /// NH (section 5.2.2) of a chunk whose length is a multiple of 32: message words are little-endian, and each 32-bit sum with
    /// a key word is multiplied by the one four words on.
    /// </summary>
    internal static ulong Nh(ReadOnlySpan<uint> key, ReadOnlySpan<byte> data)
    {
        ulong sum = 0;
        int words = 0;

        // The ISA checks are JIT-time constants.
        if (Avx2.IsSupported)
        {
            Vector256<ulong> total = Vector256<ulong>.Zero;
            while (data.Length >= 64)
            {
                Vector256<uint> x = Vector256.Create(data[..32]).AsUInt32() + Vector256.Create(key.Slice(words, 8));
                Vector256<uint> y = Vector256.Create(data.Slice(32, 32)).AsUInt32() + Vector256.Create(key.Slice(words + 8, 8));

                // Regroup so that lane i of first and second are four words apart.
                Vector256<uint> first = Avx2.Permute2x128(x, y, 0x20);
                Vector256<uint> second = Avx2.Permute2x128(x, y, 0x31);
                total += Avx2.Multiply(first, second);
                total += Avx2.Multiply(
                    Avx2.ShiftRightLogical(first.AsUInt64(), 32).AsUInt32(), Avx2.ShiftRightLogical(second.AsUInt64(), 32).AsUInt32());
                data = data[64..];
                words += 16;
            }

            sum = Vector256.Sum(total);
        }
        else if (Sse2.IsSupported || AdvSimd.Arm64.IsSupported)
        {
            Vector128<ulong> total = Vector128<ulong>.Zero;
            while (data.Length >= 32)
            {
                Vector128<uint> first = Vector128.Create(data[..16]).AsUInt32() + Vector128.Create(key.Slice(words, 4));
                Vector128<uint> second = Vector128.Create(data.Slice(16, 16)).AsUInt32() + Vector128.Create(key.Slice(words + 4, 4));
                if (Sse2.IsSupported)
                {
                    total += Sse2.Multiply(first, second);
                    total += Sse2.Multiply(
                        Sse2.ShiftRightLogical(first.AsUInt64(), 32).AsUInt32(), Sse2.ShiftRightLogical(second.AsUInt64(), 32).AsUInt32());
                }
                else
                {
                    total += AdvSimd.MultiplyWideningLower(first.GetLower(), second.GetLower());
                    total += AdvSimd.MultiplyWideningUpper(first, second);
                }

                data = data[32..];
                words += 8;
            }

            sum = Vector128.Sum(total);
        }

        while (data.Length >= 32)
        {
            for (int i = 0; i < 4; i++)
            {
                uint a = BinaryPrimitives.ReadUInt32LittleEndian(data[(4 * i)..]) + key[words + i];
                uint b = BinaryPrimitives.ReadUInt32LittleEndian(data[(16 + (4 * i))..]) + key[words + 4 + i];
                sum += (ulong)a * b;
            }

            data = data[32..];
            words += 8;
        }

        return sum;
    }

    /// <summary>
    /// One word of POLY(64) (section 5.3.2): y = k y + m mod 2^64 - 59, where a word of 2^64 - 2^32 or more is hashed as the
    /// marker followed by the word less 59. <paramref name="k"/> is masked below 2^57.
    /// </summary>
    internal static ulong Poly64(ulong y, ulong k, ulong m)
    {
        const ulong Offset = 59;
        ulong outOfRange = 0UL - (((m >> 32) + 1) >> 32); // all ones when the top half of m is all ones
        ulong marked = Step64(y, k, unchecked(0UL - Offset - 1)); // the marker, p - 1
        y = (y & ~outOfRange) | (marked & outOfRange);
        return Step64(y, k, m - (Offset & outOfRange));
    }

    private static ulong Step64(ulong y, ulong k, ulong m)
    {
        ulong low = k * y;
        ulong high = WideMul.High(k, y) * 59; // 2^64 = 59, and k y is below 2^121, so this fits
        ulong s = low + m;
        ulong carries = Carry(low, m, s);
        ulong t = s + high;
        carries += Carry(s, high, t);
        ulong u = t + (59 * carries);
        ulong v = u + (59 * Carry(t, 59 * carries, u));

        // v + 59 carries out exactly when v is at least the prime.
        ulong g = v + 59;
        ulong useG = 0UL - Carry(v, 59, g);
        return (v & ~useG) | (g & useG);
    }

    /// <summary>
    /// One word of POLY(128) (section 5.3.2): y = k y + m mod 2^128 - 159, where a word of 2^128 - 2^96 or more is hashed as the
    /// marker followed by the word less 159. The key is masked below 2^121.
    /// </summary>
    internal static void Poly128(ref ulong yHigh, ref ulong yLow, ulong kHigh, ulong kLow, ulong mHigh, ulong mLow)
    {
        const ulong Offset = 159;
        ulong outOfRange = 0UL - (((mHigh >> 32) + 1) >> 32);
        ulong markedHigh = yHigh;
        ulong markedLow = yLow;
        Step128(ref markedHigh, ref markedLow, kHigh, kLow, ulong.MaxValue, unchecked(0UL - Offset - 1)); // the marker, p - 1
        yHigh = (yHigh & ~outOfRange) | (markedHigh & outOfRange);
        yLow = (yLow & ~outOfRange) | (markedLow & outOfRange);

        ulong subtract = Offset & outOfRange;
        ulong low = mLow - subtract;
        ulong borrow = ((~mLow & subtract) | ((~mLow | subtract) & low)) >> 63;
        Step128(ref yHigh, ref yLow, kHigh, kLow, mHigh - borrow, low);
    }

    private static void Step128(ref ulong yHigh, ref ulong yLow, ulong kHigh, ulong kLow, ulong mHigh, ulong mLow)
    {
        // The 256-bit product p3:p2:p1:p0.
        ulong p0 = kLow * yLow;
        ulong p1 = WideMul.High(kLow, yLow);
        ulong p2 = WideMul.High(kLow, yHigh);
        ulong p3 = 0;
        p1 = Add(p1, kLow * yHigh, ref p2);
        ulong cross = WideMul.High(kHigh, yLow);
        p1 = Add(p1, kHigh * yLow, ref p2);
        p2 = Add(p2, cross, ref p3);
        p2 = Add(p2, kHigh * yHigh, ref p3);
        p3 += WideMul.High(kHigh, yHigh);

        // 2^128 = 159: fold the top half down, giving three limbs r2:r1:r0.
        ulong carry = 0;
        ulong r0 = AddWithCarry(p0, p2 * 159, ref carry);
        ulong r1 = AddWithCarry(p1, WideMul.High(p2, 159), ref carry);
        ulong r2 = carry + WideMul.High(p3, 159);
        carry = 0;
        r1 = AddWithCarry(r1, p3 * 159, ref carry);
        r2 += carry;

        // Add the message word.
        carry = 0;
        r0 = AddWithCarry(r0, mLow, ref carry);
        r1 = AddWithCarry(r1, mHigh, ref carry);
        r2 += carry;

        // Fold what is above 2^128 once more; a last carry leaves a small number, so adding 159 again cannot overflow.
        carry = 0;
        r0 = AddWithCarry(r0, r2 * 159, ref carry);
        r1 = AddWithCarry(r1, 0, ref carry);
        ulong again = 159 * carry;
        carry = 0;
        r0 = AddWithCarry(r0, again, ref carry);
        r1 = AddWithCarry(r1, 0, ref carry);

        // Subtract the prime when the value is at least it: r + 159 carries out of 128 bits.
        carry = 0;
        ulong g0 = AddWithCarry(r0, 159, ref carry);
        ulong g1 = AddWithCarry(r1, 0, ref carry);
        ulong useG = 0UL - carry;
        yLow = (r0 & ~useG) | (g0 & useG);
        yHigh = (r1 & ~useG) | (g1 & useG);
    }

    // a + b, with the carry added to next.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Add(ulong a, ulong b, ref ulong next)
    {
        ulong sum = a + b;
        next += Carry(a, b, sum);
        return sum;
    }

    // a + b + carry in, leaving the carry out in carry.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong AddWithCarry(ulong a, ulong b, ref ulong carry)
    {
        ulong sum = a + b + carry;
        carry = Carry(a, b, sum);
        return sum;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Carry(ulong a, ulong b, ulong sum) => ((a & b) | ((a | b) & ~sum)) >> 63;
}
