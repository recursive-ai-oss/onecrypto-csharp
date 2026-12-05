using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace RecursiveAI.OneCrypto.Primitives.Fallback;

/// <summary>
/// Four independent Keccak-f[1600] permutations at once. The states are interleaved: lane i of state j is element 4 * i + j of a
/// 100-element span. With AVX2 the four run in the four 64-bit slots of 256-bit registers (the same rounds as <see cref="Keccak"/>,
/// on vectors); on arm64 two run per 128-bit register (two passes); without either, each state is permuted on its own with the scalar permutation, so the result never depends on the
/// hardware. Used where many short, independent sponges are needed at once (matrix sampling in ML-KEM, ExpandA in ML-DSA).
/// </summary>
internal static class Keccak4
{
    /// <summary>Set to false (by tests) to force the scalar path.</summary>
    internal static bool UseVectors { get; set; } = Avx2.IsSupported || AdvSimd.Arm64.IsSupported;

    /// <summary>Whether the vector path is in use.</summary>
    internal static bool IsVectorised => UseVectors && (Avx2.IsSupported || AdvSimd.Arm64.IsSupported);

    private static ReadOnlySpan<ulong> RoundConstants => Keccak.RoundConstantTable;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<ulong> Rotl(Vector256<ulong> v, int n) => (v << n) | (v >>> (64 - n));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> Rotl(Vector128<ulong> v, int n) => (v << n) | (v >>> (64 - n));

    /// <summary>Permutes the four interleaved states in <paramref name="state"/> (100 lanes).</summary>
    public static void Permute(Span<ulong> state)
    {
        if (IsVectorised)
        {
            if (Avx2.IsSupported)
            {
                PermuteAvx2(state);
            }
            else
            {
                PermuteAdvSimd(state, 0);
                PermuteAdvSimd(state, 1);
            }

            return;
        }

        Span<ulong> one = stackalloc ulong[25]; // fixed small buffer
        for (int j = 0; j < 4; j++)
        {
            for (int i = 0; i < 25; i++)
            {
                one[i] = state[(4 * i) + j];
            }

            Keccak.Permute(one);
            for (int i = 0; i < 25; i++)
            {
                state[(4 * i) + j] = one[i];
            }
        }

        one.Clear();
    }

    [MethodImpl(MethodImplOptions.NoInlining)] // kept separate so its compiled form can be inspected
    private static void PermuteAvx2(Span<ulong> state)
    {
        ReadOnlySpan<ulong> rc = RoundConstants;
        Vector256<ulong> a00 = Vector256.Create(state.Slice(0, 4));
        Vector256<ulong> a10 = Vector256.Create(state.Slice(4, 4));
        Vector256<ulong> a20 = Vector256.Create(state.Slice(8, 4));
        Vector256<ulong> a30 = Vector256.Create(state.Slice(12, 4));
        Vector256<ulong> a40 = Vector256.Create(state.Slice(16, 4));
        Vector256<ulong> a01 = Vector256.Create(state.Slice(20, 4));
        Vector256<ulong> a11 = Vector256.Create(state.Slice(24, 4));
        Vector256<ulong> a21 = Vector256.Create(state.Slice(28, 4));
        Vector256<ulong> a31 = Vector256.Create(state.Slice(32, 4));
        Vector256<ulong> a41 = Vector256.Create(state.Slice(36, 4));
        Vector256<ulong> a02 = Vector256.Create(state.Slice(40, 4));
        Vector256<ulong> a12 = Vector256.Create(state.Slice(44, 4));
        Vector256<ulong> a22 = Vector256.Create(state.Slice(48, 4));
        Vector256<ulong> a32 = Vector256.Create(state.Slice(52, 4));
        Vector256<ulong> a42 = Vector256.Create(state.Slice(56, 4));
        Vector256<ulong> a03 = Vector256.Create(state.Slice(60, 4));
        Vector256<ulong> a13 = Vector256.Create(state.Slice(64, 4));
        Vector256<ulong> a23 = Vector256.Create(state.Slice(68, 4));
        Vector256<ulong> a33 = Vector256.Create(state.Slice(72, 4));
        Vector256<ulong> a43 = Vector256.Create(state.Slice(76, 4));
        Vector256<ulong> a04 = Vector256.Create(state.Slice(80, 4));
        Vector256<ulong> a14 = Vector256.Create(state.Slice(84, 4));
        Vector256<ulong> a24 = Vector256.Create(state.Slice(88, 4));
        Vector256<ulong> a34 = Vector256.Create(state.Slice(92, 4));
        Vector256<ulong> a44 = Vector256.Create(state.Slice(96, 4));
        for (int round = 0; round < 24; round++)
        {
            Vector256<ulong> c0 = a00 ^ a01 ^ a02 ^ a03 ^ a04;
            Vector256<ulong> c1 = a10 ^ a11 ^ a12 ^ a13 ^ a14;
            Vector256<ulong> c2 = a20 ^ a21 ^ a22 ^ a23 ^ a24;
            Vector256<ulong> c3 = a30 ^ a31 ^ a32 ^ a33 ^ a34;
            Vector256<ulong> c4 = a40 ^ a41 ^ a42 ^ a43 ^ a44;
            Vector256<ulong> d0 = c4 ^ Rotl(c1, 1);
            Vector256<ulong> d1 = c0 ^ Rotl(c2, 1);
            Vector256<ulong> d2 = c1 ^ Rotl(c3, 1);
            Vector256<ulong> d3 = c2 ^ Rotl(c4, 1);
            Vector256<ulong> d4 = c3 ^ Rotl(c0, 1);
            Vector256<ulong> b00 = a00 ^ d0;
            Vector256<ulong> b13 = Rotl(a01 ^ d0, 36);
            Vector256<ulong> b21 = Rotl(a02 ^ d0, 3);
            Vector256<ulong> b34 = Rotl(a03 ^ d0, 41);
            Vector256<ulong> b42 = Rotl(a04 ^ d0, 18);
            Vector256<ulong> b02 = Rotl(a10 ^ d1, 1);
            Vector256<ulong> b10 = Rotl(a11 ^ d1, 44);
            Vector256<ulong> b23 = Rotl(a12 ^ d1, 10);
            Vector256<ulong> b31 = Rotl(a13 ^ d1, 45);
            Vector256<ulong> b44 = Rotl(a14 ^ d1, 2);
            Vector256<ulong> b04 = Rotl(a20 ^ d2, 62);
            Vector256<ulong> b12 = Rotl(a21 ^ d2, 6);
            Vector256<ulong> b20 = Rotl(a22 ^ d2, 43);
            Vector256<ulong> b33 = Rotl(a23 ^ d2, 15);
            Vector256<ulong> b41 = Rotl(a24 ^ d2, 61);
            Vector256<ulong> b01 = Rotl(a30 ^ d3, 28);
            Vector256<ulong> b14 = Rotl(a31 ^ d3, 55);
            Vector256<ulong> b22 = Rotl(a32 ^ d3, 25);
            Vector256<ulong> b30 = Rotl(a33 ^ d3, 21);
            Vector256<ulong> b43 = Rotl(a34 ^ d3, 56);
            Vector256<ulong> b03 = Rotl(a40 ^ d4, 27);
            Vector256<ulong> b11 = Rotl(a41 ^ d4, 20);
            Vector256<ulong> b24 = Rotl(a42 ^ d4, 39);
            Vector256<ulong> b32 = Rotl(a43 ^ d4, 8);
            Vector256<ulong> b40 = Rotl(a44 ^ d4, 14);
            a00 = b00 ^ (~b10 & b20);
            a10 = b10 ^ (~b20 & b30);
            a20 = b20 ^ (~b30 & b40);
            a30 = b30 ^ (~b40 & b00);
            a40 = b40 ^ (~b00 & b10);
            a01 = b01 ^ (~b11 & b21);
            a11 = b11 ^ (~b21 & b31);
            a21 = b21 ^ (~b31 & b41);
            a31 = b31 ^ (~b41 & b01);
            a41 = b41 ^ (~b01 & b11);
            a02 = b02 ^ (~b12 & b22);
            a12 = b12 ^ (~b22 & b32);
            a22 = b22 ^ (~b32 & b42);
            a32 = b32 ^ (~b42 & b02);
            a42 = b42 ^ (~b02 & b12);
            a03 = b03 ^ (~b13 & b23);
            a13 = b13 ^ (~b23 & b33);
            a23 = b23 ^ (~b33 & b43);
            a33 = b33 ^ (~b43 & b03);
            a43 = b43 ^ (~b03 & b13);
            a04 = b04 ^ (~b14 & b24);
            a14 = b14 ^ (~b24 & b34);
            a24 = b24 ^ (~b34 & b44);
            a34 = b34 ^ (~b44 & b04);
            a44 = b44 ^ (~b04 & b14);
            a00 ^= Vector256.Create(rc[round]);
        }
        a00.CopyTo(state.Slice(0, 4));
        a10.CopyTo(state.Slice(4, 4));
        a20.CopyTo(state.Slice(8, 4));
        a30.CopyTo(state.Slice(12, 4));
        a40.CopyTo(state.Slice(16, 4));
        a01.CopyTo(state.Slice(20, 4));
        a11.CopyTo(state.Slice(24, 4));
        a21.CopyTo(state.Slice(28, 4));
        a31.CopyTo(state.Slice(32, 4));
        a41.CopyTo(state.Slice(36, 4));
        a02.CopyTo(state.Slice(40, 4));
        a12.CopyTo(state.Slice(44, 4));
        a22.CopyTo(state.Slice(48, 4));
        a32.CopyTo(state.Slice(52, 4));
        a42.CopyTo(state.Slice(56, 4));
        a03.CopyTo(state.Slice(60, 4));
        a13.CopyTo(state.Slice(64, 4));
        a23.CopyTo(state.Slice(68, 4));
        a33.CopyTo(state.Slice(72, 4));
        a43.CopyTo(state.Slice(76, 4));
        a04.CopyTo(state.Slice(80, 4));
        a14.CopyTo(state.Slice(84, 4));
        a24.CopyTo(state.Slice(88, 4));
        a34.CopyTo(state.Slice(92, 4));
        a44.CopyTo(state.Slice(96, 4));
    }

    /// <remarks>Two-way (128-bit) form for arm64: states 2 * half and 2 * half + 1 of the interleaved layout.</remarks>
    [MethodImpl(MethodImplOptions.NoInlining)] // two of the four states per call; kept separate so its compiled form can be inspected
    internal static void PermuteAdvSimd(Span<ulong> state, int half)
    {
        ReadOnlySpan<ulong> rc = RoundConstants;
        Vector128<ulong> a00 = Vector128.Create(state.Slice(0 + 2 * half, 2));
        Vector128<ulong> a10 = Vector128.Create(state.Slice(4 + 2 * half, 2));
        Vector128<ulong> a20 = Vector128.Create(state.Slice(8 + 2 * half, 2));
        Vector128<ulong> a30 = Vector128.Create(state.Slice(12 + 2 * half, 2));
        Vector128<ulong> a40 = Vector128.Create(state.Slice(16 + 2 * half, 2));
        Vector128<ulong> a01 = Vector128.Create(state.Slice(20 + 2 * half, 2));
        Vector128<ulong> a11 = Vector128.Create(state.Slice(24 + 2 * half, 2));
        Vector128<ulong> a21 = Vector128.Create(state.Slice(28 + 2 * half, 2));
        Vector128<ulong> a31 = Vector128.Create(state.Slice(32 + 2 * half, 2));
        Vector128<ulong> a41 = Vector128.Create(state.Slice(36 + 2 * half, 2));
        Vector128<ulong> a02 = Vector128.Create(state.Slice(40 + 2 * half, 2));
        Vector128<ulong> a12 = Vector128.Create(state.Slice(44 + 2 * half, 2));
        Vector128<ulong> a22 = Vector128.Create(state.Slice(48 + 2 * half, 2));
        Vector128<ulong> a32 = Vector128.Create(state.Slice(52 + 2 * half, 2));
        Vector128<ulong> a42 = Vector128.Create(state.Slice(56 + 2 * half, 2));
        Vector128<ulong> a03 = Vector128.Create(state.Slice(60 + 2 * half, 2));
        Vector128<ulong> a13 = Vector128.Create(state.Slice(64 + 2 * half, 2));
        Vector128<ulong> a23 = Vector128.Create(state.Slice(68 + 2 * half, 2));
        Vector128<ulong> a33 = Vector128.Create(state.Slice(72 + 2 * half, 2));
        Vector128<ulong> a43 = Vector128.Create(state.Slice(76 + 2 * half, 2));
        Vector128<ulong> a04 = Vector128.Create(state.Slice(80 + 2 * half, 2));
        Vector128<ulong> a14 = Vector128.Create(state.Slice(84 + 2 * half, 2));
        Vector128<ulong> a24 = Vector128.Create(state.Slice(88 + 2 * half, 2));
        Vector128<ulong> a34 = Vector128.Create(state.Slice(92 + 2 * half, 2));
        Vector128<ulong> a44 = Vector128.Create(state.Slice(96 + 2 * half, 2));
        for (int round = 0; round < 24; round++)
        {
            Vector128<ulong> c0 = a00 ^ a01 ^ a02 ^ a03 ^ a04;
            Vector128<ulong> c1 = a10 ^ a11 ^ a12 ^ a13 ^ a14;
            Vector128<ulong> c2 = a20 ^ a21 ^ a22 ^ a23 ^ a24;
            Vector128<ulong> c3 = a30 ^ a31 ^ a32 ^ a33 ^ a34;
            Vector128<ulong> c4 = a40 ^ a41 ^ a42 ^ a43 ^ a44;
            Vector128<ulong> d0 = c4 ^ Rotl(c1, 1);
            Vector128<ulong> d1 = c0 ^ Rotl(c2, 1);
            Vector128<ulong> d2 = c1 ^ Rotl(c3, 1);
            Vector128<ulong> d3 = c2 ^ Rotl(c4, 1);
            Vector128<ulong> d4 = c3 ^ Rotl(c0, 1);
            Vector128<ulong> b00 = a00 ^ d0;
            Vector128<ulong> b13 = Rotl(a01 ^ d0, 36);
            Vector128<ulong> b21 = Rotl(a02 ^ d0, 3);
            Vector128<ulong> b34 = Rotl(a03 ^ d0, 41);
            Vector128<ulong> b42 = Rotl(a04 ^ d0, 18);
            Vector128<ulong> b02 = Rotl(a10 ^ d1, 1);
            Vector128<ulong> b10 = Rotl(a11 ^ d1, 44);
            Vector128<ulong> b23 = Rotl(a12 ^ d1, 10);
            Vector128<ulong> b31 = Rotl(a13 ^ d1, 45);
            Vector128<ulong> b44 = Rotl(a14 ^ d1, 2);
            Vector128<ulong> b04 = Rotl(a20 ^ d2, 62);
            Vector128<ulong> b12 = Rotl(a21 ^ d2, 6);
            Vector128<ulong> b20 = Rotl(a22 ^ d2, 43);
            Vector128<ulong> b33 = Rotl(a23 ^ d2, 15);
            Vector128<ulong> b41 = Rotl(a24 ^ d2, 61);
            Vector128<ulong> b01 = Rotl(a30 ^ d3, 28);
            Vector128<ulong> b14 = Rotl(a31 ^ d3, 55);
            Vector128<ulong> b22 = Rotl(a32 ^ d3, 25);
            Vector128<ulong> b30 = Rotl(a33 ^ d3, 21);
            Vector128<ulong> b43 = Rotl(a34 ^ d3, 56);
            Vector128<ulong> b03 = Rotl(a40 ^ d4, 27);
            Vector128<ulong> b11 = Rotl(a41 ^ d4, 20);
            Vector128<ulong> b24 = Rotl(a42 ^ d4, 39);
            Vector128<ulong> b32 = Rotl(a43 ^ d4, 8);
            Vector128<ulong> b40 = Rotl(a44 ^ d4, 14);
            a00 = b00 ^ (~b10 & b20);
            a10 = b10 ^ (~b20 & b30);
            a20 = b20 ^ (~b30 & b40);
            a30 = b30 ^ (~b40 & b00);
            a40 = b40 ^ (~b00 & b10);
            a01 = b01 ^ (~b11 & b21);
            a11 = b11 ^ (~b21 & b31);
            a21 = b21 ^ (~b31 & b41);
            a31 = b31 ^ (~b41 & b01);
            a41 = b41 ^ (~b01 & b11);
            a02 = b02 ^ (~b12 & b22);
            a12 = b12 ^ (~b22 & b32);
            a22 = b22 ^ (~b32 & b42);
            a32 = b32 ^ (~b42 & b02);
            a42 = b42 ^ (~b02 & b12);
            a03 = b03 ^ (~b13 & b23);
            a13 = b13 ^ (~b23 & b33);
            a23 = b23 ^ (~b33 & b43);
            a33 = b33 ^ (~b43 & b03);
            a43 = b43 ^ (~b03 & b13);
            a04 = b04 ^ (~b14 & b24);
            a14 = b14 ^ (~b24 & b34);
            a24 = b24 ^ (~b34 & b44);
            a34 = b34 ^ (~b44 & b04);
            a44 = b44 ^ (~b04 & b14);
            a00 ^= Vector128.Create(rc[round]);
        }
        a00.CopyTo(state.Slice(0 + 2 * half, 2));
        a10.CopyTo(state.Slice(4 + 2 * half, 2));
        a20.CopyTo(state.Slice(8 + 2 * half, 2));
        a30.CopyTo(state.Slice(12 + 2 * half, 2));
        a40.CopyTo(state.Slice(16 + 2 * half, 2));
        a01.CopyTo(state.Slice(20 + 2 * half, 2));
        a11.CopyTo(state.Slice(24 + 2 * half, 2));
        a21.CopyTo(state.Slice(28 + 2 * half, 2));
        a31.CopyTo(state.Slice(32 + 2 * half, 2));
        a41.CopyTo(state.Slice(36 + 2 * half, 2));
        a02.CopyTo(state.Slice(40 + 2 * half, 2));
        a12.CopyTo(state.Slice(44 + 2 * half, 2));
        a22.CopyTo(state.Slice(48 + 2 * half, 2));
        a32.CopyTo(state.Slice(52 + 2 * half, 2));
        a42.CopyTo(state.Slice(56 + 2 * half, 2));
        a03.CopyTo(state.Slice(60 + 2 * half, 2));
        a13.CopyTo(state.Slice(64 + 2 * half, 2));
        a23.CopyTo(state.Slice(68 + 2 * half, 2));
        a33.CopyTo(state.Slice(72 + 2 * half, 2));
        a43.CopyTo(state.Slice(76 + 2 * half, 2));
        a04.CopyTo(state.Slice(80 + 2 * half, 2));
        a14.CopyTo(state.Slice(84 + 2 * half, 2));
        a24.CopyTo(state.Slice(88 + 2 * half, 2));
        a34.CopyTo(state.Slice(92 + 2 * half, 2));
        a44.CopyTo(state.Slice(96 + 2 * half, 2));
    }
}
