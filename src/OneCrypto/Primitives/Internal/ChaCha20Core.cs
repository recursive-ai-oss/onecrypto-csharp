using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// ChaCha20 keystream over whole blocks: eight blocks at a time with AVX2, four with SSE2 or AdvSimd, one otherwise. Only additions,
/// rotations and XORs on fixed positions, so no branch or index depends on the key or the data; the block counter and the lengths,
/// which are public, decide which path runs.
/// </summary>
/// <remarks>
/// The state is the sixteen words of RFC 8439 section 2.3. With the original 64-bit counter, words 12 and 13 are the counter; with
/// the IETF layout only word 12 is, and word 13 belongs to the nonce.
/// </remarks>
internal static class ChaCha20Core
{
    internal const int BlockSize = 64;

    /// <summary>XORs <paramref name="input"/>, a whole number of blocks, with the keystream that starts at <paramref name="counter"/>.</summary>
    internal static void XorBlocks(ReadOnlySpan<uint> state, ulong counter, bool wideCounter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        // The ISA checks are JIT-time constants.
        if (Avx2.IsSupported)
        {
            while (input.Length >= 8 * BlockSize)
            {
                Xor8(state, counter, wideCounter, input, output);
                counter += 8;
                input = input[(8 * BlockSize)..];
                output = output[(8 * BlockSize)..];
            }
        }

        if (Sse2.IsSupported || AdvSimd.Arm64.IsSupported)
        {
            while (input.Length >= 4 * BlockSize)
            {
                Xor4(state, counter, wideCounter, input, output);
                counter += 4;
                input = input[(4 * BlockSize)..];
                output = output[(4 * BlockSize)..];
            }
        }

        if (input.IsEmpty)
        {
            return;
        }

        Span<byte> keystream = stackalloc byte[BlockSize]; // one block, fixed size
        while (!input.IsEmpty)
        {
            Block(state, counter++, wideCounter, keystream);
            Xor(input[..BlockSize], keystream, output);
            input = input[BlockSize..];
            output = output[BlockSize..];
        }

        keystream.Clear();
    }

    /// <summary>XORs <paramref name="input"/> with the first bytes of <paramref name="keystream"/>.</summary>
    internal static void Xor(ReadOnlySpan<byte> input, ReadOnlySpan<byte> keystream, Span<byte> output)
    {
        // Whole words first: an authenticator that loads this output right afterwards can then forward from the stores, whereas
        // byte stores followed by wide loads can make timing depend on the data on some processors.
        int i = 0;
        for (; i <= input.Length - 8; i += 8)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(output[i..], BinaryPrimitives.ReadUInt64LittleEndian(input[i..]) ^ BinaryPrimitives.ReadUInt64LittleEndian(keystream[i..]));
        }

        for (; i < input.Length; i++)
        {
            output[i] = (byte)(input[i] ^ keystream[i]);
        }
    }

    /// <summary>The block function (RFC 8439 section 2.3): twenty rounds, then the input added back, as 64 little-endian bytes.</summary>
    internal static void Block(ReadOnlySpan<uint> state, ulong counter, bool wideCounter, Span<byte> output)
    {
        Span<uint> x = stackalloc uint[16]; // fixed size
        Span<uint> initial = stackalloc uint[16]; // fixed size
        state[..16].CopyTo(initial);
        initial[12] = (uint)counter;
        if (wideCounter)
        {
            initial[13] = (uint)(counter >> 32);
        }

        initial.CopyTo(x);
        for (int i = 0; i < 10; i++)
        {
            Quarter(x, 0, 4, 8, 12);
            Quarter(x, 1, 5, 9, 13);
            Quarter(x, 2, 6, 10, 14);
            Quarter(x, 3, 7, 11, 15);
            Quarter(x, 0, 5, 10, 15);
            Quarter(x, 1, 6, 11, 12);
            Quarter(x, 2, 7, 8, 13);
            Quarter(x, 3, 4, 9, 14);
        }

        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(4 * i)..], x[i] + initial[i]);
        }

        x.Clear();
        initial.Clear();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Quarter(Span<uint> x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
    }

    // Eight blocks side by side: vector i holds word i of every block, one block per lane.
    private static void Xor8(ReadOnlySpan<uint> state, ulong counter, bool wideCounter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Vector256<uint> s0 = Vector256.Create(state[0]);
        Vector256<uint> s1 = Vector256.Create(state[1]);
        Vector256<uint> s2 = Vector256.Create(state[2]);
        Vector256<uint> s3 = Vector256.Create(state[3]);
        Vector256<uint> s4 = Vector256.Create(state[4]);
        Vector256<uint> s5 = Vector256.Create(state[5]);
        Vector256<uint> s6 = Vector256.Create(state[6]);
        Vector256<uint> s7 = Vector256.Create(state[7]);
        Vector256<uint> s8 = Vector256.Create(state[8]);
        Vector256<uint> s9 = Vector256.Create(state[9]);
        Vector256<uint> s10 = Vector256.Create(state[10]);
        Vector256<uint> s11 = Vector256.Create(state[11]);
        Vector256<uint> s14 = Vector256.Create(state[14]);
        Vector256<uint> s15 = Vector256.Create(state[15]);
        Vector256<uint> s12 = Vector256.Create((uint)counter, (uint)(counter + 1), (uint)(counter + 2), (uint)(counter + 3), (uint)(counter + 4), (uint)(counter + 5), (uint)(counter + 6), (uint)(counter + 7));
        Vector256<uint> s13 = wideCounter
            ? Vector256.Create((uint)(counter >> 32), (uint)((counter + 1) >> 32), (uint)((counter + 2) >> 32), (uint)((counter + 3) >> 32), (uint)((counter + 4) >> 32), (uint)((counter + 5) >> 32), (uint)((counter + 6) >> 32), (uint)((counter + 7) >> 32))
            : Vector256.Create(state[13]);
        Vector256<uint> x0 = s0;
        Vector256<uint> x1 = s1;
        Vector256<uint> x2 = s2;
        Vector256<uint> x3 = s3;
        Vector256<uint> x4 = s4;
        Vector256<uint> x5 = s5;
        Vector256<uint> x6 = s6;
        Vector256<uint> x7 = s7;
        Vector256<uint> x8 = s8;
        Vector256<uint> x9 = s9;
        Vector256<uint> x10 = s10;
        Vector256<uint> x11 = s11;
        Vector256<uint> x12 = s12;
        Vector256<uint> x13 = s13;
        Vector256<uint> x14 = s14;
        Vector256<uint> x15 = s15;
        for (int i = 0; i < 10; i++)
        {
            x0 += x4; x12 = Rotate16(x12 ^ x0);
            x8 += x12; x4 ^= x8; x4 = (x4 << 12) | (x4 >>> 20);
            x0 += x4; x12 = Rotate8(x12 ^ x0);
            x8 += x12; x4 ^= x8; x4 = (x4 << 7) | (x4 >>> 25);
            x1 += x5; x13 = Rotate16(x13 ^ x1);
            x9 += x13; x5 ^= x9; x5 = (x5 << 12) | (x5 >>> 20);
            x1 += x5; x13 = Rotate8(x13 ^ x1);
            x9 += x13; x5 ^= x9; x5 = (x5 << 7) | (x5 >>> 25);
            x2 += x6; x14 = Rotate16(x14 ^ x2);
            x10 += x14; x6 ^= x10; x6 = (x6 << 12) | (x6 >>> 20);
            x2 += x6; x14 = Rotate8(x14 ^ x2);
            x10 += x14; x6 ^= x10; x6 = (x6 << 7) | (x6 >>> 25);
            x3 += x7; x15 = Rotate16(x15 ^ x3);
            x11 += x15; x7 ^= x11; x7 = (x7 << 12) | (x7 >>> 20);
            x3 += x7; x15 = Rotate8(x15 ^ x3);
            x11 += x15; x7 ^= x11; x7 = (x7 << 7) | (x7 >>> 25);
            x0 += x5; x15 = Rotate16(x15 ^ x0);
            x10 += x15; x5 ^= x10; x5 = (x5 << 12) | (x5 >>> 20);
            x0 += x5; x15 = Rotate8(x15 ^ x0);
            x10 += x15; x5 ^= x10; x5 = (x5 << 7) | (x5 >>> 25);
            x1 += x6; x12 = Rotate16(x12 ^ x1);
            x11 += x12; x6 ^= x11; x6 = (x6 << 12) | (x6 >>> 20);
            x1 += x6; x12 = Rotate8(x12 ^ x1);
            x11 += x12; x6 ^= x11; x6 = (x6 << 7) | (x6 >>> 25);
            x2 += x7; x13 = Rotate16(x13 ^ x2);
            x8 += x13; x7 ^= x8; x7 = (x7 << 12) | (x7 >>> 20);
            x2 += x7; x13 = Rotate8(x13 ^ x2);
            x8 += x13; x7 ^= x8; x7 = (x7 << 7) | (x7 >>> 25);
            x3 += x4; x14 = Rotate16(x14 ^ x3);
            x9 += x14; x4 ^= x9; x4 = (x4 << 12) | (x4 >>> 20);
            x3 += x4; x14 = Rotate8(x14 ^ x3);
            x9 += x14; x4 ^= x9; x4 = (x4 << 7) | (x4 >>> 25);
        }

        x0 += s0;
        x1 += s1;
        x2 += s2;
        x3 += s3;
        x4 += s4;
        x5 += s5;
        x6 += s6;
        x7 += s7;
        x8 += s8;
        x9 += s9;
        x10 += s10;
        x11 += s11;
        x12 += s12;
        x13 += s13;
        x14 += s14;
        x15 += s15;

        Transpose4(ref x0, ref x1, ref x2, ref x3);
        Transpose4(ref x4, ref x5, ref x6, ref x7);
        Transpose4(ref x8, ref x9, ref x10, ref x11);
        Transpose4(ref x12, ref x13, ref x14, ref x15);
        Store(Avx2.Permute2x128(x0, x4, 0x20), input, output, 0);
        Store(Avx2.Permute2x128(x0, x4, 0x31), input, output, 256);
        Store(Avx2.Permute2x128(x8, x12, 0x20), input, output, 32);
        Store(Avx2.Permute2x128(x8, x12, 0x31), input, output, 288);
        Store(Avx2.Permute2x128(x1, x5, 0x20), input, output, 64);
        Store(Avx2.Permute2x128(x1, x5, 0x31), input, output, 320);
        Store(Avx2.Permute2x128(x9, x13, 0x20), input, output, 96);
        Store(Avx2.Permute2x128(x9, x13, 0x31), input, output, 352);
        Store(Avx2.Permute2x128(x2, x6, 0x20), input, output, 128);
        Store(Avx2.Permute2x128(x2, x6, 0x31), input, output, 384);
        Store(Avx2.Permute2x128(x10, x14, 0x20), input, output, 160);
        Store(Avx2.Permute2x128(x10, x14, 0x31), input, output, 416);
        Store(Avx2.Permute2x128(x3, x7, 0x20), input, output, 192);
        Store(Avx2.Permute2x128(x3, x7, 0x31), input, output, 448);
        Store(Avx2.Permute2x128(x11, x15, 0x20), input, output, 224);
        Store(Avx2.Permute2x128(x11, x15, 0x31), input, output, 480);
    }

    // Four blocks side by side: vector i holds word i of every block, one block per lane.
    private static void Xor4(ReadOnlySpan<uint> state, ulong counter, bool wideCounter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Vector128<uint> s0 = Vector128.Create(state[0]);
        Vector128<uint> s1 = Vector128.Create(state[1]);
        Vector128<uint> s2 = Vector128.Create(state[2]);
        Vector128<uint> s3 = Vector128.Create(state[3]);
        Vector128<uint> s4 = Vector128.Create(state[4]);
        Vector128<uint> s5 = Vector128.Create(state[5]);
        Vector128<uint> s6 = Vector128.Create(state[6]);
        Vector128<uint> s7 = Vector128.Create(state[7]);
        Vector128<uint> s8 = Vector128.Create(state[8]);
        Vector128<uint> s9 = Vector128.Create(state[9]);
        Vector128<uint> s10 = Vector128.Create(state[10]);
        Vector128<uint> s11 = Vector128.Create(state[11]);
        Vector128<uint> s14 = Vector128.Create(state[14]);
        Vector128<uint> s15 = Vector128.Create(state[15]);
        Vector128<uint> s12 = Vector128.Create((uint)counter, (uint)(counter + 1), (uint)(counter + 2), (uint)(counter + 3));
        Vector128<uint> s13 = wideCounter
            ? Vector128.Create((uint)(counter >> 32), (uint)((counter + 1) >> 32), (uint)((counter + 2) >> 32), (uint)((counter + 3) >> 32))
            : Vector128.Create(state[13]);
        Vector128<uint> x0 = s0;
        Vector128<uint> x1 = s1;
        Vector128<uint> x2 = s2;
        Vector128<uint> x3 = s3;
        Vector128<uint> x4 = s4;
        Vector128<uint> x5 = s5;
        Vector128<uint> x6 = s6;
        Vector128<uint> x7 = s7;
        Vector128<uint> x8 = s8;
        Vector128<uint> x9 = s9;
        Vector128<uint> x10 = s10;
        Vector128<uint> x11 = s11;
        Vector128<uint> x12 = s12;
        Vector128<uint> x13 = s13;
        Vector128<uint> x14 = s14;
        Vector128<uint> x15 = s15;
        for (int i = 0; i < 10; i++)
        {
            x0 += x4; x12 = Rotate16(x12 ^ x0);
            x8 += x12; x4 ^= x8; x4 = (x4 << 12) | (x4 >>> 20);
            x0 += x4; x12 = Rotate8(x12 ^ x0);
            x8 += x12; x4 ^= x8; x4 = (x4 << 7) | (x4 >>> 25);
            x1 += x5; x13 = Rotate16(x13 ^ x1);
            x9 += x13; x5 ^= x9; x5 = (x5 << 12) | (x5 >>> 20);
            x1 += x5; x13 = Rotate8(x13 ^ x1);
            x9 += x13; x5 ^= x9; x5 = (x5 << 7) | (x5 >>> 25);
            x2 += x6; x14 = Rotate16(x14 ^ x2);
            x10 += x14; x6 ^= x10; x6 = (x6 << 12) | (x6 >>> 20);
            x2 += x6; x14 = Rotate8(x14 ^ x2);
            x10 += x14; x6 ^= x10; x6 = (x6 << 7) | (x6 >>> 25);
            x3 += x7; x15 = Rotate16(x15 ^ x3);
            x11 += x15; x7 ^= x11; x7 = (x7 << 12) | (x7 >>> 20);
            x3 += x7; x15 = Rotate8(x15 ^ x3);
            x11 += x15; x7 ^= x11; x7 = (x7 << 7) | (x7 >>> 25);
            x0 += x5; x15 = Rotate16(x15 ^ x0);
            x10 += x15; x5 ^= x10; x5 = (x5 << 12) | (x5 >>> 20);
            x0 += x5; x15 = Rotate8(x15 ^ x0);
            x10 += x15; x5 ^= x10; x5 = (x5 << 7) | (x5 >>> 25);
            x1 += x6; x12 = Rotate16(x12 ^ x1);
            x11 += x12; x6 ^= x11; x6 = (x6 << 12) | (x6 >>> 20);
            x1 += x6; x12 = Rotate8(x12 ^ x1);
            x11 += x12; x6 ^= x11; x6 = (x6 << 7) | (x6 >>> 25);
            x2 += x7; x13 = Rotate16(x13 ^ x2);
            x8 += x13; x7 ^= x8; x7 = (x7 << 12) | (x7 >>> 20);
            x2 += x7; x13 = Rotate8(x13 ^ x2);
            x8 += x13; x7 ^= x8; x7 = (x7 << 7) | (x7 >>> 25);
            x3 += x4; x14 = Rotate16(x14 ^ x3);
            x9 += x14; x4 ^= x9; x4 = (x4 << 12) | (x4 >>> 20);
            x3 += x4; x14 = Rotate8(x14 ^ x3);
            x9 += x14; x4 ^= x9; x4 = (x4 << 7) | (x4 >>> 25);
        }

        x0 += s0;
        x1 += s1;
        x2 += s2;
        x3 += s3;
        x4 += s4;
        x5 += s5;
        x6 += s6;
        x7 += s7;
        x8 += s8;
        x9 += s9;
        x10 += s10;
        x11 += s11;
        x12 += s12;
        x13 += s13;
        x14 += s14;
        x15 += s15;

        Transpose4(ref x0, ref x1, ref x2, ref x3);
        Transpose4(ref x4, ref x5, ref x6, ref x7);
        Transpose4(ref x8, ref x9, ref x10, ref x11);
        Transpose4(ref x12, ref x13, ref x14, ref x15);
        Store(x0, input, output, 0);
        Store(x4, input, output, 16);
        Store(x8, input, output, 32);
        Store(x12, input, output, 48);
        Store(x1, input, output, 64);
        Store(x5, input, output, 80);
        Store(x9, input, output, 96);
        Store(x13, input, output, 112);
        Store(x2, input, output, 128);
        Store(x6, input, output, 144);
        Store(x10, input, output, 160);
        Store(x14, input, output, 176);
        Store(x3, input, output, 192);
        Store(x7, input, output, 208);
        Store(x11, input, output, 224);
        Store(x15, input, output, 240);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Store(Vector256<uint> keystream, ReadOnlySpan<byte> input, Span<byte> output, int offset) =>
        (Vector256.Create(input.Slice(offset, 32)) ^ keystream.AsByte()).CopyTo(output.Slice(offset, 32));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Store(Vector128<uint> keystream, ReadOnlySpan<byte> input, Span<byte> output, int offset) =>
        (Vector128.Create(input.Slice(offset, 16)) ^ keystream.AsByte()).CopyTo(output.Slice(offset, 16));

    // Rotations by whole bytes are a byte shuffle within each word.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> Rotate16(Vector256<uint> v) => Avx2.Shuffle(v.AsByte(), Vector256.Create(
        (byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13)).AsUInt32();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<uint> Rotate8(Vector256<uint> v) => Avx2.Shuffle(v.AsByte(), Vector256.Create(
        (byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14)).AsUInt32();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> Rotate16(Vector128<uint> v) => (v << 16) | (v >>> 16);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> Rotate8(Vector128<uint> v) => (v << 8) | (v >>> 24);

    // 4 x 4 transpose of 32-bit words within each 128-bit lane: rows a, b, c, d become columns.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Transpose4(ref Vector256<uint> a, ref Vector256<uint> b, ref Vector256<uint> c, ref Vector256<uint> d)
    {
        Vector256<ulong> ab0 = Avx2.UnpackLow(a, b).AsUInt64();
        Vector256<ulong> ab1 = Avx2.UnpackHigh(a, b).AsUInt64();
        Vector256<ulong> cd0 = Avx2.UnpackLow(c, d).AsUInt64();
        Vector256<ulong> cd1 = Avx2.UnpackHigh(c, d).AsUInt64();
        a = Avx2.UnpackLow(ab0, cd0).AsUInt32();
        b = Avx2.UnpackHigh(ab0, cd0).AsUInt32();
        c = Avx2.UnpackLow(ab1, cd1).AsUInt32();
        d = Avx2.UnpackHigh(ab1, cd1).AsUInt32();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Transpose4(ref Vector128<uint> a, ref Vector128<uint> b, ref Vector128<uint> c, ref Vector128<uint> d)
    {
        if (Sse2.IsSupported)
        {
            Vector128<ulong> ab0 = Sse2.UnpackLow(a, b).AsUInt64();
            Vector128<ulong> ab1 = Sse2.UnpackHigh(a, b).AsUInt64();
            Vector128<ulong> cd0 = Sse2.UnpackLow(c, d).AsUInt64();
            Vector128<ulong> cd1 = Sse2.UnpackHigh(c, d).AsUInt64();
            a = Sse2.UnpackLow(ab0, cd0).AsUInt32();
            b = Sse2.UnpackHigh(ab0, cd0).AsUInt32();
            c = Sse2.UnpackLow(ab1, cd1).AsUInt32();
            d = Sse2.UnpackHigh(ab1, cd1).AsUInt32();
        }
        else
        {
            Vector128<ulong> ab0 = AdvSimd.Arm64.ZipLow(a, b).AsUInt64();
            Vector128<ulong> ab1 = AdvSimd.Arm64.ZipHigh(a, b).AsUInt64();
            Vector128<ulong> cd0 = AdvSimd.Arm64.ZipLow(c, d).AsUInt64();
            Vector128<ulong> cd1 = AdvSimd.Arm64.ZipHigh(c, d).AsUInt64();
            a = AdvSimd.Arm64.ZipLow(ab0, cd0).AsUInt32();
            b = AdvSimd.Arm64.ZipHigh(ab0, cd0).AsUInt32();
            c = AdvSimd.Arm64.ZipLow(ab1, cd1).AsUInt32();
            d = AdvSimd.Arm64.ZipHigh(ab1, cd1).AsUInt32();
        }
    }
}
