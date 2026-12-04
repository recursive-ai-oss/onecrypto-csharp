using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace RecursiveAI.OneCrypto.Primitives.Fallback;

/// <summary>
/// SHA-3 and SHAKE (FIPS 202) over the Keccak-f[1600] permutation. This is the library's only Keccak; it runs where the platform has
/// no SHA-3 or SHAKE (macOS, older OpenSSL, the browser) and for SHA3-224, which the platform never offers. The permutation is built
/// from xor, and, not and fixed rotations on 64-bit lanes: no table lookup, branch or loop bound depends on the data, so it is
/// free of secret-dependent timing by design (no timing claim yet). Everything absorbed may be secret (a key or seed), so the state and block are cleared on exit.
/// </summary>
internal static class Keccak
{
    /// <summary>Rate in bytes of SHA3-224 (FIPS 202 table 3: 1600 - 2 * 224 bits).</summary>
    internal const int RateSha3_224 = 144;
    internal const int RateSha3_256 = 136;
    internal const int RateSha3_384 = 104;
    internal const int RateSha3_512 = 72;
    internal const int RateShake128 = 168;
    internal const int RateShake256 = 136;

    /// <summary>Domain-separation bits and first padding bit of SHA-3: 01 then 1 (FIPS 202 section 6.1).</summary>
    internal const byte SuffixSha3 = 0x06;

    /// <summary>Domain-separation bits and first padding bit of SHAKE: 1111 then 1 (FIPS 202 section 6.2).</summary>
    internal const byte SuffixShake = 0x1F;

    internal static ReadOnlySpan<ulong> RoundConstantTable => RoundConstants;

    private static ReadOnlySpan<ulong> RoundConstants =>
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808aUL, 0x8000000080008000UL,
        0x000000000000808bUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008aUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000aUL,
        0x000000008000808bUL, 0x800000000000008bUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800aUL, 0x800000008000000aUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
    ];


    /// <summary>
    /// Hashes the concatenation of up to four pieces and fills <paramref name="output"/> (any length for SHAKE; the digest size for
    /// SHA-3).
    /// </summary>
    /// <param name="rate">The sponge rate in bytes, one of the <c>Rate*</c> constants.</param>
    /// <param name="suffix"><see cref="SuffixSha3"/> or <see cref="SuffixShake"/>.</param>
    /// <param name="output">Receives the digest.</param>
    /// <param name="a">The first piece of input.</param>
    /// <param name="b">The second piece, if any.</param>
    /// <param name="c">The third piece, if any.</param>
    /// <param name="d">The fourth piece, if any.</param>
    public static void Hash(int rate, byte suffix, Span<byte> output, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b = default, ReadOnlySpan<byte> c = default, ReadOnlySpan<byte> d = default)
    {
        var xof = new KeccakXof(rate, suffix);
        xof.Absorb(a);
        xof.Absorb(b);
        xof.Absorb(c);
        xof.Absorb(d);
        xof.Squeeze(output);
        xof.Clear();
    }

    /// <summary>Keccak-f[1600] (FIPS 202 section 3), the 24 rounds written out on 25 local lanes: theta, then rho and pi folded into one
    /// rotate-and-place step, chi, iota. Two rounds per loop pass (lanes a to e, then e back to a) so no lane copy is needed between
    /// rounds, and chi is finished one row at a time so fewer lanes are live at once (fewer register spills on arm64 and x64).</summary>
    [MethodImpl(MethodImplOptions.NoInlining)] // kept separate so its compiled form can be inspected
    internal static void Permute(Span<ulong> state)
    {
        ReadOnlySpan<ulong> rc = RoundConstants;
        ulong a00 = state[0];
        ulong a10 = state[1];
        ulong a20 = state[2];
        ulong a30 = state[3];
        ulong a40 = state[4];
        ulong a01 = state[5];
        ulong a11 = state[6];
        ulong a21 = state[7];
        ulong a31 = state[8];
        ulong a41 = state[9];
        ulong a02 = state[10];
        ulong a12 = state[11];
        ulong a22 = state[12];
        ulong a32 = state[13];
        ulong a42 = state[14];
        ulong a03 = state[15];
        ulong a13 = state[16];
        ulong a23 = state[17];
        ulong a33 = state[18];
        ulong a43 = state[19];
        ulong a04 = state[20];
        ulong a14 = state[21];
        ulong a24 = state[22];
        ulong a34 = state[23];
        ulong a44 = state[24];
        for (int round = 0; round < 24; round += 2)
        {
            ulong c0 = a00 ^ a01 ^ a02 ^ a03 ^ a04;
            ulong c1 = a10 ^ a11 ^ a12 ^ a13 ^ a14;
            ulong c2 = a20 ^ a21 ^ a22 ^ a23 ^ a24;
            ulong c3 = a30 ^ a31 ^ a32 ^ a33 ^ a34;
            ulong c4 = a40 ^ a41 ^ a42 ^ a43 ^ a44;
            ulong d0 = c4 ^ ulong.RotateLeft(c1, 1);
            ulong d1 = c0 ^ ulong.RotateLeft(c2, 1);
            ulong d2 = c1 ^ ulong.RotateLeft(c3, 1);
            ulong d3 = c2 ^ ulong.RotateLeft(c4, 1);
            ulong d4 = c3 ^ ulong.RotateLeft(c0, 1);
            ulong b00 = a00 ^ d0;
            ulong b10 = ulong.RotateLeft(a11 ^ d1, 44);
            ulong b20 = ulong.RotateLeft(a22 ^ d2, 43);
            ulong b30 = ulong.RotateLeft(a33 ^ d3, 21);
            ulong b40 = ulong.RotateLeft(a44 ^ d4, 14);
            ulong e00 = b00 ^ (~b10 & b20);
            ulong e10 = b10 ^ (~b20 & b30);
            ulong e20 = b20 ^ (~b30 & b40);
            ulong e30 = b30 ^ (~b40 & b00);
            ulong e40 = b40 ^ (~b00 & b10);
            ulong b01 = ulong.RotateLeft(a30 ^ d3, 28);
            ulong b11 = ulong.RotateLeft(a41 ^ d4, 20);
            ulong b21 = ulong.RotateLeft(a02 ^ d0, 3);
            ulong b31 = ulong.RotateLeft(a13 ^ d1, 45);
            ulong b41 = ulong.RotateLeft(a24 ^ d2, 61);
            ulong e01 = b01 ^ (~b11 & b21);
            ulong e11 = b11 ^ (~b21 & b31);
            ulong e21 = b21 ^ (~b31 & b41);
            ulong e31 = b31 ^ (~b41 & b01);
            ulong e41 = b41 ^ (~b01 & b11);
            ulong b02 = ulong.RotateLeft(a10 ^ d1, 1);
            ulong b12 = ulong.RotateLeft(a21 ^ d2, 6);
            ulong b22 = ulong.RotateLeft(a32 ^ d3, 25);
            ulong b32 = ulong.RotateLeft(a43 ^ d4, 8);
            ulong b42 = ulong.RotateLeft(a04 ^ d0, 18);
            ulong e02 = b02 ^ (~b12 & b22);
            ulong e12 = b12 ^ (~b22 & b32);
            ulong e22 = b22 ^ (~b32 & b42);
            ulong e32 = b32 ^ (~b42 & b02);
            ulong e42 = b42 ^ (~b02 & b12);
            ulong b03 = ulong.RotateLeft(a40 ^ d4, 27);
            ulong b13 = ulong.RotateLeft(a01 ^ d0, 36);
            ulong b23 = ulong.RotateLeft(a12 ^ d1, 10);
            ulong b33 = ulong.RotateLeft(a23 ^ d2, 15);
            ulong b43 = ulong.RotateLeft(a34 ^ d3, 56);
            ulong e03 = b03 ^ (~b13 & b23);
            ulong e13 = b13 ^ (~b23 & b33);
            ulong e23 = b23 ^ (~b33 & b43);
            ulong e33 = b33 ^ (~b43 & b03);
            ulong e43 = b43 ^ (~b03 & b13);
            ulong b04 = ulong.RotateLeft(a20 ^ d2, 62);
            ulong b14 = ulong.RotateLeft(a31 ^ d3, 55);
            ulong b24 = ulong.RotateLeft(a42 ^ d4, 39);
            ulong b34 = ulong.RotateLeft(a03 ^ d0, 41);
            ulong b44 = ulong.RotateLeft(a14 ^ d1, 2);
            ulong e04 = b04 ^ (~b14 & b24);
            ulong e14 = b14 ^ (~b24 & b34);
            ulong e24 = b24 ^ (~b34 & b44);
            ulong e34 = b34 ^ (~b44 & b04);
            ulong e44 = b44 ^ (~b04 & b14);
            e00 ^= rc[round];
            ulong fc0 = e00 ^ e01 ^ e02 ^ e03 ^ e04;
            ulong fc1 = e10 ^ e11 ^ e12 ^ e13 ^ e14;
            ulong fc2 = e20 ^ e21 ^ e22 ^ e23 ^ e24;
            ulong fc3 = e30 ^ e31 ^ e32 ^ e33 ^ e34;
            ulong fc4 = e40 ^ e41 ^ e42 ^ e43 ^ e44;
            ulong fd0 = fc4 ^ ulong.RotateLeft(fc1, 1);
            ulong fd1 = fc0 ^ ulong.RotateLeft(fc2, 1);
            ulong fd2 = fc1 ^ ulong.RotateLeft(fc3, 1);
            ulong fd3 = fc2 ^ ulong.RotateLeft(fc4, 1);
            ulong fd4 = fc3 ^ ulong.RotateLeft(fc0, 1);
            ulong fb00 = e00 ^ fd0;
            ulong fb10 = ulong.RotateLeft(e11 ^ fd1, 44);
            ulong fb20 = ulong.RotateLeft(e22 ^ fd2, 43);
            ulong fb30 = ulong.RotateLeft(e33 ^ fd3, 21);
            ulong fb40 = ulong.RotateLeft(e44 ^ fd4, 14);
            a00 = fb00 ^ (~fb10 & fb20);
            a10 = fb10 ^ (~fb20 & fb30);
            a20 = fb20 ^ (~fb30 & fb40);
            a30 = fb30 ^ (~fb40 & fb00);
            a40 = fb40 ^ (~fb00 & fb10);
            ulong fb01 = ulong.RotateLeft(e30 ^ fd3, 28);
            ulong fb11 = ulong.RotateLeft(e41 ^ fd4, 20);
            ulong fb21 = ulong.RotateLeft(e02 ^ fd0, 3);
            ulong fb31 = ulong.RotateLeft(e13 ^ fd1, 45);
            ulong fb41 = ulong.RotateLeft(e24 ^ fd2, 61);
            a01 = fb01 ^ (~fb11 & fb21);
            a11 = fb11 ^ (~fb21 & fb31);
            a21 = fb21 ^ (~fb31 & fb41);
            a31 = fb31 ^ (~fb41 & fb01);
            a41 = fb41 ^ (~fb01 & fb11);
            ulong fb02 = ulong.RotateLeft(e10 ^ fd1, 1);
            ulong fb12 = ulong.RotateLeft(e21 ^ fd2, 6);
            ulong fb22 = ulong.RotateLeft(e32 ^ fd3, 25);
            ulong fb32 = ulong.RotateLeft(e43 ^ fd4, 8);
            ulong fb42 = ulong.RotateLeft(e04 ^ fd0, 18);
            a02 = fb02 ^ (~fb12 & fb22);
            a12 = fb12 ^ (~fb22 & fb32);
            a22 = fb22 ^ (~fb32 & fb42);
            a32 = fb32 ^ (~fb42 & fb02);
            a42 = fb42 ^ (~fb02 & fb12);
            ulong fb03 = ulong.RotateLeft(e40 ^ fd4, 27);
            ulong fb13 = ulong.RotateLeft(e01 ^ fd0, 36);
            ulong fb23 = ulong.RotateLeft(e12 ^ fd1, 10);
            ulong fb33 = ulong.RotateLeft(e23 ^ fd2, 15);
            ulong fb43 = ulong.RotateLeft(e34 ^ fd3, 56);
            a03 = fb03 ^ (~fb13 & fb23);
            a13 = fb13 ^ (~fb23 & fb33);
            a23 = fb23 ^ (~fb33 & fb43);
            a33 = fb33 ^ (~fb43 & fb03);
            a43 = fb43 ^ (~fb03 & fb13);
            ulong fb04 = ulong.RotateLeft(e20 ^ fd2, 62);
            ulong fb14 = ulong.RotateLeft(e31 ^ fd3, 55);
            ulong fb24 = ulong.RotateLeft(e42 ^ fd4, 39);
            ulong fb34 = ulong.RotateLeft(e03 ^ fd0, 41);
            ulong fb44 = ulong.RotateLeft(e14 ^ fd1, 2);
            a04 = fb04 ^ (~fb14 & fb24);
            a14 = fb14 ^ (~fb24 & fb34);
            a24 = fb24 ^ (~fb34 & fb44);
            a34 = fb34 ^ (~fb44 & fb04);
            a44 = fb44 ^ (~fb04 & fb14);
            a00 ^= rc[round + 1];
        }
        state[0] = a00;
        state[1] = a10;
        state[2] = a20;
        state[3] = a30;
        state[4] = a40;
        state[5] = a01;
        state[6] = a11;
        state[7] = a21;
        state[8] = a31;
        state[9] = a41;
        state[10] = a02;
        state[11] = a12;
        state[12] = a22;
        state[13] = a32;
        state[14] = a42;
        state[15] = a03;
        state[16] = a13;
        state[17] = a23;
        state[18] = a33;
        state[19] = a43;
        state[20] = a04;
        state[21] = a14;
        state[22] = a24;
        state[23] = a34;
        state[24] = a44;
    }
}
