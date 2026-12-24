using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Internal;

/// <summary>
/// Arithmetic on secret big numbers that must not branch or index on their value. Used to rebuild the CRT exponents of an RSA key
/// (d mod p-1, d mod q-1) that formats such as OpenSSH's omit, and for finite-field Diffie-Hellman exponentiation. <see cref="System.Numerics.BigInteger"/> takes time that depends on its values, so it is not used.
/// </summary>
internal static class SecretMod
{
    /// <summary>
    /// Computes <paramref name="value"/> mod <paramref name="modulus"/> (both big-endian, modulus non-zero) into
    /// <paramref name="result"/>, which must be <paramref name="modulus"/>.Length bytes. The loop count depends only on the lengths,
    /// which are public; each step is a shift, one subtraction and a mask select.
    /// </summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    public static void Reduce(ReadOnlySpan<byte> value, ReadOnlySpan<byte> modulus, Span<byte> result)
    {
        int limbs = ((modulus.Length + 7) / 8) + 1; // one spare limb so 2r+1 never overflows
        ulong[] m = new ulong[limbs];
        ulong[] r = new ulong[limbs];
        ulong[] t = new ulong[limbs];
        try
        {
            for (int i = 0; i < modulus.Length; i++)
            {
                int bytePos = modulus.Length - 1 - i;
                m[i / 8] |= (ulong)modulus[bytePos] << (8 * (i % 8));
            }

            foreach (byte vb in value)
            {
                for (int bit = 7; bit >= 0; bit--)
                {
                    ulong carry = (ulong)((vb >> bit) & 1);
                    for (int i = 0; i < limbs; i++)
                    {
                        ulong next = r[i] >> 63;
                        r[i] = (r[i] << 1) | carry;
                        carry = next;
                    }

                    // t = r - m; if no borrow came out (r >= m) keep t, otherwise keep r.
                    ulong borrow = 0;
                    for (int i = 0; i < limbs; i++)
                    {
                        ulong a = r[i];
                        ulong b = m[i];
                        ulong d = a - b - borrow;
                        borrow = ((~a & b) | (~(a ^ b) & d)) >> 63;
                        t[i] = d;
                    }

                    ulong mask = borrow - 1; // borrow 0 -> all ones, 1 -> zero
                    for (int i = 0; i < limbs; i++)
                    {
                        r[i] = (t[i] & mask) | (r[i] & ~mask);
                    }
                }
            }

            for (int i = 0; i < result.Length; i++)
            {
                result[result.Length - 1 - i] = (byte)(r[i / 8] >> (8 * (i % 8)));
            }
        }
        finally
        {
            Array.Clear(m);
            Array.Clear(r);
            Array.Clear(t);
        }
    }

    /// <summary>
    /// <paramref name="value"/> raised to <paramref name="exponent"/> (big-endian) modulo the field's odd modulus, by a fixed 4-bit
    /// window: four squarings and one multiplication for every window of the exponent buffer, zero windows included, and a table
    /// entry chosen by reading all sixteen under a mask. The sequence of operations depends only on the buffer's length and the
    /// modulus size.
    /// </summary>
    /// <param name="field">Montgomery arithmetic for the modulus.</param>
    /// <param name="value">The base, below the modulus, in little-endian limbs.</param>
    /// <param name="rSquared">R^2 mod the modulus, R = 2^(64 limbs).</param>
    /// <param name="exponent">The secret exponent. Its length, not its value, sets the number of steps.</param>
    /// <param name="result">Receives the fully reduced result. It may not overlap <paramref name="value"/>.</param>
    public static void ModPow(ScalarField field, ReadOnlySpan<ulong> value, ReadOnlySpan<ulong> rSquared, ReadOnlySpan<byte> exponent, Span<ulong> result)
    {
        const int Entries = 16;
        int n = field.Limbs;
        ulong[] work = GC.AllocateArray<ulong>((Entries + 2) * n, pinned: true);
        try
        {
            Span<ulong> table = work.AsSpan(0, Entries * n);
            Span<ulong> selected = work.AsSpan(Entries * n, n);
            Span<ulong> one = work.AsSpan((Entries + 1) * n, n);
            one[0] = 1;
            field.MontMul(one, rSquared, table[..n]);
            field.MontMul(value, rSquared, table.Slice(n, n));
            for (int i = 2; i < Entries; i++)
            {
                field.MontMul(table.Slice((i - 1) * n, n), table.Slice(n, n), table.Slice(i * n, n));
            }

            table[..n].CopyTo(result);
            for (int w = 0; w < 2 * exponent.Length; w++)
            {
                int window = (exponent[w >> 1] >> (4 - (4 * (w & 1)))) & 15;
                for (int s = 0; s < 4; s++)
                {
                    field.MontMul(result, result, result);
                }

                Select(table, window, selected);
                field.MontMul(result, selected, result);
            }

            field.MontMul(result, one, result); // out of Montgomery form
        }
        finally
        {
            Wipe.Array(work);
        }
    }

    // Reads every entry, so the memory touched does not depend on the index.
    private static void Select(ReadOnlySpan<ulong> table, int index, Span<ulong> destination)
    {
        destination.Clear();
        int n = destination.Length;
        for (int k = 0; k * n < table.Length; k++)
        {
            ulong mask = 0UL - (((ulong)(uint)(k ^ index) - 1) >> 63); // all ones only when k == index
            ReadOnlySpan<ulong> entry = table.Slice(k * n, n);
            for (int j = 0; j < n; j++)
            {
                destination[j] |= entry[j] & mask;
            }
        }
    }

    /// <summary>Left-pads a big-endian magnitude with zeros (or drops leading zeros) to exactly <paramref name="length"/> bytes.</summary>
    public static byte[] Fixed(ReadOnlySpan<byte> magnitude, int length)
    {
        while (magnitude.Length > length && magnitude[0] == 0)
        {
            magnitude = magnitude[1..];
        }

        if (magnitude.Length > length)
        {
            throw new CryptographicException("A number is longer than its field.");
        }

        byte[] r = new byte[length];
        magnitude.CopyTo(r.AsSpan(length - magnitude.Length));
        return r;
    }
}
