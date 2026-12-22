using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// Streamlined NTRU Prime with the sntrup761 parameters, written from "NTRU Prime: round 3" (7 October 2020), sections 2.3 and 3, and,
/// for the two inversions, from Bernstein and Yang, "Fast constant-time gcd computation and modular inversion" (2019), sections 5 and 6.
/// </summary>
/// <remarks>
/// <para>Ring elements are arrays of 761 integers, coefficient of x^i at index i: small elements in {-1, 0, 1}, elements of R/q as
/// centred residues in [-2295, 2295]. No branch or index depends on a secret, and nothing divides by a variable except in the decoder,
/// which only reads public keys and ciphertexts.</para>
/// </remarks>
internal static class Sntrup761Core
{
    internal const int P = 761;
    internal const int Q = 4591;
    internal const int W = 286;

    private const int Q12 = (Q - 1) / 2;
    private const int SmallBytes = (P + 3) / 4;
    private const int RqBytes = 1158;
    private const int RoundedBytes = 1007;
    private const int HashBytes = 32;

    internal const int PublicKeyBytes = RqBytes;
    internal const int SecretKeyBytes = (3 * SmallBytes) + PublicKeyBytes + HashBytes;
    internal const int CiphertextBytes = RoundedBytes + HashBytes;
    internal const int SharedSecretBytes = HashBytes;

    internal const int PublicKeyOffset = 2 * SmallBytes;
    private const int RhoOffset = PublicKeyOffset + PublicKeyBytes;
    private const int CacheOffset = RhoOffset + SmallBytes;

    // M of the two encodings (section 3.1): q for R/q, (q - 1) / 3 + 1 for Rounded.
    private const int RoundedModulus = ((Q - 1) / 3) + 1;

    // A multiple of every vector width up to 16 lanes, at least P.
    private const int Padded = 768;

    // Length of the arrays of the inversion: coefficients 0..P, plus room for the vector that reads one past the last.
    private const int PolyLength = P + 1;
    private const int InversionLength = Padded + 16 + 1;

    // ---- Key generation, encapsulation, decapsulation -------------------------------------------------------------------

    /// <summary>KeyGen' (section 2.3.6) with fresh randomness.</summary>
    internal static void GenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        Span<int> g = stackalloc int[P]; // fixed size
        Span<int> gInverse = stackalloc int[P]; // fixed size
        Span<int> f = stackalloc int[P]; // fixed size
        Span<byte> rho = stackalloc byte[SmallBytes]; // fixed size
        try
        {
            // Whether a g is rejected is independent of the g that is kept, so the loop count gives nothing away about the key.
            do
            {
                RandomSmall(g);
            }
            while (!InvertMod3(g, gInverse));

            RandomShort(f);
            RandomNumberGenerator.Fill(rho);
            KeyFromParts(f, g, gInverse, rho, publicKey, secretKey);
        }
        finally
        {
            Wipe(g);
            Wipe(gInverse);
            Wipe(f);
            CryptographicOperations.ZeroMemory(rho);
        }
    }

    /// <summary>The deterministic rest of key generation: h = g / (3f) and the encodings.</summary>
    internal static void KeyFromParts(
        ReadOnlySpan<int> f, ReadOnlySpan<int> g, ReadOnlySpan<int> gInverse, ReadOnlySpan<byte> rho, Span<byte> publicKey, Span<byte> secretKey)
    {
        Span<int> inverse = stackalloc int[P]; // fixed size
        Span<int> h = stackalloc int[P]; // fixed size
        try
        {
            // f is nonzero and R/q is a field, so this always succeeds.
            InvertTimes3ModQ(f, inverse);
            MultiplyModQ(inverse, g, h);
            EncodeRq(h, publicKey);
            EncodeSmall(f, secretKey[..SmallBytes]);
            EncodeSmall(gInverse, secretKey.Slice(SmallBytes, SmallBytes));
            publicKey.CopyTo(secretKey[PublicKeyOffset..]);
            rho.CopyTo(secretKey[RhoOffset..]);
            HashWithPrefix(4, publicKey, secretKey[CacheOffset..]);
        }
        finally
        {
            Wipe(inverse);
        }
    }

    /// <summary>Encap (section 2.3.7) with a fresh random input r.</summary>
    internal static void Encapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        Span<int> r = stackalloc int[P]; // fixed size
        try
        {
            RandomShort(r);
            EncapsulateInput(publicKey, r, ciphertext, sharedSecret);
        }
        finally
        {
            Wipe(r);
        }
    }

    /// <summary>The deterministic rest of Encap for the input r.</summary>
    internal static void EncapsulateInput(ReadOnlySpan<byte> publicKey, ReadOnlySpan<int> r, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        Span<byte> cache = stackalloc byte[HashBytes]; // fixed size
        Span<byte> encodedInput = stackalloc byte[SmallBytes]; // fixed size
        try
        {
            HashWithPrefix(4, publicKey, cache);
            Hide(r, publicKey, cache, encodedInput, ciphertext);
            HashSession(1, encodedInput, ciphertext, sharedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encodedInput);
        }
    }

    /// <summary>Decap (section 2.3.8). The secret key must have passed <see cref="CheckSecretKey"/>.</summary>
    internal static void Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        Span<int> f = stackalloc int[P]; // fixed size
        Span<int> v = stackalloc int[P]; // fixed size
        Span<int> r = stackalloc int[P]; // fixed size
        Span<byte> encodedInput = stackalloc byte[SmallBytes]; // fixed size
        Span<byte> again = stackalloc byte[CiphertextBytes]; // fixed size
        try
        {
            DecodeSmall(secretKey[..SmallBytes], f);
            DecodeSmall(secretKey.Slice(SmallBytes, SmallBytes), v);
            Decrypt(ciphertext[..RoundedBytes], f, v, r);
            Hide(r, secretKey.Slice(PublicKeyOffset, PublicKeyBytes), secretKey[CacheOffset..], encodedInput, again);

            // Implicit rejection: all ones when the ciphertext is the one this input produces.
            int difference = 0;
            for (int i = 0; i < CiphertextBytes; i++)
            {
                difference |= ciphertext[i] ^ again[i];
            }

            int equal = (difference - 1) >> 31;
            ReadOnlySpan<byte> rho = secretKey.Slice(RhoOffset, SmallBytes);
            for (int i = 0; i < SmallBytes; i++)
            {
                encodedInput[i] = (byte)((encodedInput[i] & equal) | (rho[i] & ~equal));
            }

            HashSession((byte)(equal & 1), encodedInput, ciphertext, sharedSecret);
        }
        finally
        {
            Wipe(f);
            Wipe(v);
            Wipe(r);
            CryptographicOperations.ZeroMemory(encodedInput);
            CryptographicOperations.ZeroMemory(again);
        }
    }

    /// <summary>
    /// Whether the bytes are a secret key: the right length, small-element encodings without the unused digit 3 in f and 1/g, and a
    /// stored public-key hash that matches the stored public key.
    /// </summary>
    internal static bool CheckSecretKey(ReadOnlySpan<byte> secretKey)
    {
        if (secretKey.Length != SecretKeyBytes)
        {
            return false;
        }

        // A digit is 3 when both of its bits are set. All bytes are read whatever they hold.
        int invalid = 0;
        for (int i = 0; i < PublicKeyOffset; i++)
        {
            invalid |= secretKey[i] & (secretKey[i] >> 1) & 0x55;
        }

        Span<byte> cache = stackalloc byte[HashBytes]; // fixed size
        HashWithPrefix(4, secretKey.Slice(PublicKeyOffset, PublicKeyBytes), cache);
        return CryptographicOperations.FixedTimeEquals(cache, secretKey[CacheOffset..]) & (invalid == 0);
    }

    // Decrypt (section 2.3.4).
    private static void Decrypt(ReadOnlySpan<byte> rounded, ReadOnlySpan<int> f, ReadOnlySpan<int> v, Span<int> r)
    {
        Span<int> c = stackalloc int[P]; // fixed size
        Span<int> e = stackalloc int[P]; // fixed size
        try
        {
            DecodeRounded(rounded, c);
            MultiplyModQ(c, f, e);
            for (int i = 0; i < P; i++)
            {
                e[i] = Mod3(ModQ(3 * e[i]));
            }

            MultiplyMod3(e, v, r);
            SelectWeightW(r);
        }
        finally
        {
            Wipe(c);
            Wipe(e);
        }
    }

    /// <summary>Keeps r if its weight is w, otherwise replaces it with (1, ..., 1, 0, ..., 0), without branching on which.</summary>
    internal static void SelectWeightW(Span<int> r)
    {
        int weight = 0;
        for (int i = 0; i < P; i++)
        {
            weight += r[i] & 1;
        }

        int keep = ~(((weight - W) | (W - weight)) >> 31);
        for (int i = 0; i < W; i++)
        {
            r[i] = ((r[i] ^ 1) & keep) ^ 1;
        }

        for (int i = W; i < P; i++)
        {
            r[i] &= keep;
        }
    }

    // Encrypt, Round, the encodings and HashConfirm: the ciphertext C for the input r, and r's encoding.
    private static void Hide(ReadOnlySpan<int> r, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> publicKeyHash, Span<byte> encodedInput, Span<byte> ciphertext)
    {
        Span<int> h = stackalloc int[P]; // fixed size
        Span<int> c = stackalloc int[P]; // fixed size
        Span<byte> confirmInput = stackalloc byte[2 * HashBytes]; // fixed size
        try
        {
            EncodeSmall(r, encodedInput);
            DecodeRq(publicKey, h);
            MultiplyModQ(h, r, c);
            Round(c);
            EncodeRounded(c, ciphertext[..RoundedBytes]);
            HashWithPrefix(3, encodedInput, confirmInput);
            publicKeyHash.CopyTo(confirmInput[HashBytes..]);
            HashWithPrefix(2, confirmInput, ciphertext.Slice(RoundedBytes, HashBytes));
        }
        finally
        {
            Wipe(c);
            CryptographicOperations.ZeroMemory(confirmInput);
        }
    }

    // ---- Hashes (section 3.1): the first 32 bytes of SHA-512 over a prefix byte and the input -----------------------------

    private static void HashWithPrefix(byte prefix, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> buffer = stackalloc byte[1 + PublicKeyBytes]; // fixed size; no input is longer than a public key
        Span<byte> digest = stackalloc byte[64]; // fixed size
        buffer[0] = prefix;
        input.CopyTo(buffer[1..]);
        SHA512.HashData(buffer[..(1 + input.Length)], digest);
        digest[..HashBytes].CopyTo(output);
        CryptographicOperations.ZeroMemory(buffer);
        CryptographicOperations.ZeroMemory(digest);
    }

    // HashSession(b, r, C) = Hash_b(Hash_3(r), C).
    private static void HashSession(byte b, ReadOnlySpan<byte> encodedInput, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        Span<byte> input = stackalloc byte[HashBytes + CiphertextBytes]; // fixed size
        HashWithPrefix(3, encodedInput, input);
        ciphertext.CopyTo(input[HashBytes..]);
        HashWithPrefix(b, input, sharedSecret);
        CryptographicOperations.ZeroMemory(input);
    }

    // ---- Sampling ---------------------------------------------------------------------------------------------------------

    // A uniform small element. The multiply maps 32 random bits to {0, 1, 2} with a bias below 2^-30 per coefficient.
    internal static void RandomSmall(Span<int> output)
    {
        Span<uint> random = stackalloc uint[P]; // fixed size
        RandomNumberGenerator.Fill(MemoryMarshal.AsBytes(random));
        for (int i = 0; i < P; i++)
        {
            output[i] = (int)((random[i] * 3UL) >> 32) - 1;
        }

        WordWipe.Clear(random);
    }

    /// <summary>A uniform element of Short: weight w, coefficients in {-1, 0, 1}.</summary>
    internal static void RandomShort(Span<int> output)
    {
        Span<uint> random = stackalloc uint[P]; // fixed size
        RandomNumberGenerator.Fill(MemoryMarshal.AsBytes(random));
        ShortFromRandom(random, output);
        WordWipe.Clear(random);
    }

    // The construction of HashShort (section 3.3): tag w words as odd-valued (+-1) and the rest as zero in the low two bits, then sort,
    // which shuffles the tags by the random upper bits. The words are overwritten.
    internal static void ShortFromRandom(Span<uint> random, Span<int> output)
    {
        for (int i = 0; i < W; i++)
        {
            random[i] &= ~1U;
        }

        for (int i = W; i < P; i++)
        {
            random[i] = (random[i] & ~3U) | 1;
        }

        Sort(random);
        for (int i = 0; i < P; i++)
        {
            output[i] = (int)(random[i] & 3) - 1;
        }
    }

    /// <summary>Knuth's merge exchange (TAOCP volume 3, algorithm 5.2.2M): a sorting network, so the comparisons never depend on the data.</summary>
    internal static void Sort(Span<uint> values)
    {
        int n = values.Length;
        if (n < 2)
        {
            return;
        }

        int top = 1 << BitOperations.Log2((uint)(n - 1));
        for (int p = top; p > 0; p >>= 1)
        {
            int q = top;
            int r = 0;
            int d = p;
            while (true)
            {
                for (int i = 0; i < n - d; i++)
                {
                    if ((i & p) == r)
                    {
                        uint a = values[i];
                        uint b = values[i + d];
                        uint swap = (a ^ b) & (uint)(((long)b - a) >> 63);
                        values[i] = a ^ swap;
                        values[i + d] = b ^ swap;
                    }
                }

                if (q == p)
                {
                    break;
                }

                d = q - p;
                q >>= 1;
                r = p;
            }
        }
    }

    // ---- Arithmetic -------------------------------------------------------------------------------------------------------

    /// <summary>The centred residue of x modulo q, for any x of magnitude below 2^31.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int ModQ(int x) => x - (Q * (int)(((x * (((1L << 40) + (Q / 2)) / Q)) + (1L << 39)) >> 40));

    /// <summary>The residue of x modulo 3 in {-1, 0, 1}, for x of magnitude below 2^23.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static int Mod3(int x) => x - (3 * (int)(((x * (((1L << 40) + 1) / 3)) + (1L << 39)) >> 40));

    /// <summary>product = a * small in R/q.</summary>
    internal static void MultiplyModQ(ReadOnlySpan<int> a, ReadOnlySpan<int> small, Span<int> product)
    {
        Span<int> wide = stackalloc int[2 * Padded]; // fixed size
        MultiplyWide(a, small, wide);
        for (int i = 0; i < P; i++)
        {
            product[i] = ModQ(wide[i]);
        }

        Wipe(wide);
    }

    /// <summary>product = a * b in R/3, both small.</summary>
    internal static void MultiplyMod3(ReadOnlySpan<int> a, ReadOnlySpan<int> b, Span<int> product)
    {
        Span<int> wide = stackalloc int[2 * Padded]; // fixed size
        MultiplyWide(a, b, wide);
        for (int i = 0; i < P; i++)
        {
            product[i] = Mod3(wide[i]);
        }

        Wipe(wide);
    }

    // Schoolbook product, then x^p = x + 1. Sums stay below 3 * 761 * 2295, far inside 32 bits.
    private static void MultiplyWide(ReadOnlySpan<int> a, ReadOnlySpan<int> small, Span<int> wide)
    {
        Span<int> padded = stackalloc int[Padded]; // fixed size
        padded.Clear();
        a.CopyTo(padded);
        wide.Clear();
        for (int i = 0; i < P; i++)
        {
            var factor = new Vector<int>(small[i]);
            Span<int> row = wide.Slice(i, Padded);
            for (int j = 0; j < Padded; j += Vector<int>.Count)
            {
                (new Vector<int>(row[j..]) + (new Vector<int>(padded[j..]) * factor)).CopyTo(row[j..]);
            }
        }

        // Downwards, so that a term folded to at or above x^p is folded again.
        for (int i = (2 * P) - 2; i >= P; i--)
        {
            wide[i - P] += wide[i];
            wide[i - P + 1] += wide[i];
        }

        Wipe(padded);
    }

    // Round (section 2.1): each centred coefficient to the nearest multiple of 3.
    private static void Round(Span<int> a)
    {
        for (int i = 0; i < P; i++)
        {
            a[i] -= Mod3(a[i]);
        }
    }

    // ---- Inversion: recipx of Bernstein and Yang, figure 6.1, with 2p - 1 divsteps ----------------------------------------

    /// <summary>Sets inverse to 1/a in R/3 and returns whether a is invertible; when it is not, inverse holds nothing useful.</summary>
    internal static bool InvertMod3(ReadOnlySpan<int> a, Span<int> inverse) => Invert(a, inverse, 1, ternary: true);

    /// <summary>Sets inverse to 1/(3a) in R/q and returns whether a is nonzero.</summary>
    internal static bool InvertTimes3ModQ(ReadOnlySpan<int> a, Span<int> inverse) =>
        Invert(a, inverse, InversePowerModQ(3), ternary: false);

    private static bool Invert(ReadOnlySpan<int> a, Span<int> inverse, int numerator, bool ternary)
    {
        Span<int> buffer = stackalloc int[4 * InversionLength]; // fixed size
        buffer.Clear();
        Span<int> f = buffer[..InversionLength];
        Span<int> g = buffer.Slice(InversionLength, InversionLength);
        Span<int> v = buffer.Slice(2 * InversionLength, InversionLength);
        Span<int> r = buffer.Slice(3 * InversionLength, InversionLength);

        // f is the reversal of x^p - x - 1, g the reversal of a.
        f[0] = 1;
        f[P - 1] = -1;
        f[P] = -1;
        for (int i = 0; i < P; i++)
        {
            g[P - 1 - i] = a[i];
        }

        r[0] = numerator;
        int delta = 1;
        for (int step = 0; step < (2 * P) - 1; step++)
        {
            // Swap when delta > 0 and g(0) != 0. The entries of R/q are only reduced lazily, so a zero may be stored as +-q: the two
            // constant terms are fully reduced before they are tested or used.
            f[0] = ModQ(f[0]);
            g[0] = ModQ(g[0]);
            int swap = (-delta >> 31) & ((-g[0] | g[0]) >> 31);
            ConditionalSwap(f[..PolyLength], g[..PolyLength], swap);
            ConditionalSwap(v[..PolyLength], r[..PolyLength], swap);
            delta = (delta ^ (swap & (delta ^ -delta))) + 1;

            int f0 = f[0];
            int g0 = g[0];
            Combine(r, r, v, 0, f0, g0, ternary); // r = f0 r - g0 v
            Combine(g, g, f, 1, f0, g0, ternary); // g = (f0 g - g0 f) / x
            v[..(PolyLength - 1)].CopyTo(v[1..]); // v = x v
            v[0] = 0;
        }

        // The result is the reversal of v / x divided by f(0).
        int scale = ternary ? f[0] : InversePowerModQ(f[0]);
        for (int i = 0; i < P; i++)
        {
            int c = scale * v[P - i];
            inverse[i] = ternary ? Mod3(c) : ModQ(c);
        }

        Wipe(buffer);
        return delta == 0;
    }

    private static void ConditionalSwap(Span<int> a, Span<int> b, int mask)
    {
        var all = new Vector<int>(mask);
        int i = 0;
        for (; i <= a.Length - Vector<int>.Count; i += Vector<int>.Count)
        {
            var x = new Vector<int>(a[i..]);
            var y = new Vector<int>(b[i..]);
            Vector<int> t = (x ^ y) & all;
            (x ^ t).CopyTo(a[i..]);
            (y ^ t).CopyTo(b[i..]);
        }

        for (; i < a.Length; i++)
        {
            int t = (a[i] ^ b[i]) & mask;
            a[i] ^= t;
            b[i] ^= t;
        }
    }

    // destination[i] = f0 x[i + shift] - g0 y[i + shift], reduced. Runs upwards, so destination may be x.
    private static void Combine(Span<int> destination, ReadOnlySpan<int> x, ReadOnlySpan<int> y, int shift, int f0, int g0, bool ternary)
    {
        var first = new Vector<int>(f0);
        var second = new Vector<int>(g0);
        var three = new Vector<int>(3);
        for (int i = 0; i < Padded; i += Vector<int>.Count)
        {
            Vector<int> t = (first * new Vector<int>(x[(i + shift)..])) - (second * new Vector<int>(y[(i + shift)..]));
            if (ternary)
            {
                // t is in [-2, 2]: subtract 3 times t / 2 rounded towards zero.
                Vector<int> half = Vector.ShiftRightArithmetic(t - Vector.ShiftRightArithmetic(t, 31), 1);
                t -= three * half;
            }
            else
            {
                t = ReduceLazily(t);
            }

            t.CopyTo(destination[i..]);
        }
    }

    /// <summary>
    /// A representative of t modulo q of magnitude at most 4600, for |t| up to 2 * 4600^2: a Barrett step that stays inside 32 bits,
    /// with the quotient estimated as (t / 2^9) * round(2^25 / q) / 2^16.
    /// </summary>
    internal static Vector<int> ReduceLazily(Vector<int> t)
    {
        Vector<int> quotient = Vector.ShiftRightArithmetic((Vector.ShiftRightArithmetic(t, 9) * new Vector<int>(7309)) + new Vector<int>(1 << 15), 16);
        return t - (quotient * new Vector<int>(Q));
    }

    // a^(q-2) for a nonzero residue: the exponent is public, so the chain is the same for every a.
    private static int InversePowerModQ(int a)
    {
        int result = 1;
        int power = ModQ(a);
        for (int e = Q - 2; e > 0; e >>= 1)
        {
            if ((e & 1) != 0)
            {
                result = ModQ(result * power);
            }

            power = ModQ(power * power);
        }

        return result;
    }

    // ---- Encodings (section 3.1) ------------------------------------------------------------------------------------------

    internal static void EncodeSmall(ReadOnlySpan<int> a, Span<byte> output)
    {
        for (int i = 0; i < P / 4; i++)
        {
            output[i] = (byte)((a[4 * i] + 1) | ((a[(4 * i) + 1] + 1) << 2) | ((a[(4 * i) + 2] + 1) << 4) | ((a[(4 * i) + 3] + 1) << 6));
        }

        // p is 1 modulo 4.
        output[P / 4] = (byte)(a[P - 1] + 1);
    }

    internal static void DecodeSmall(ReadOnlySpan<byte> input, Span<int> a)
    {
        for (int i = 0; i < P; i++)
        {
            a[i] = ((input[i >> 2] >> (2 * (i & 3))) & 3) - 1;
        }
    }

    private static void EncodeRq(ReadOnlySpan<int> h, Span<byte> output)
    {
        Span<uint> values = stackalloc uint[P]; // fixed size
        for (int i = 0; i < P; i++)
        {
            values[i] = (uint)(h[i] + Q12);
        }

        Encode(values, Q, output);
    }

    private static void DecodeRq(ReadOnlySpan<byte> input, Span<int> h)
    {
        Span<uint> values = stackalloc uint[P]; // fixed size
        Decode(input, Q, values);
        for (int i = 0; i < P; i++)
        {
            h[i] = (int)values[i] - Q12;
        }
    }

    private static void EncodeRounded(ReadOnlySpan<int> c, Span<byte> output)
    {
        Span<uint> values = stackalloc uint[P]; // fixed size
        for (int i = 0; i < P; i++)
        {
            // c + (q - 1) / 2 is a multiple of 3 in [0, q - 1]; the multiply divides such a number by 3.
            values[i] = ((uint)(c[i] + Q12) * 43691) >> 17;
        }

        Encode(values, RoundedModulus, output);
        WordWipe.Clear(values);
    }

    private static void DecodeRounded(ReadOnlySpan<byte> input, Span<int> c)
    {
        Span<uint> values = stackalloc uint[P]; // fixed size
        Decode(input, RoundedModulus, values);
        for (int i = 0; i < P; i++)
        {
            c[i] = ((int)values[i] * 3) - Q12;
        }
    }

    // The limit of figure 1: adjacent pairs are merged and bytes emitted until every modulus is below it again.
    private const uint Limit = 16384;

    // Encode (figure 1) for p values that share the modulus m, iteratively. Which steps run depends only on the moduli, so the values
    // may be secret. values is overwritten.
    private static void Encode(Span<uint> values, uint modulus, Span<byte> output)
    {
        Span<uint> moduli = stackalloc uint[P]; // fixed size
        moduli.Fill(modulus);
        int o = 0;
        int length = values.Length;
        while (length > 1)
        {
            int next = 0;
            int i = 0;
            for (; i + 1 < length; i += 2)
            {
                uint m = moduli[i] * moduli[i + 1];
                uint r = values[i] + (moduli[i] * values[i + 1]);
                while (m >= Limit)
                {
                    output[o++] = (byte)r;
                    r >>= 8;
                    m = (m + 255) >> 8;
                }

                values[next] = r;
                moduli[next++] = m;
            }

            if (i < length)
            {
                values[next] = values[i];
                moduli[next++] = moduli[i];
            }

            length = next;
        }

        uint last = values[0];
        for (uint m = moduli[0]; m > 1; m = (m + 255) >> 8)
        {
            output[o++] = (byte)last;
            last >>= 8;
        }
    }

    // Decode (figure 2) for p values that share the modulus m. Only public keys and ciphertexts are decoded here, so dividing by the
    // moduli is safe.
    private static void Decode(ReadOnlySpan<byte> input, uint modulus, Span<uint> values)
    {
        Span<uint> moduli = stackalloc uint[P]; // fixed size
        moduli.Fill(modulus);
        DecodeLevel(input, moduli, values);
    }

    private static void DecodeLevel(ReadOnlySpan<byte> input, ReadOnlySpan<uint> moduli, Span<uint> values)
    {
        int length = moduli.Length;
        if (length == 1)
        {
            uint sum = 0;
            int shift = 0;
            for (uint m = moduli[0]; m > 1; m = (m + 255) >> 8, shift += 8)
            {
                sum |= (uint)input[shift >> 3] << shift;
            }

            values[0] = sum % moduli[0];
            return;
        }

        int half = (length + 1) / 2;
        Span<uint> bottom = stackalloc uint[half]; // at most (761 + 1) / 2, and the levels sum to under 800
        Span<uint> scale = stackalloc uint[half];
        Span<uint> upperModuli = stackalloc uint[half];
        Span<uint> upper = stackalloc uint[half];
        int k = 0;
        for (int i = 0; i + 1 < length; i += 2)
        {
            uint m = moduli[i] * moduli[i + 1];
            uint r = 0;
            uint t = 1;
            while (m >= Limit)
            {
                r += input[k++] * t;
                t <<= 8;
                m = (m + 255) >> 8;
            }

            bottom[i / 2] = r;
            scale[i / 2] = t;
            upperModuli[i / 2] = m;
        }

        if ((length & 1) != 0)
        {
            upperModuli[half - 1] = moduli[length - 1];
        }

        DecodeLevel(input[k..], upperModuli, upper);
        for (int i = 0; i + 1 < length; i += 2)
        {
            uint r = bottom[i / 2] + (scale[i / 2] * upper[i / 2]);
            values[i] = r % moduli[i];
            values[i + 1] = (r / moduli[i]) % moduli[i + 1];
        }

        if ((length & 1) != 0)
        {
            values[length - 1] = upper[half - 1];
        }
    }

    private static void Wipe(Span<int> words) => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(words));
}
