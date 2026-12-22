using System.Numerics;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// A multiplicative group modulo a safe prime p = 2q + 1, with its generator, for finite-field Diffie-Hellman. Instances are
/// immutable and may be shared between threads. All values here are public.
/// </summary>
/// <remarks>
/// <para>The named groups are the MODP groups of RFC 2409 (numbers 1 and 2) and RFC 3526 (numbers 5 and 14 to 18), all with
/// generator 2. The numbers are the IKE group numbers those RFCs assign. SSH names them differently: its
/// <c>diffie-hellman-group1-sha1</c> is the 1024-bit group 2 (RFC 4253 section 8.1), here <see cref="LegacyModp1024"/>.</para>
/// <para><see cref="FromSafePrime"/> accepts a group chosen by someone else, such as the one an SSH server sends in group
/// exchange (RFC 4419). It does <b>not</b> test that the modulus is prime or safe; see that method.</para>
/// </remarks>
public sealed class FiniteFieldDhGroup
{
    /// <summary>The smallest modulus, in bits, that <see cref="FromSafePrime"/> accepts.</summary>
    public const int MinCustomModulusBits = 2048;

    /// <summary>
    /// The largest modulus, in bits, of any group. This bounds the work a peer's group can ask for: the cost of one exponentiation
    /// grows with the square of the modulus size, times the exponent size.
    /// </summary>
    public const int MaxModulusBits = 8192;

    private static FiniteFieldDhGroup? s_768, s_1024, s_1536, s_2048, s_3072, s_4096, s_6144, s_8192;

    private readonly byte[] _prime;
    private readonly byte[] _generator;

    private FiniteFieldDhGroup(byte[] prime, byte[] generator, int? groupNumber)
    {
        _prime = prime;
        _generator = generator;
        GroupNumber = groupNumber;
        BitLength = (8 * prime.Length) - BitOperations.LeadingZeroCount((uint)prime[0]) + 24;

        var p = new BigInteger(prime, isUnsigned: true, isBigEndian: true);
        PrimeMinusTwo = p - 2;
        int limbs = (prime.Length + 7) / 8;
        ulong[] modulus = ToLimbs(prime, limbs);

        // -p^-1 mod 2^64 by Newton iteration: each step doubles the number of correct low bits, starting from 3.
        ulong inverse = modulus[0];
        for (int i = 0; i < 5; i++)
        {
            inverse *= 2 - (modulus[0] * inverse);
        }

        byte[] rSquared = BigInteger.ModPow(2, 128 * limbs, p).ToByteArray(isUnsigned: true, isBigEndian: true);
        RSquared = ToLimbs(rSquared, limbs);
        Field = new ScalarField(modulus, 0UL - inverse, RSquared);
        GeneratorLimbs = ToLimbs(generator, limbs);
    }

    /// <summary>
    /// The 768-bit group 1 (RFC 2409 section 6.1). <b>Broken:</b> discrete logarithms of this size have been computed. It exists only
    /// to talk to old peers that offer nothing else.
    /// </summary>
    public static FiniteFieldDhGroup LegacyModp768 => Named(ref s_768, ModpPrimes.P768, 1);

    /// <summary>
    /// The 1024-bit group 2 (RFC 2409 section 6.2), SSH's <c>group1</c>. <b>Weak:</b> a well-funded attacker can precompute
    /// discrete logarithms for this one widely shared prime. It exists only to talk to old peers that offer nothing else.
    /// </summary>
    public static FiniteFieldDhGroup LegacyModp1024 => Named(ref s_1024, ModpPrimes.P1024, 2);

    /// <summary>The 1536-bit group 5 (RFC 3526 section 2). Below the 2048-bit minimum of current guidance.</summary>
    public static FiniteFieldDhGroup Modp1536 => Named(ref s_1536, ModpPrimes.P1536, 5);

    /// <summary>The 2048-bit group 14 (RFC 3526 section 3).</summary>
    public static FiniteFieldDhGroup Modp2048 => Named(ref s_2048, ModpPrimes.P2048, 14);

    /// <summary>The 3072-bit group 15 (RFC 3526 section 4).</summary>
    public static FiniteFieldDhGroup Modp3072 => Named(ref s_3072, ModpPrimes.P3072, 15);

    /// <summary>The 4096-bit group 16 (RFC 3526 section 5).</summary>
    public static FiniteFieldDhGroup Modp4096 => Named(ref s_4096, ModpPrimes.P4096, 16);

    /// <summary>The 6144-bit group 17 (RFC 3526 section 6).</summary>
    public static FiniteFieldDhGroup Modp6144 => Named(ref s_6144, ModpPrimes.P6144, 17);

    /// <summary>The 8192-bit group 18 (RFC 3526 section 7).</summary>
    public static FiniteFieldDhGroup Modp8192 => Named(ref s_8192, ModpPrimes.P8192, 18);

    /// <summary>The group number of RFC 2409 or RFC 3526, or null for a group from <see cref="FromSafePrime"/>.</summary>
    public int? GroupNumber { get; }

    /// <summary>The size of the modulus p in bits.</summary>
    public int BitLength { get; }

    /// <summary>The size of the modulus p in bytes, which is the size of every public value and shared secret.</summary>
    public int Size => _prime.Length;

    /// <summary>
    /// The shortest private exponent accepted for this group, in bits: the lengths of NIST SP 800-56A Rev. 3 Appendix D (twice the
    /// highest security strength of the group) from 2048 bits up, and 160 bits below that.
    /// </summary>
    public int MinPrivateExponentBits => BitLength switch
    {
        >= 8192 => 400,
        >= 6144 => 352,
        >= 4096 => 304,
        >= 3072 => 256,
        >= 2048 => 224,
        _ => 160,
    };

    /// <summary>The longest private exponent accepted, in bits: <see cref="BitLength"/> - 2, which keeps it below q.</summary>
    public int MaxPrivateExponentBits => BitLength - 2;

    internal ScalarField Field { get; }

    internal ulong[] RSquared { get; }

    internal ulong[] GeneratorLimbs { get; }

    internal BigInteger PrimeMinusTwo { get; }

    /// <summary>
    /// A group with a modulus and generator chosen by the caller or a peer.
    /// </summary>
    /// <remarks>
    /// <para><b>Checked:</b> the modulus has <see cref="MinCustomModulusBits"/> to <see cref="MaxModulusBits"/> bits; it is 11 modulo
    /// 12, as every safe prime above 7 is (so it is odd, and neither p nor (p-1)/2 is divisible by 3); and the generator is in
    /// [2, p-2].</para>
    /// <para><b>Not checked:</b> that p or (p-1)/2 is prime. A probabilistic test of a safe prime costs hundreds of full-size
    /// exponentiations, seconds to minutes at these sizes, far more than the key exchange itself. A modulus that is not a safe prime
    /// can make the shared secret guessable and can leak bits of the private exponent, so accept a group only from a party you would
    /// trust with the shared secret, inside a protocol that authenticates it: SSH signs the group into the exchange hash, so only the
    /// server itself can choose it. Use a new key pair for every exchange.</para>
    /// </remarks>
    /// <param name="prime">The modulus p, big-endian. Leading zero bytes are ignored.</param>
    /// <param name="generator">The generator g, big-endian. Leading zero bytes are ignored.</param>
    /// <exception cref="FiniteFieldDhGroupException">The group fails a check above.</exception>
    public static FiniteFieldDhGroup FromSafePrime(ReadOnlySpan<byte> prime, ReadOnlySpan<byte> generator)
    {
        ReadOnlySpan<byte> p = prime.TrimStart((byte)0);
        if (p.Length > MaxModulusBits / 8)
        {
            throw new FiniteFieldDhGroupException($"The Diffie-Hellman modulus is longer than {MaxModulusBits} bits.");
        }

        int bits = p.IsEmpty ? 0 : (8 * p.Length) - BitOperations.LeadingZeroCount((uint)p[0]) + 24;
        if (bits < MinCustomModulusBits)
        {
            throw new FiniteFieldDhGroupException($"The Diffie-Hellman modulus has {bits} bits; at least {MinCustomModulusBits} are required.");
        }

        var value = new BigInteger(p, isUnsigned: true, isBigEndian: true);
        if (value % 12 != 11)
        {
            throw new FiniteFieldDhGroupException("The Diffie-Hellman modulus is not a safe prime (it is not 11 modulo 12).");
        }

        ReadOnlySpan<byte> g = generator.TrimStart((byte)0);
        if (g.Length > p.Length || g.IsEmpty || (g.Length == 1 && g[0] < 2)
            || new BigInteger(g, isUnsigned: true, isBigEndian: true) > value - 2)
        {
            throw new FiniteFieldDhGroupException("The Diffie-Hellman generator is not in [2, p-2].");
        }

        return new FiniteFieldDhGroup(p.ToArray(), g.ToArray(), null);
    }

    /// <summary>The modulus p, big-endian, <see cref="Size"/> bytes, as a new array.</summary>
    public byte[] ExportPrime() => (byte[])_prime.Clone();

    /// <summary>The generator g, big-endian with no leading zero bytes, as a new array.</summary>
    public byte[] ExportGenerator() => (byte[])_generator.Clone();

    internal static ulong[] ToLimbs(ReadOnlySpan<byte> bigEndian, int limbs)
    {
        ulong[] r = new ulong[limbs];
        ToLimbs(bigEndian, r);
        return r;
    }

    internal static void ToLimbs(ReadOnlySpan<byte> bigEndian, Span<ulong> destination)
    {
        destination.Clear();
        for (int i = 0; i < bigEndian.Length; i++)
        {
            destination[i / 8] |= (ulong)bigEndian[bigEndian.Length - 1 - i] << (8 * (i % 8));
        }
    }

    // A race builds the same immutable value twice; either one may be kept.
    private static FiniteFieldDhGroup Named(ref FiniteFieldDhGroup? cache, string hex, int number) =>
        cache ?? Interlocked.CompareExchange(ref cache, new FiniteFieldDhGroup(Convert.FromHexString(hex), [2], number), null) ?? cache;
}
