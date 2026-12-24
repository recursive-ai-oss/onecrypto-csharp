using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// A finite-field Diffie-Hellman key pair over a safe-prime group: a secret exponent x and the public value g^x mod p. It is meant
/// to be used once, for one key exchange.
/// </summary>
/// <remarks>
/// <para><b>How the private exponent is handled.</b> The exponentiation runs the same sequence of fixed-width Montgomery multiplications for every private
/// exponent of a given length, with a masked table lookup; <see cref="BigInteger"/> never sees a secret. Public values and group
/// parameters are not secret and are handled in variable time.</para>
/// <para><b>Peer values</b> are checked to be in [2, p-2], the partial public-key validation of NIST SP 800-56A Rev. 3 section
/// 5.6.2.3.2, which in a safe-prime group excludes the only small subgroup. The full check (the value has order q) is not made: it
/// costs a full-size exponentiation and would only protect the lowest bit of an exponent used once.</para>
/// <para><b>Shared secrets</b> are written at the full size of the modulus, leading zeros included. A protocol that strips them (the
/// SSH <c>mpint</c> form) makes the time of its hashing depend on their number; that is harmless only because the key pair is used
/// once. Derive keys from the secret; do not use it directly.</para>
/// <para>Dispose zeroes the exponent. A garbage-collected runtime cannot guarantee that no other copy exists.</para>
/// </remarks>
public sealed class FiniteFieldDiffieHellman : IDisposable
{
    /// <summary>The private exponent length, in bits, used when none is given: twice a 256-bit strength.</summary>
    public const int DefaultPrivateExponentBits = 512;

    private readonly PinnedSecret _exponent;
    private readonly byte[] _publicKey;

    private FiniteFieldDiffieHellman(FiniteFieldDhGroup group, PinnedSecret exponent, int bits)
    {
        Group = group;
        PrivateExponentBits = bits;
        _exponent = exponent;
        _publicKey = new byte[group.Size];
        if (!Power(group, group.GeneratorLimbs, exponent.ReadOnlySpan, _publicKey))
        {
            exponent.Dispose();
            throw new FiniteFieldDhGroupException("The Diffie-Hellman generator gives a degenerate public value: the group is not a safe-prime group.");
        }
    }

    /// <summary>The group of this key pair.</summary>
    public FiniteFieldDhGroup Group { get; }

    /// <summary>The length of the private exponent in bits.</summary>
    public int PrivateExponentBits { get; }

    /// <summary>Generates a key pair with a random private exponent of <see cref="DefaultPrivateExponentBits"/> bits.</summary>
    /// <param name="group">The group.</param>
    public static FiniteFieldDiffieHellman Generate(FiniteFieldDhGroup group) => Generate(group, DefaultPrivateExponentBits);

    /// <summary>Generates a key pair with a random private exponent of at most <paramref name="privateExponentBits"/> bits.</summary>
    /// <param name="group">The group.</param>
    /// <param name="privateExponentBits">
    /// From <see cref="FiniteFieldDhGroup.MinPrivateExponentBits"/> to <see cref="FiniteFieldDhGroup.MaxPrivateExponentBits"/>. The
    /// time taken grows in proportion. SSH asks for at least twice the length of the longest key derived from the exchange (RFC 4419
    /// section 6.2): 1024 for a cipher with a 512-bit key.
    /// </param>
    /// <exception cref="ArgumentOutOfRangeException">The exponent length is outside the group's range.</exception>
    /// <exception cref="FiniteFieldDhGroupException">The generator of a caller-supplied group gives a degenerate public value.</exception>
    public static FiniteFieldDiffieHellman Generate(FiniteFieldDhGroup group, int privateExponentBits)
    {
        ArgumentNullException.ThrowIfNull(group);
        ArgumentOutOfRangeException.ThrowIfLessThan(privateExponentBits, group.MinPrivateExponentBits);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(privateExponentBits, group.MaxPrivateExponentBits);

        var exponent = new PinnedSecret((privateExponentBits + 7) / 8);
        Span<byte> x = exponent.Span;
        int high;
        do
        {
            RandomNumberGenerator.Fill(x);
            x[0] &= (byte)(0xFF >> ((8 * x.Length) - privateExponentBits));
            high = 0;
            foreach (byte b in x[..^1])
            {
                high |= b;
            }
        }
        while (high == 0 && x[^1] < 2); // x is at least 2; a redraw all but never happens

        return new FiniteFieldDiffieHellman(group, exponent, privateExponentBits);
    }

    /// <summary>A key pair from a given exponent, for tests that need a known private value.</summary>
    internal static FiniteFieldDiffieHellman FromPrivateExponent(FiniteFieldDhGroup group, ReadOnlySpan<byte> exponent) =>
        new(group, new PinnedSecret(exponent), 8 * exponent.Length);

    /// <summary>The public value g^x mod p, big-endian, <see cref="FiniteFieldDhGroup.Size"/> bytes, as a new array.</summary>
    public byte[] ExportPublicKey() => (byte[])_publicKey.Clone();

    /// <summary>Computes the shared secret y^x mod p from the peer's public value y.</summary>
    /// <param name="peerPublicKey">The peer's value, big-endian. Leading zero bytes are ignored, so any encoded length is accepted.</param>
    /// <param name="sharedSecret">Receives exactly <see cref="FiniteFieldDhGroup.Size"/> bytes. Zeroed if the call throws.</param>
    /// <exception cref="ArgumentException"><paramref name="sharedSecret"/> has the wrong length.</exception>
    /// <exception cref="FiniteFieldDhPublicKeyException">The peer's value is outside [2, p-2], or gives a degenerate secret.</exception>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public void DeriveSharedSecret(ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
    {
        if (sharedSecret.Length != Group.Size)
        {
            throw new ArgumentException($"The shared secret is {Group.Size} bytes.", nameof(sharedSecret));
        }

        ReadOnlySpan<byte> exponent = _exponent.ReadOnlySpan;
        ReadOnlySpan<byte> y = peerPublicKey.TrimStart((byte)0);
        bool inRange = y.Length <= Group.Size;
        if (inRange)
        {
            var value = new BigInteger(y, isUnsigned: true, isBigEndian: true);
            inRange = value >= 2 && value <= Group.PrimeMinusTwo;
        }

        if (!inRange)
        {
            sharedSecret.Clear();
            throw new FiniteFieldDhPublicKeyException("The peer's Diffie-Hellman public value is not in [2, p-2].");
        }

        ulong[] limbs = FiniteFieldDhGroup.ToLimbs(y, Group.Field.Limbs);
        if (!Power(Group, limbs, exponent, sharedSecret))
        {
            sharedSecret.Clear();
            throw new FiniteFieldDhPublicKeyException("The peer's Diffie-Hellman public value gives a degenerate shared secret.");
        }
    }

    /// <summary>Zeroes the private exponent. Safe to call more than once.</summary>
    public void Dispose() => _exponent.Dispose();

    // Writes value^exponent mod p and says whether it is none of 0, 1 and p-1. The result may be secret: it is compared under masks.
    internal static bool Power(FiniteFieldDhGroup group, ReadOnlySpan<ulong> value, ReadOnlySpan<byte> exponent, Span<byte> destination)
    {
        int n = group.Field.Limbs;
        ulong[] result = GC.AllocateArray<ulong>(n, pinned: true);
        try
        {
            SecretMod.ModPow(group.Field, value, group.RSquared, exponent, result);
            for (int i = 0; i < destination.Length; i++)
            {
                destination[destination.Length - 1 - i] = (byte)(result[i / 8] >> (8 * (i % 8)));
            }

            ReadOnlySpan<ulong> p = group.Field.Modulus;
            ulong notZeroOrOne = result[0] >> 1;
            ulong notMinusOne = result[0] ^ (p[0] - 1); // p is odd, so p-1 differs from p in the lowest limb only
            for (int i = 1; i < n; i++)
            {
                notZeroOrOne |= result[i];
                notMinusOne |= result[i] ^ p[i];
            }

            return (notZeroOrOne != 0) & (notMinusOne != 0);
        }
        finally
        {
            Wipe.Array(result);
        }
    }
}
