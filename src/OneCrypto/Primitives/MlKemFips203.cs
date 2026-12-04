using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>The three ML-KEM parameter sets of FIPS 203 Table 2.</summary>
public enum MlKemSet
{
    /// <summary>ML-KEM-512 (security category 1).</summary>
    MlKem512 = 512,

    /// <summary>ML-KEM-768 (security category 3).</summary>
    MlKem768 = 768,

    /// <summary>ML-KEM-1024 (security category 5).</summary>
    MlKem1024 = 1024,
}

/// <summary>
/// ML-KEM (FIPS 203, August 2024): the module-lattice key-encapsulation mechanism, implemented here in managed code so that it
/// behaves the same on every platform. Span one-shots over the three parameter sets; <see cref="MlKemDecapsulationKey"/> and
/// <see cref="MlKemEncapsulationKey"/> hold keys.
/// </summary>
/// <remarks>
/// <para>Sizes: the encapsulation key is 800, 1184 or 1568 bytes, the expanded decapsulation key 1632, 2400 or 3168, the
/// ciphertext 768, 1088 or 1568, the shared secret 32 bytes. The canonical private key is the 64-byte seed d || z (FIPS 203 section 3.3
/// permits storing it and expanding on use); the expanded form is accepted too.</para>
/// <para>Decapsulation never fails on a well-sized ciphertext: a forged one yields a pseudo-random secret derived from the key and the
/// ciphertext (implicit rejection, section 6.3). Inputs are checked as sections 7.2 and 7.3 require. The private-key paths have no
/// secret-dependent branch or index and use no division by a variable value; see the timing notes in the documentation.</para>
/// <para>This type does not call the platform's ML-KEM, so it is not a validated module.</para>
/// </remarks>
public static class MlKemFips203
{
    /// <summary>The size of the seed d || z in bytes.</summary>
    public const int SeedSize = 64;

    /// <summary>The size of the shared secret in bytes.</summary>
    public const int SharedSecretSize = 32;

    /// <summary>The size of the message m of the derandomised encapsulation in bytes.</summary>
    public const int MessageSize = 32;

    /// <summary>The encapsulation key size for a set (800, 1184 or 1568).</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static int EncapsulationKeySize(MlKemSet set) => Get(set).EncapsulationKeySize;

    /// <summary>The expanded decapsulation key size for a set (1632, 2400 or 3168).</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static int DecapsulationKeySize(MlKemSet set) => Get(set).DecapsulationKeySize;

    /// <summary>The ciphertext size for a set (768, 1088 or 1568).</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static int CiphertextSize(MlKemSet set) => Get(set).CiphertextSize;

    /// <summary>
    /// ML-KEM.KeyGen_internal (section 6.1): derives the key pair from the 64-byte seed d || z.
    /// </summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="seed">The seed, 64 bytes.</param>
    /// <param name="encapsulationKey">Receives the encapsulation key.</param>
    /// <param name="decapsulationKey">Receives the expanded decapsulation key.</param>
    /// <returns>False if the seed is not 64 bytes or a destination has the wrong size; nothing is written then.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static bool TryDeriveKeyPair(MlKemSet set, ReadOnlySpan<byte> seed, Span<byte> encapsulationKey, Span<byte> decapsulationKey)
    {
        MlKemCore.Params p = Get(set);
        if (seed.Length != SeedSize || encapsulationKey.Length != p.EncapsulationKeySize || decapsulationKey.Length != p.DecapsulationKeySize)
        {
            return false;
        }

        MlKemCore.KeyGen(p, seed[..32], seed[32..], encapsulationKey, decapsulationKey);
        return true;
    }

    /// <summary>Generates a key pair from fresh random bytes and returns the seed that reproduces it in <paramref name="seed"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    /// <returns>False if a destination has the wrong size.</returns>
    public static bool TryGenerateKeyPair(MlKemSet set, Span<byte> seed, Span<byte> encapsulationKey, Span<byte> decapsulationKey)
    {
        if (seed.Length != SeedSize)
        {
            return false;
        }

        RandomNumberGenerator.Fill(seed);
        return TryDeriveKeyPair(set, seed, encapsulationKey, decapsulationKey);
    }

    /// <summary>
    /// ML-KEM.Encaps (section 7.2) with a fresh random message. The parameter set is taken from the key's length.
    /// </summary>
    /// <param name="encapsulationKey">The encapsulation key; the modulus check of section 7.2 is applied.</param>
    /// <param name="ciphertext">Receives the ciphertext.</param>
    /// <param name="sharedSecret">Receives the 32-byte shared secret.</param>
    /// <returns>False if the key has an unknown length or fails the modulus check, or a destination has the wrong size.</returns>
    public static bool TryEncapsulate(ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        Span<byte> m = stackalloc byte[MessageSize]; // fixed small buffer
        RandomNumberGenerator.Fill(m);
        bool ok = TryEncapsulateDerandomized(encapsulationKey, m, ciphertext, sharedSecret);
        CryptographicOperations.ZeroMemory(m);
        return ok;
    }

    /// <summary>
    /// ML-KEM.Encaps_internal (section 6.2) with the message m supplied by the caller. For known-answer tests; with a predictable
    /// message the shared secret is predictable too, so real use goes through <see cref="TryEncapsulate"/>.
    /// </summary>
    /// <returns>False if the key has an unknown length or fails the modulus check, m is not 32 bytes, or a destination has the wrong size.</returns>
    public static bool TryEncapsulateDerandomized(ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> message, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (!TryFromEncapsulationKeyLength(encapsulationKey.Length, out MlKemCore.Params p) || message.Length != MessageSize ||
            ciphertext.Length != p.CiphertextSize || sharedSecret.Length != SharedSecretSize || !MlKemCore.CheckEncapsulationKey(p, encapsulationKey))
        {
            return false;
        }

        MlKemCore.Encaps(p, encapsulationKey, message, ciphertext, sharedSecret);
        return true;
    }

    /// <summary>
    /// ML-KEM.Decaps (section 7.3) with the expanded decapsulation key. The parameter set is taken from the key's length; the hash
    /// check of section 7.3 is applied. A ciphertext that was not produced for the key gives a pseudo-random secret, not an error.
    /// </summary>
    /// <returns>False if the key has an unknown length or fails the checks, or the ciphertext or destination has the wrong size.</returns>
    public static bool TryDecapsulate(ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (!TryFromDecapsulationKeyLength(decapsulationKey.Length, out MlKemCore.Params p) || ciphertext.Length != p.CiphertextSize ||
            sharedSecret.Length != SharedSecretSize || !MlKemCore.CheckDecapsulationKey(p, decapsulationKey))
        {
            return false;
        }

        MlKemCore.Decaps(p, decapsulationKey, ciphertext, sharedSecret);
        return true;
    }

    /// <summary>The input check of section 7.2: right length for the set, and every coefficient reduced modulo q.</summary>
    public static bool CheckEncapsulationKey(MlKemSet set, ReadOnlySpan<byte> encapsulationKey) =>
        MlKemCore.CheckEncapsulationKey(Get(set), encapsulationKey);

    /// <summary>The input check of section 7.3: right length for the set, and H(ek) equal to the stored hash.</summary>
    public static bool CheckDecapsulationKey(MlKemSet set, ReadOnlySpan<byte> decapsulationKey) =>
        MlKemCore.CheckDecapsulationKey(Get(set), decapsulationKey);

    internal static MlKemCore.Params Get(MlKemSet set)
    {
        if (!MlKemCore.TryGetParams(set, out MlKemCore.Params p))
        {
            throw new ArgumentOutOfRangeException(nameof(set));
        }

        return p;
    }

    internal static bool TryFromEncapsulationKeyLength(int length, out MlKemCore.Params p)
    {
        p = length switch
        {
            800 => MlKemCore.P512,
            1184 => MlKemCore.P768,
            1568 => MlKemCore.P1024,
            _ => default,
        };
        return p.K != 0;
    }

    internal static bool TryFromDecapsulationKeyLength(int length, out MlKemCore.Params p)
    {
        p = length switch
        {
            1632 => MlKemCore.P512,
            2400 => MlKemCore.P768,
            3168 => MlKemCore.P1024,
            _ => default,
        };
        return p.K != 0;
    }
}

/// <summary>An ML-KEM encapsulation key. Immutable; checked once when created.</summary>
public sealed class MlKemEncapsulationKey
{
    private readonly byte[] _bytes;

    private MlKemEncapsulationKey(MlKemSet set, byte[] bytes)
    {
        Set = set;
        _bytes = bytes;
    }

    /// <summary>The parameter set.</summary>
    public MlKemSet Set { get; }

    /// <summary>The size of the encoded key in bytes.</summary>
    public int Size => _bytes.Length;

    /// <summary>Wraps an encoded key after the checks of FIPS 203 section 7.2.</summary>
    /// <exception cref="ArgumentException">The length is not that of the set, or a coefficient is not reduced modulo q.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static MlKemEncapsulationKey FromBytes(MlKemSet set, ReadOnlySpan<byte> encapsulationKey) =>
        TryFromBytes(set, encapsulationKey, out MlKemEncapsulationKey? key)
            ? key!
            : throw new ArgumentException("Not a valid ML-KEM encapsulation key for this parameter set.", nameof(encapsulationKey));

    /// <summary>Wraps an encoded key after the checks of FIPS 203 section 7.2; false if they fail.</summary>
    public static bool TryFromBytes(MlKemSet set, ReadOnlySpan<byte> encapsulationKey, out MlKemEncapsulationKey? key)
    {
        key = null;
        if (!MlKemFips203.CheckEncapsulationKey(set, encapsulationKey))
        {
            return false;
        }

        key = new MlKemEncapsulationKey(set, encapsulationKey.ToArray());
        return true;
    }

    /// <summary>Copies the encoded key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is shorter than <see cref="Size"/>.</exception>
    public void Export(Span<byte> destination)
    {
        if (destination.Length < _bytes.Length)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _bytes.CopyTo(destination);
    }

    /// <summary>The encoded key as a new array.</summary>
    public byte[] ToArray() => (byte[])_bytes.Clone();

    /// <summary>Encapsulates a fresh shared secret; see <see cref="MlKemFips203.TryEncapsulate"/>.</summary>
    /// <returns>False if a destination has the wrong size.</returns>
    public bool TryEncapsulate(Span<byte> ciphertext, Span<byte> sharedSecret) =>
        MlKemFips203.TryEncapsulate(_bytes, ciphertext, sharedSecret);

    /// <summary>Encapsulates with the given message; see <see cref="MlKemFips203.TryEncapsulateDerandomized"/>.</summary>
    public bool TryEncapsulateDerandomized(ReadOnlySpan<byte> message, Span<byte> ciphertext, Span<byte> sharedSecret) =>
        MlKemFips203.TryEncapsulateDerandomized(_bytes, message, ciphertext, sharedSecret);
}

/// <summary>
/// An ML-KEM decapsulation key. The seed (when the key came from one) and the expanded key sit in pinned memory that is zeroed on
/// <see cref="Dispose"/>; a garbage-collected runtime cannot promise that no other copy ever existed.
/// </summary>
public sealed class MlKemDecapsulationKey : IDisposable
{
    private readonly PinnedSecret _expanded;
    private readonly PinnedSecret? _seed;
    private readonly MlKemEncapsulationKey _encapsulationKey;

    private MlKemDecapsulationKey(MlKemSet set, PinnedSecret expanded, PinnedSecret? seed, MlKemEncapsulationKey encapsulationKey)
    {
        Set = set;
        _expanded = expanded;
        _seed = seed;
        _encapsulationKey = encapsulationKey;
    }

    /// <summary>The parameter set.</summary>
    public MlKemSet Set { get; }

    /// <summary>The matching encapsulation key.</summary>
    public MlKemEncapsulationKey EncapsulationKey => _encapsulationKey;

    /// <summary>Whether the 64-byte seed is known (false for a key imported in expanded form).</summary>
    public bool HasSeed => _seed is not null;

    /// <summary>Generates a key from the platform's random number generator.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static MlKemDecapsulationKey Generate(MlKemSet set)
    {
        Span<byte> seed = stackalloc byte[MlKemFips203.SeedSize]; // fixed small buffer
        RandomNumberGenerator.Fill(seed);
        try
        {
            return FromSeed(set, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Creates a key from its 64-byte seed d || z (the canonical private key).</summary>
    /// <exception cref="ArgumentException">The seed is not 64 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static MlKemDecapsulationKey FromSeed(MlKemSet set, ReadOnlySpan<byte> seed)
    {
        MlKemCore.Params p = MlKemFips203.Get(set);
        if (seed.Length != MlKemFips203.SeedSize)
        {
            throw new ArgumentException("An ML-KEM seed is 64 bytes.", nameof(seed));
        }

        var expanded = new PinnedSecret(p.DecapsulationKeySize);
        byte[] ek = new byte[p.EncapsulationKeySize];
        MlKemCore.KeyGen(p, seed[..32], seed[32..], ek, expanded.Span);
        return new MlKemDecapsulationKey(set, expanded, new PinnedSecret(seed), MlKemEncapsulationKey.FromBytes(set, ek));
    }

    /// <summary>
    /// Imports an expanded decapsulation key after the checks of FIPS 203 section 7.3 (length and hash), and refuses one whose embedded
    /// encapsulation key fails the modulus check, since such a key could not be used to encapsulate.
    /// </summary>
    /// <exception cref="ArgumentException">The key is not a well-formed expanded key for the set.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static MlKemDecapsulationKey FromExpanded(MlKemSet set, ReadOnlySpan<byte> decapsulationKey)
    {
        MlKemCore.Params p = MlKemFips203.Get(set);
        if (!MlKemCore.CheckDecapsulationKey(p, decapsulationKey))
        {
            throw new ArgumentException("Not a valid expanded ML-KEM decapsulation key for this parameter set.", nameof(decapsulationKey));
        }

        var expanded = new PinnedSecret(decapsulationKey);
        ReadOnlySpan<byte> ek = decapsulationKey.Slice(p.K * MlKemCore.PolyBytes, p.EncapsulationKeySize);
        return new MlKemDecapsulationKey(set, expanded, null, MlKemEncapsulationKey.FromBytes(set, ek));
    }

    /// <summary>Copies the 64-byte seed into <paramref name="destination"/>.</summary>
    /// <exception cref="InvalidOperationException">The key was imported in expanded form and has no seed.</exception>
    /// <exception cref="ArgumentException">The destination is shorter than 64 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void ExportSeed(Span<byte> destination)
    {
        if (_seed is null)
        {
            throw new InvalidOperationException("The key has no seed.");
        }

        if (destination.Length < MlKemFips203.SeedSize)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _seed.ReadOnlySpan.CopyTo(destination);
    }

    /// <summary>Copies the expanded decapsulation key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is shorter than the expanded key.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void ExportExpanded(Span<byte> destination)
    {
        if (destination.Length < _expanded.Length)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _expanded.ReadOnlySpan.CopyTo(destination);
    }

    /// <summary>Decapsulates; see <see cref="MlKemFips203.TryDecapsulate"/>.</summary>
    /// <returns>False if the ciphertext or destination has the wrong size.</returns>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        MlKemCore.Params p = MlKemFips203.Get(Set);
        if (ciphertext.Length != p.CiphertextSize || sharedSecret.Length != MlKemFips203.SharedSecretSize)
        {
            return false;
        }

        // The key was checked when it was created, so the per-call hash check is not repeated.
        MlKemCore.Decaps(p, _expanded.ReadOnlySpan, ciphertext, sharedSecret);
        return true;
    }

    /// <summary>Zeroes the key material.</summary>
    public void Dispose()
    {
        _expanded.Dispose();
        _seed?.Dispose();
    }
}
