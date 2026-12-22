using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The sntrup761 key-encapsulation mechanism: Streamlined NTRU Prime with p = 761, q = 4591, w = 286, as submitted to round 3 of the
/// NIST post-quantum project. It is the lattice half of the SSH key exchange <c>sntrup761x25519-sha512</c>. Span one-shots;
/// <see cref="Sntrup761DecapsulationKey"/> and <see cref="Sntrup761EncapsulationKey"/> hold keys.
/// </summary>
/// <remarks>
/// <para>Sizes: the public (encapsulation) key is 1158 bytes, the secret (decapsulation) key 1763, the ciphertext 1039, the shared
/// secret 32. The encodings are those of the submission. There is no seed form of the secret key.</para>
/// <para>Decapsulation never fails on a well-sized ciphertext: a forged one yields a pseudo-random secret derived from the key and the
/// ciphertext (implicit rejection). The private-key paths have no secret-dependent branch or index and use no division by a variable
/// value; see the timing notes in the documentation.</para>
/// <para>sntrup761 is not a NIST standard. Where a standard is required, use ML-KEM (<see cref="MlKemFips203"/>).</para>
/// </remarks>
public static class Sntrup761
{
    /// <summary>The size of the encoded public key in bytes.</summary>
    public const int PublicKeySize = Sntrup761Core.PublicKeyBytes;

    /// <summary>The size of the encoded secret key in bytes.</summary>
    public const int SecretKeySize = Sntrup761Core.SecretKeyBytes;

    /// <summary>The size of the ciphertext in bytes.</summary>
    public const int CiphertextSize = Sntrup761Core.CiphertextBytes;

    /// <summary>The size of the shared secret in bytes.</summary>
    public const int SharedSecretSize = Sntrup761Core.SharedSecretBytes;

    /// <summary>Generates a key pair from the platform's random number generator.</summary>
    /// <param name="publicKey">Receives the public key, <see cref="PublicKeySize"/> bytes.</param>
    /// <param name="secretKey">Receives the secret key, <see cref="SecretKeySize"/> bytes. The caller zeroes it after use.</param>
    /// <returns>False if a destination has the wrong size; nothing is written then.</returns>
    public static bool TryGenerateKeyPair(Span<byte> publicKey, Span<byte> secretKey)
    {
        if (publicKey.Length != PublicKeySize || secretKey.Length != SecretKeySize)
        {
            return false;
        }

        Sntrup761Core.GenerateKeyPair(publicKey, secretKey);
        return true;
    }

    /// <summary>Encapsulates a fresh shared secret to a public key. Allocates nothing.</summary>
    /// <param name="publicKey">The public key. Every string of <see cref="PublicKeySize"/> bytes decodes to some key.</param>
    /// <param name="ciphertext">Receives the ciphertext, <see cref="CiphertextSize"/> bytes.</param>
    /// <param name="sharedSecret">Receives the shared secret, <see cref="SharedSecretSize"/> bytes.</param>
    /// <returns>False if the key or a destination has the wrong size.</returns>
    public static bool TryEncapsulate(ReadOnlySpan<byte> publicKey, Span<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (publicKey.Length != PublicKeySize || ciphertext.Length != CiphertextSize || sharedSecret.Length != SharedSecretSize)
        {
            return false;
        }

        Sntrup761Core.Encapsulate(publicKey, ciphertext, sharedSecret);
        return true;
    }

    /// <summary>
    /// Decapsulates with an encoded secret key, after the checks of <see cref="CheckSecretKey"/>. A ciphertext that was not produced for
    /// the key gives a pseudo-random secret, not an error. Allocates nothing.
    /// </summary>
    /// <returns>False if the key fails the checks, or the ciphertext or destination has the wrong size.</returns>
    public static bool TryDecapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (ciphertext.Length != CiphertextSize || sharedSecret.Length != SharedSecretSize || !CheckSecretKey(secretKey))
        {
            return false;
        }

        Sntrup761Core.Decapsulate(secretKey, ciphertext, sharedSecret);
        return true;
    }

    /// <summary>
    /// Whether the bytes are a well-formed secret key: the right length, valid small-element encodings, and a stored hash that matches
    /// the stored public key. It does not prove that the private and public halves belong together.
    /// </summary>
    public static bool CheckSecretKey(ReadOnlySpan<byte> secretKey) => Sntrup761Core.CheckSecretKey(secretKey);
}

/// <summary>A sntrup761 public (encapsulation) key. Immutable.</summary>
public sealed class Sntrup761EncapsulationKey
{
    private readonly byte[] _bytes;

    private Sntrup761EncapsulationKey(byte[] bytes) => _bytes = bytes;

    /// <summary>The size of the encoded key in bytes.</summary>
    public int Size => _bytes.Length;

    /// <summary>Wraps an encoded public key.</summary>
    /// <exception cref="ArgumentException">The key is not <see cref="Sntrup761.PublicKeySize"/> bytes.</exception>
    public static Sntrup761EncapsulationKey FromBytes(ReadOnlySpan<byte> publicKey) =>
        TryFromBytes(publicKey, out Sntrup761EncapsulationKey? key)
            ? key!
            : throw new ArgumentException("A sntrup761 public key is 1158 bytes.", nameof(publicKey));

    /// <summary>Wraps an encoded public key; false if it has the wrong length.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> publicKey, out Sntrup761EncapsulationKey? key)
    {
        key = publicKey.Length == Sntrup761.PublicKeySize ? new Sntrup761EncapsulationKey(publicKey.ToArray()) : null;
        return key is not null;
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

    /// <summary>Encapsulates a fresh shared secret; see <see cref="Sntrup761.TryEncapsulate"/>.</summary>
    /// <returns>False if a destination has the wrong size.</returns>
    public bool TryEncapsulate(Span<byte> ciphertext, Span<byte> sharedSecret) => Sntrup761.TryEncapsulate(_bytes, ciphertext, sharedSecret);
}

/// <summary>
/// A sntrup761 secret (decapsulation) key. The encoded key sits in pinned memory that is zeroed on <see cref="Dispose"/>; a
/// garbage-collected runtime cannot promise that no other copy ever existed.
/// </summary>
public sealed class Sntrup761DecapsulationKey : IDisposable
{
    private readonly PinnedSecret _secret;

    private Sntrup761DecapsulationKey(PinnedSecret secret)
    {
        _secret = secret;
        EncapsulationKey = Sntrup761EncapsulationKey.FromBytes(secret.ReadOnlySpan.Slice(Sntrup761Core.PublicKeyOffset, Sntrup761.PublicKeySize));
    }

    /// <summary>The matching public key, as stored in the secret key.</summary>
    public Sntrup761EncapsulationKey EncapsulationKey { get; }

    /// <summary>Generates a key from the platform's random number generator.</summary>
    public static Sntrup761DecapsulationKey Generate()
    {
        Span<byte> publicKey = stackalloc byte[Sntrup761.PublicKeySize]; // fixed size
        Span<byte> secretKey = stackalloc byte[Sntrup761.SecretKeySize]; // fixed size
        try
        {
            Sntrup761Core.GenerateKeyPair(publicKey, secretKey);
            return new Sntrup761DecapsulationKey(new PinnedSecret(secretKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretKey);
        }
    }

    /// <summary>Imports an encoded secret key after the checks of <see cref="Sntrup761.CheckSecretKey"/>.</summary>
    /// <exception cref="ArgumentException">The checks fail.</exception>
    public static Sntrup761DecapsulationKey FromBytes(ReadOnlySpan<byte> secretKey) =>
        TryFromBytes(secretKey, out Sntrup761DecapsulationKey? key)
            ? key!
            : throw new ArgumentException("Not a valid sntrup761 secret key.", nameof(secretKey));

    /// <summary>Imports an encoded secret key; false if it fails the checks of <see cref="Sntrup761.CheckSecretKey"/>.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> secretKey, out Sntrup761DecapsulationKey? key)
    {
        key = Sntrup761.CheckSecretKey(secretKey) ? new Sntrup761DecapsulationKey(new PinnedSecret(secretKey)) : null;
        return key is not null;
    }

    /// <summary>Copies the encoded secret key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is shorter than <see cref="Sntrup761.SecretKeySize"/>.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void Export(Span<byte> destination)
    {
        if (destination.Length < Sntrup761.SecretKeySize)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _secret.ReadOnlySpan.CopyTo(destination);
    }

    /// <summary>Decapsulates; see <see cref="Sntrup761.TryDecapsulate"/>.</summary>
    /// <returns>False if the ciphertext or destination has the wrong size.</returns>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        if (ciphertext.Length != Sntrup761.CiphertextSize || sharedSecret.Length != Sntrup761.SharedSecretSize)
        {
            return false;
        }

        // The key was checked when it was created.
        Sntrup761Core.Decapsulate(_secret.ReadOnlySpan, ciphertext, sharedSecret);
        return true;
    }

    /// <summary>Zeroes the key material.</summary>
    public void Dispose() => _secret.Dispose();
}
