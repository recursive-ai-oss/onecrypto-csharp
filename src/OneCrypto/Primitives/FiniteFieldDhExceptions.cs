using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// Thrown when a finite-field Diffie-Hellman group is refused: the modulus is outside the size limits or cannot be a safe prime, or
/// the generator is out of range. A modulus over the size limit is refused before any arithmetic is done with it.
/// </summary>
public sealed class FiniteFieldDhGroupException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    public FiniteFieldDhGroupException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Thrown when a peer's finite-field Diffie-Hellman public value is refused: it is outside [2, p-2], or it leads to a shared secret
/// of 0, 1 or p-1, which a safe-prime group never produces. The key exchange must be abandoned.
/// </summary>
public sealed class FiniteFieldDhPublicKeyException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    public FiniteFieldDhPublicKeyException(string message)
        : base(message)
    {
    }
}
