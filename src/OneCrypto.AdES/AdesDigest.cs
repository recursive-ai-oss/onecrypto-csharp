using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.AdES;

/// <summary>
/// The digest of data under a hash named by a signature, manifest or time-stamp imprint. SHA-3 comes from the platform where it has
/// one and from the built-in sponge where it does not (macOS, older Windows), so a SHA-3 reference verifies the same everywhere.
/// </summary>
internal static class AdesDigest
{
    /// <summary>The digest of <paramref name="data"/>; any hash the platform can compute beyond the SHA-1, SHA-2 and SHA-3 families still goes to the platform.</summary>
    public static byte[] Hash(HashAlgorithmName hash, ReadOnlySpan<byte> data) =>
        PlatformHash.Digest(hash, data) ?? AdesDigest.Hash(hash, data);
}
