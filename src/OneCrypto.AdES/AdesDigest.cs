using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES;

/// <summary>
/// The digest of data under a hash named by a signature, manifest or time-stamp imprint. SHA-3 comes from the platform where it has
/// one and from the built-in sponge where it does not (macOS, older Windows), so a SHA-3 reference verifies the same everywhere. SHAKE256
/// is the 512-bit form Ed448 signatures use (RFC 8419 §3.1).
/// </summary>
internal static class AdesDigest
{
    /// <summary>The digest of <paramref name="data"/>; any hash the platform can compute beyond the SHA-1, SHA-2, SHA-3 and SHAKE256 families still goes to the platform.</summary>
    public static byte[] Hash(HashAlgorithmName hash, ReadOnlySpan<byte> data) =>
        PlatformHash.Digest(hash, data)
        ?? (hash == DigestNames.Shake256 && CmsDigest.TryHash(DigestNames.GetOid(hash), data, out byte[] shake) ? shake : CryptographicOperations.HashData(hash, data));

    /// <summary>A digest to feed a stream through for each of the algorithms that can be computed; one that cannot is left out.</summary>
    public static Dictionary<HashAlgorithmName, CmsDigest> Incremental(IEnumerable<HashAlgorithmName> algorithms)
    {
        var digests = new Dictionary<HashAlgorithmName, CmsDigest>();
        foreach (HashAlgorithmName a in algorithms)
        {
            if (!digests.ContainsKey(a) && DigestNames.TryGetOid(a, out string? oid) && CmsDigest.TryCreateAnywhere(oid!, out CmsDigest? d))
            {
                digests[a] = d!;
            }
        }

        return digests;
    }
}
