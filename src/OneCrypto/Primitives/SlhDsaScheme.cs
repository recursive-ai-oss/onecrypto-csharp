using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Fallback;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>The twelve SLH-DSA parameter sets of FIPS 205 (section 11, Table 2).</summary>
/// <remarks>
/// "s" sets give the smallest signatures and the slowest signing; "f" sets sign faster with larger signatures. The number is the
/// security category's strength in bits (128, 192, 256). SHA2 sets use SHA-256 and SHA-512 (section 11), SHAKE sets use SHAKE256
/// (section 10). The type says "variant" rather than "parameter set" so it does not clash with the parameter-set types of other
/// libraries SLH-DSA APIs when both namespaces are imported.
/// </remarks>
public enum SlhDsaVariant
{
    /// <summary>SLH-DSA-SHA2-128s.</summary>
    Sha2128s = 0,

    /// <summary>SLH-DSA-SHA2-128f.</summary>
    Sha2128f = 1,

    /// <summary>SLH-DSA-SHA2-192s.</summary>
    Sha2192s = 2,

    /// <summary>SLH-DSA-SHA2-192f.</summary>
    Sha2192f = 3,

    /// <summary>SLH-DSA-SHA2-256s.</summary>
    Sha2256s = 4,

    /// <summary>SLH-DSA-SHA2-256f.</summary>
    Sha2256f = 5,

    /// <summary>SLH-DSA-SHAKE-128s.</summary>
    Shake128s = 6,

    /// <summary>SLH-DSA-SHAKE-128f.</summary>
    Shake128f = 7,

    /// <summary>SLH-DSA-SHAKE-192s.</summary>
    Shake192s = 8,

    /// <summary>SLH-DSA-SHAKE-192f.</summary>
    Shake192f = 9,

    /// <summary>SLH-DSA-SHAKE-256s.</summary>
    Shake256s = 10,

    /// <summary>SLH-DSA-SHAKE-256f.</summary>
    Shake256f = 11,
}

/// <summary>The pre-hash functions HashSLH-DSA accepts (FIPS 205 section 10.2.2), each identified by its NIST hash OID.</summary>
public enum SlhDsaPreHash
{
    /// <summary>SHA-256 (32-byte digest), OID 2.16.840.1.101.3.4.2.1.</summary>
    Sha256 = 1,

    /// <summary>SHA-384 (48 bytes), OID …2.2.</summary>
    Sha384 = 2,

    /// <summary>SHA-512 (64 bytes), OID …2.3.</summary>
    Sha512 = 3,

    /// <summary>SHA-224 (28 bytes), OID …2.4. Only through the digest form; see <see cref="SlhDsaScheme.TrySignHash"/>.</summary>
    Sha224 = 4,

    /// <summary>SHA-512/224 (28 bytes), OID …2.5. Only through the digest form.</summary>
    Sha512T224 = 5,

    /// <summary>SHA-512/256 (32 bytes), OID …2.6. Only through the digest form.</summary>
    Sha512T256 = 6,

    /// <summary>SHA3-224 (28 bytes), OID …2.7.</summary>
    Sha3224 = 7,

    /// <summary>SHA3-256 (32 bytes), OID …2.8.</summary>
    Sha3256 = 8,

    /// <summary>SHA3-384 (48 bytes), OID …2.9.</summary>
    Sha3384 = 9,

    /// <summary>SHA3-512 (64 bytes), OID …2.10.</summary>
    Sha3512 = 10,

    /// <summary>SHAKE128 with a 256-bit output (32 bytes), OID …2.11.</summary>
    Shake128 = 11,

    /// <summary>SHAKE256 with a 512-bit output (64 bytes), OID …2.12.</summary>
    Shake256 = 12,
}

/// <summary>
/// SLH-DSA (FIPS 205), the stateless hash-based signature scheme, in OneCrypto's own implementation: the same code and the same
/// results on every platform. Span one-shots over raw key bytes; <see cref="SlhDsaPrivateKey"/> and
/// <see cref="SlhDsaPublicKey"/> wrap them.
/// </summary>
/// <remarks>
/// <para>Key forms: the private key is SK.seed || SK.prf || PK.seed || PK.root (4n bytes, FIPS 205 Table 2's private key); key
/// generation takes the three seeds SK.seed || SK.prf || PK.seed (3n bytes) and computes PK.root; the public key is
/// PK.seed || PK.root (2n bytes).</para>
/// <para>Signing is hedged by default (fresh randomness from <see cref="RandomNumberGenerator"/> in every signature, section
/// 10.2.1); <c>deterministic</c> uses PK.seed in its place, as the standard allows. Signatures of both kinds verify the same.
/// The context string (up to 255 bytes) is bound into the signed message (section 10.2); the pre-hash forms (HashSLH-DSA)
/// sign a digest together with the hash's OID, so a pure signature never verifies as a pre-hash one or the other way round.</para>
/// <para><b>Timing.</b> No branch, loop bound or array index depends on SK.seed or SK.prf: they only ever enter hash inputs, and
/// the sequence of hash calls depends on the public message digest. The hash functions are the platform's SHA-2 and OneCrypto's
/// own Keccak. Verification works on public data only. The claim and its measurements are in the conformance notes.</para>
/// <para>Signing the "s" sets takes a few hundred milliseconds to a few seconds, the "f" sets tens of milliseconds; verification
/// is fast for all. Sizes: see <see cref="GetSignatureSize"/>.</para>
/// </remarks>
public static class SlhDsaScheme
{
    /// <summary>The longest context string FIPS 205 allows, in bytes (section 10.2).</summary>
    public const int MaxContextSize = 255;

    /// <summary>The standard name of a parameter set, such as <c>SLH-DSA-SHA2-128s</c>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static string GetName(SlhDsaVariant set) => SlhParams.Get(set).Name;

    /// <summary>The public key size 2n in bytes: 32, 48 or 64.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static int GetPublicKeySize(SlhDsaVariant set) => SlhParams.Get(set).PublicKeySize;

    /// <summary>The private key size 4n in bytes: 64, 96 or 128.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static int GetPrivateKeySize(SlhDsaVariant set) => SlhParams.Get(set).PrivateKeySize;

    /// <summary>The size 3n in bytes of the seeds key generation takes: 48, 72 or 96.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static int GetSeedSize(SlhDsaVariant set) => SlhParams.Get(set).SeedSize;

    /// <summary>The signature size in bytes (7,856 for SHA2-128s up to 49,856 for 256f).</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static int GetSignatureSize(SlhDsaVariant set) => SlhParams.Get(set).SignatureSize;

    /// <summary>The digest size in bytes of a pre-hash function.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the pre-hash functions.</exception>
    public static int GetPreHashSize(SlhDsaPreHash hash) => hash switch
    {
        SlhDsaPreHash.Sha256 or SlhDsaPreHash.Sha512T256 or SlhDsaPreHash.Sha3256 or SlhDsaPreHash.Shake128 => 32,
        SlhDsaPreHash.Sha384 or SlhDsaPreHash.Sha3384 => 48,
        SlhDsaPreHash.Sha512 or SlhDsaPreHash.Sha3512 or SlhDsaPreHash.Shake256 => 64,
        SlhDsaPreHash.Sha224 or SlhDsaPreHash.Sha512T224 or SlhDsaPreHash.Sha3224 => 28,
        _ => throw new ArgumentOutOfRangeException(nameof(hash), "Not an SLH-DSA pre-hash function."),
    };

    /// <summary>
    /// Key generation from the three seeds (FIPS 205 slh_keygen_internal): writes the public key PK.seed || PK.root.
    /// </summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="seed">SK.seed || SK.prf || PK.seed, 3n bytes.</param>
    /// <param name="publicKey">Receives the 2n-byte public key.</param>
    /// <exception cref="ArgumentException">A span has the wrong length.</exception>
    public static void DerivePublicKey(SlhDsaVariant set, ReadOnlySpan<byte> seed, Span<byte> publicKey)
    {
        SlhParams p = SlhParams.Get(set);
        CheckLength(seed, p.SeedSize, nameof(seed));
        CheckLength(publicKey, p.PublicKeySize, nameof(publicKey));
        int n = p.N;
        seed.Slice(2 * n, n).CopyTo(publicKey);
        SlhCore.KeyGen(p, seed[..n], seed.Slice(2 * n, n), publicKey.Slice(n, n));
    }

    /// <summary>Builds the 4n-byte private key from the 3n-byte seeds (computes PK.root).</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="seed">SK.seed || SK.prf || PK.seed.</param>
    /// <param name="privateKey">Receives the 4n-byte private key.</param>
    /// <exception cref="ArgumentException">A span has the wrong length.</exception>
    public static void ExpandPrivateKey(SlhDsaVariant set, ReadOnlySpan<byte> seed, Span<byte> privateKey)
    {
        SlhParams p = SlhParams.Get(set);
        CheckLength(seed, p.SeedSize, nameof(seed));
        CheckLength(privateKey, p.PrivateKeySize, nameof(privateKey));
        seed.CopyTo(privateKey);
        SlhCore.KeyGen(p, seed[..p.N], seed.Slice(2 * p.N, p.N), privateKey.Slice(3 * p.N, p.N));
    }

    /// <summary>Signs a message with pure SLH-DSA (FIPS 205 slh_sign, section 10.2.1).</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="privateKey">The 4n-byte private key.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string, at most 255 bytes; empty for none.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature size, or 0 if <paramref name="signature"/> is too short.</param>
    /// <param name="deterministic">True to use PK.seed instead of fresh randomness (section 10.2.1's deterministic variant).</param>
    /// <returns>False if the destination is shorter than <see cref="GetSignatureSize"/>.</returns>
    /// <exception cref="ArgumentException">The private key has the wrong length or the context is over 255 bytes.</exception>
    public static bool TrySign(SlhDsaVariant set, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature, out int bytesWritten, bool deterministic = false)
    {
        Span<byte> prefix = stackalloc byte[2 + MaxContextSize]; // fixed small buffer
        prefix = PurePrefix(context, prefix);
        return SignCore(set, privateKey, prefix, message, default, deterministic, signature, out bytesWritten);
    }

    /// <summary>Like <see cref="TrySign"/> with caller-supplied randomness instead of the random generator, for reproducible tests.</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="privateKey">The 4n-byte private key.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string, at most 255 bytes.</param>
    /// <param name="randomizer">n bytes of randomness (the "opt_rand" of FIPS 205).</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature size, or 0 if too short.</param>
    /// <returns>False if the destination is too short.</returns>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    public static bool TrySignWithRandomizer(SlhDsaVariant set, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomizer, Span<byte> signature, out int bytesWritten)
    {
        CheckLength(randomizer, SlhParams.Get(set).N, nameof(randomizer));
        Span<byte> prefix = stackalloc byte[2 + MaxContextSize]; // fixed small buffer
        prefix = PurePrefix(context, prefix);
        return SignCore(set, privateKey, prefix, message, randomizer, false, signature, out bytesWritten);
    }

    /// <summary>Signs a message with HashSLH-DSA (section 10.2.2), hashing it first with <paramref name="hash"/>.</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="privateKey">The 4n-byte private key.</param>
    /// <param name="message">The message to hash.</param>
    /// <param name="hash">One of SHA-256, SHA-384, SHA-512, SHA3-224/256/384/512, SHAKE128 or SHAKE256.</param>
    /// <param name="context">The context string, at most 255 bytes.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature size, or 0 if too short.</param>
    /// <param name="deterministic">True for the deterministic variant.</param>
    /// <returns>False if the destination is too short.</returns>
    /// <exception cref="ArgumentException">A length is wrong or the context is over 255 bytes.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The hash is SHA-224, SHA-512/224 or SHA-512/256, which the platform has no
    /// implementation of and OneCrypto does not duplicate; hash the message yourself and use <see cref="TrySignHash"/>.</exception>
    public static bool TrySignPreHashed(SlhDsaVariant set, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, SlhDsaPreHash hash, ReadOnlySpan<byte> context, Span<byte> signature, out int bytesWritten, bool deterministic = false)
    {
        Span<byte> digest = stackalloc byte[64]; // fixed small buffer
        digest = digest[..PreHashSizes.Compute(hash, message, digest)];
        return TrySignHash(set, privateKey, digest, hash, context, signature, out bytesWritten, deterministic);
    }

    /// <summary>
    /// Signs a digest the caller computed with <paramref name="hash"/> (HashSLH-DSA, section 10.2.2). This is the form for any
    /// of the twelve functions, including the three the library does not hash itself.
    /// </summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="privateKey">The 4n-byte private key.</param>
    /// <param name="digest">The digest, of the size <see cref="GetPreHashSize"/> gives.</param>
    /// <param name="hash">The function that produced the digest.</param>
    /// <param name="context">The context string, at most 255 bytes.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature size, or 0 if too short.</param>
    /// <param name="deterministic">True for the deterministic variant.</param>
    /// <returns>False if the destination is too short.</returns>
    /// <exception cref="ArgumentException">A length is wrong or the context is over 255 bytes.</exception>
    public static bool TrySignHash(SlhDsaVariant set, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> digest, SlhDsaPreHash hash, ReadOnlySpan<byte> context, Span<byte> signature, out int bytesWritten, bool deterministic = false)
    {
        CheckLength(digest, GetPreHashSize(hash), nameof(digest));
        Span<byte> prefix = stackalloc byte[2 + MaxContextSize + PreHashSizes.OidSize]; // fixed small buffer
        prefix = HashPrefix(context, hash, prefix);
        return SignCore(set, privateKey, prefix, digest, default, deterministic, signature, out bytesWritten);
    }

    /// <summary>Verifies a pure SLH-DSA signature (FIPS 205 slh_verify, section 10.3).</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="publicKey">The 2n-byte public key.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string used when signing.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>False for a wrong key or signature length, a context over 255 bytes, or any mismatch.</returns>
    public static bool Verify(SlhDsaVariant set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        if (context.Length > MaxContextSize)
        {
            return false;
        }

        Span<byte> prefix = stackalloc byte[2 + MaxContextSize]; // fixed small buffer
        prefix = PurePrefix(context, prefix);
        return VerifyCore(set, publicKey, prefix, message, signature);
    }

    /// <summary>Verifies a HashSLH-DSA signature over <paramref name="message"/> hashed with <paramref name="hash"/>.</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="publicKey">The 2n-byte public key.</param>
    /// <param name="message">The message.</param>
    /// <param name="hash">The pre-hash function.</param>
    /// <param name="context">The context string used when signing.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>False on any mismatch or wrong length.</returns>
    /// <exception cref="AlgorithmNotSupportedException">The hash is SHA-224, SHA-512/224 or SHA-512/256; use <see cref="VerifyHash"/>.</exception>
    public static bool VerifyPreHashed(SlhDsaVariant set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, SlhDsaPreHash hash, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        Span<byte> digest = stackalloc byte[64]; // fixed small buffer
        digest = digest[..PreHashSizes.Compute(hash, message, digest)];
        return VerifyHash(set, publicKey, digest, hash, context, signature);
    }

    /// <summary>Verifies a HashSLH-DSA signature over a digest the caller computed.</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="publicKey">The 2n-byte public key.</param>
    /// <param name="digest">The digest.</param>
    /// <param name="hash">The function that produced it.</param>
    /// <param name="context">The context string used when signing.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>False on any mismatch, or when the digest, key or signature has the wrong length or the context is over 255 bytes.</returns>
    public static bool VerifyHash(SlhDsaVariant set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> digest, SlhDsaPreHash hash, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        if (context.Length > MaxContextSize || digest.Length != GetPreHashSize(hash))
        {
            return false;
        }

        Span<byte> prefix = stackalloc byte[2 + MaxContextSize + PreHashSizes.OidSize]; // fixed small buffer
        prefix = HashPrefix(context, hash, prefix);
        return VerifyCore(set, publicKey, prefix, digest, signature);
    }

    // ---- the internal interface (FIPS 205 section 9), for known-answer tests ---------------------------------------------

    internal static bool TrySignInternal(SlhDsaVariant set, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> messagePrime, ReadOnlySpan<byte> randomizer, Span<byte> signature, out int bytesWritten) =>
        SignCore(set, privateKey, default, messagePrime, randomizer, false, signature, out bytesWritten);

    internal static bool VerifyInternal(SlhDsaVariant set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> messagePrime, ReadOnlySpan<byte> signature) =>
        VerifyCore(set, publicKey, default, messagePrime, signature);

    // ---- shared ------------------------------------------------------------------------------------------------------

    // M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M (section 10.2.1); this builds everything before M.
    private static Span<byte> PurePrefix(ReadOnlySpan<byte> context, Span<byte> buffer)
    {
        CheckContext(context);
        buffer[0] = 0;
        buffer[1] = (byte)context.Length;
        context.CopyTo(buffer[2..]);
        return buffer[..(2 + context.Length)];
    }

    // M' = toByte(1, 1) || toByte(|ctx|, 1) || ctx || OID || PH_M (section 10.2.2); this builds everything before PH_M.
    private static Span<byte> HashPrefix(ReadOnlySpan<byte> context, SlhDsaPreHash hash, Span<byte> buffer)
    {
        CheckContext(context);
        buffer[0] = 1;
        buffer[1] = (byte)context.Length;
        context.CopyTo(buffer[2..]);
        PreHashSizes.WriteOid(hash, buffer[(2 + context.Length)..]);
        return buffer[..(2 + context.Length + PreHashSizes.OidSize)];
    }

    private static void CheckContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextSize)
        {
            throw new ArgumentException("An SLH-DSA context string is at most 255 bytes.", nameof(context));
        }
    }

    private static bool SignCore(SlhDsaVariant set, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ReadOnlySpan<byte> randomizer, bool deterministic, Span<byte> signature, out int bytesWritten)
    {
        SlhParams p = SlhParams.Get(set);
        CheckLength(privateKey, p.PrivateKeySize, nameof(privateKey));
        bytesWritten = 0;
        if (signature.Length < p.SignatureSize)
        {
            return false;
        }

        Span<byte> opt = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        opt = opt[..p.N];
        if (!randomizer.IsEmpty)
        {
            randomizer.CopyTo(opt);
        }
        else if (deterministic)
        {
            // FIPS 205 section 9.2: the deterministic variant passes PK.seed as the randomness.
            privateKey.Slice(2 * p.N, p.N).CopyTo(opt);
        }
        else
        {
            RandomNumberGenerator.Fill(opt);
        }

        SlhCore.SignInternal(p, privateKey, prefix, message, opt, signature[..p.SignatureSize]);
        bytesWritten = p.SignatureSize;
        return true;
    }

    private static bool VerifyCore(SlhDsaVariant set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        SlhParams p = SlhParams.Get(set);
        if (publicKey.Length != p.PublicKeySize || signature.Length != p.SignatureSize)
        {
            return false;
        }

        return SlhCore.VerifyInternal(p, publicKey, prefix, message, signature);
    }

    internal static void CheckLength(ReadOnlySpan<byte> s, int expected, string name)
    {
        if (s.Length != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes, got {s.Length}.", name);
        }
    }
}

/// <summary>The pre-hash functions' digests and OIDs (FIPS 205 section 10.2.2).</summary>
internal static class PreHashSizes
{
    /// <summary>The length of the DER encoding of a NIST hash OID, 2.16.840.1.101.3.4.2.x: 06 09 60 86 48 01 65 03 04 02 x.</summary>
    public const int OidSize = 11;

    public static void WriteOid(SlhDsaPreHash hash, Span<byte> destination)
    {
        ReadOnlySpan<byte> prefix = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
        prefix.CopyTo(destination);
        destination[10] = (byte)hash; // the enum values are the last arc of the OID
    }

    /// <summary>Hashes <paramref name="message"/> with the function and returns the digest length.</summary>
    public static int Compute(SlhDsaPreHash hash, ReadOnlySpan<byte> message, Span<byte> digest)
    {
        int size = SlhDsaScheme.GetPreHashSize(hash);
        switch (hash)
        {
            case SlhDsaPreHash.Sha256:
                SHA256.HashData(message, digest);
                break;
            case SlhDsaPreHash.Sha384:
                SHA384.HashData(message, digest);
                break;
            case SlhDsaPreHash.Sha512:
                SHA512.HashData(message, digest);
                break;
            case SlhDsaPreHash.Sha3224:
                Keccak.Hash(Keccak.RateSha3_224, Keccak.SuffixSha3, digest[..size], message);
                break;
            case SlhDsaPreHash.Sha3256:
                Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, digest[..size], message);
                break;
            case SlhDsaPreHash.Sha3384:
                Keccak.Hash(Keccak.RateSha3_384, Keccak.SuffixSha3, digest[..size], message);
                break;
            case SlhDsaPreHash.Sha3512:
                Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, digest[..size], message);
                break;
            case SlhDsaPreHash.Shake128:
                Keccak.Hash(Keccak.RateShake128, Keccak.SuffixShake, digest[..size], message);
                break;
            case SlhDsaPreHash.Shake256:
                Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, digest[..size], message);
                break;
            default:
                throw new AlgorithmNotSupportedException(hash.ToString(), Platform.Describe(), "the platform has no implementation of this hash and OneCrypto does not duplicate it; hash the message yourself and pass the digest");
        }

        return size;
    }
}
