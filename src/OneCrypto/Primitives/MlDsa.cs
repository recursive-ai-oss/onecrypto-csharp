using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Fallback;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>The three ML-DSA parameter sets of FIPS 204 (Table 1).</summary>
public enum MlDsaParameterSet
{
    /// <summary>ML-DSA-44: security category 2, 1312-byte public key, 2420-byte signature.</summary>
    MlDsa44 = 44,

    /// <summary>ML-DSA-65: security category 3, 1952-byte public key, 3309-byte signature.</summary>
    MlDsa65 = 65,

    /// <summary>ML-DSA-87: security category 5, 2592-byte public key, 4627-byte signature.</summary>
    MlDsa87 = 87,
}

/// <summary>
/// The hash functions FIPS 204 section 5.4 allows for HashML-DSA, each with its object identifier (NIST hash algorithm arc
/// 2.16.840.1.101.3.4.2.n) and the digest length the signature commits to.
/// </summary>
public enum MlDsaPreHash
{
    /// <summary>SHA-224 (OID ...2.4), 28-byte digest. Digest overloads only.</summary>
    Sha224 = 4,

    /// <summary>SHA-256 (OID ...2.1), 32-byte digest.</summary>
    Sha256 = 1,

    /// <summary>SHA-384 (OID ...2.2), 48-byte digest.</summary>
    Sha384 = 2,

    /// <summary>SHA-512 (OID ...2.3), 64-byte digest.</summary>
    Sha512 = 3,

    /// <summary>SHA-512/224 (OID ...2.5), 28-byte digest. Digest overloads only.</summary>
    Sha512T224 = 5,

    /// <summary>SHA-512/256 (OID ...2.6), 32-byte digest. Digest overloads only.</summary>
    Sha512T256 = 6,

    /// <summary>SHA3-224 (OID ...2.7), 28-byte digest.</summary>
    Sha3D224 = 7,

    /// <summary>SHA3-256 (OID ...2.8), 32-byte digest.</summary>
    Sha3D256 = 8,

    /// <summary>SHA3-384 (OID ...2.9), 48-byte digest.</summary>
    Sha3D384 = 9,

    /// <summary>SHA3-512 (OID ...2.10), 64-byte digest.</summary>
    Sha3D512 = 10,

    /// <summary>SHAKE128 (OID ...2.11) with a 256-bit (32-byte) output.</summary>
    Shake128 = 11,

    /// <summary>SHAKE256 (OID ...2.12) with a 512-bit (64-byte) output.</summary>
    Shake256 = 12,
}

/// <summary>
/// ML-DSA (FIPS 204, the module-lattice signature standard formerly called Dilithium): size constants and span one-shots over the
/// expanded key encodings. Implemented in managed code on the library's own SHAKE, so the results are the same on every platform and
/// the type never calls the platform's ML-DSA.
/// </summary>
/// <remarks>
/// <para>Signing is hedged by default: 32 fresh random bytes go into the nonce derivation (FIPS 204 section 3.4, Algorithm 2). Pass
/// <see cref="DeterministicRandomness"/> for the deterministic variant. The context string (section 5.2) is up to 255 bytes and is
/// part of what is signed; the empty context is the default.</para>
/// <para><b>Keys.</b> The 32-byte seed is the canonical private key (it is what <c>FromSeed</c> takes and what <c>ExportSeed</c>
/// returns); the expanded signing key (2560, 4032 or 4896 bytes) is accepted too. For the object API see
/// <see cref="MlDsaPrivateKey"/> and <see cref="MlDsaPublicKey"/>.</para>
/// <para><b>Timing.</b> Secret values only meet integer arithmetic, masks and fixed-length loops: there is no secret-dependent
/// branch or table index in key generation or in one signing attempt. What does depend on data is the number of signing attempts and
/// the number of half-bytes read when sampling the secret vectors; FIPS 204 accepts both because they reveal only discarded
/// candidates. Verification handles public data and makes no timing claim.</para>
/// </remarks>
public static class MlDsaScheme
{
    /// <summary>The size in bytes of a key seed (xi).</summary>
    public const int SeedSize = 32;

    /// <summary>The size in bytes of the signing randomness (rnd).</summary>
    public const int RandomnessSize = 32;

    /// <summary>The size in bytes of the message representative mu used by the external-mu interface.</summary>
    public const int MuSize = 64;

    /// <summary>The longest context string, in bytes.</summary>
    public const int MaxContextSize = 255;

    private static readonly byte[] s_zero = new byte[RandomnessSize];

    /// <summary>The all-zero randomness that selects the deterministic variant of signing.</summary>
    public static ReadOnlySpan<byte> DeterministicRandomness => s_zero;

    /// <summary>The size in bytes of a public key of <paramref name="set"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static int GetPublicKeySize(MlDsaParameterSet set) => Parameters(set).PublicKeySize;

    /// <summary>The size in bytes of an expanded signing key of <paramref name="set"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static int GetSecretKeySize(MlDsaParameterSet set) => Parameters(set).SecretKeySize;

    /// <summary>The size in bytes of a signature of <paramref name="set"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The set is not defined.</exception>
    public static int GetSignatureSize(MlDsaParameterSet set) => Parameters(set).SignatureSize;

    /// <summary>The digest length in bytes that HashML-DSA commits to for <paramref name="hash"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The hash is not defined.</exception>
    public static int GetDigestSize(MlDsaPreHash hash) => hash switch
    {
        MlDsaPreHash.Sha224 or MlDsaPreHash.Sha512T224 or MlDsaPreHash.Sha3D224 => 28,
        MlDsaPreHash.Sha256 or MlDsaPreHash.Sha512T256 or MlDsaPreHash.Sha3D256 or MlDsaPreHash.Shake128 => 32,
        MlDsaPreHash.Sha384 or MlDsaPreHash.Sha3D384 => 48,
        MlDsaPreHash.Sha512 or MlDsaPreHash.Sha3D512 or MlDsaPreHash.Shake256 => 64,
        _ => throw new ArgumentOutOfRangeException(nameof(hash)),
    };

    /// <summary>Derives the public key and the expanded signing key from a 32-byte seed (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal).</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="seed">The 32-byte seed xi.</param>
    /// <param name="publicKey">Receives the public key; must be at least <see cref="GetPublicKeySize"/> bytes.</param>
    /// <param name="secretKey">Receives the expanded signing key; must be at least <see cref="GetSecretKeySize"/> bytes.</param>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    public static void DeriveKeyPair(MlDsaParameterSet set, ReadOnlySpan<byte> seed, Span<byte> publicKey, Span<byte> secretKey)
    {
        MlDsaParameters p = Parameters(set);
        CheckExact(seed, SeedSize, nameof(seed));
        CheckAtLeast(publicKey.Length, p.PublicKeySize, nameof(publicKey));
        CheckAtLeast(secretKey.Length, p.SecretKeySize, nameof(secretKey));
        MlDsaCore.KeyGen(p, seed, publicKey, secretKey);
    }

    /// <summary>
    /// Signs with an expanded signing key (FIPS 204 Algorithm 2, ML-DSA.Sign). The key is used as given and not checked against its
    /// public key; import it through <see cref="MlDsaPrivateKey.FromExpanded"/> to get the consistency check.
    /// </summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="secretKey">The expanded signing key.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string, at most 255 bytes (empty for none).</param>
    /// <param name="randomness">32 bytes of randomness, or <see cref="DeterministicRandomness"/>.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature length, or 0 if the destination is too short.</param>
    /// <returns>False if <paramref name="signature"/> is too short.</returns>
    /// <exception cref="ArgumentException">A length is wrong, or the context is longer than 255 bytes.</exception>
    /// <exception cref="CryptographicException">No attempt succeeded within the attempt bound (probability below 2^-100).</exception>
    public static bool TrySign(MlDsaParameterSet set, ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> randomness, Span<byte> signature, out int bytesWritten)
    {
        MlDsaParameters p = Parameters(set);
        CheckExact(secretKey, p.SecretKeySize, nameof(secretKey));
        CheckExact(randomness, RandomnessSize, nameof(randomness));
        CheckContext(context);
        Span<byte> mu = stackalloc byte[MuSize];
        MlDsaCore.ComputeMu(secretKey.Slice(64, MlDsaParameters.TrSize), Header(stackalloc byte[2 + MaxContextSize], 0, context, default, out _), message, mu);
        return SignMu(p, secretKey, mu, randomness, signature, out bytesWritten);
    }

    /// <summary>Verifies a signature made over <paramref name="message"/> and <paramref name="context"/> (FIPS 204 Algorithm 3, ML-DSA.Verify).</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="publicKey">The public key.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>True only for a valid signature; false for any malformed key or signature, including wrong lengths and a context over 255 bytes.</returns>
    public static bool Verify(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        MlDsaParameters p = Parameters(set);
        if (publicKey.Length != p.PublicKeySize || signature.Length != p.SignatureSize || context.Length > MaxContextSize)
        {
            return false;
        }

        Span<byte> tr = stackalloc byte[MlDsaParameters.TrSize];
        MlDsaCore.ComputeTr(publicKey, tr);
        Span<byte> mu = stackalloc byte[MuSize];
        MlDsaCore.ComputeMu(tr, Header(stackalloc byte[2 + MaxContextSize], 0, context, default, out _), message, mu);
        return MlDsaCore.Verify(p, publicKey, mu, signature);
    }

    internal static MlDsaParameters Parameters(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => MlDsaParameters.MlDsa44,
        MlDsaParameterSet.MlDsa65 => MlDsaParameters.MlDsa65,
        MlDsaParameterSet.MlDsa87 => MlDsaParameters.MlDsa87,
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };

    internal static void CheckExact(ReadOnlySpan<byte> value, int expected, string name)
    {
        if (value.Length != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes.", name);
        }
    }

    internal static void CheckAtLeast(int length, int expected, string name)
    {
        if (length < expected)
        {
            throw new ArgumentException($"The buffer must hold at least {expected} bytes.", name);
        }
    }

    internal static void CheckContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextSize)
        {
            throw new ArgumentException("The context is longer than 255 bytes.", nameof(context));
        }
    }

    // M' prefix (FIPS 204 Algorithms 2 and 4): the domain byte (0 pure, 1 pre-hash), the context length, the context and, for
    // HashML-DSA, the DER encoding of the hash's object identifier.
    internal static ReadOnlySpan<byte> Header(Span<byte> buffer, byte domain, ReadOnlySpan<byte> context, MlDsaPreHash? hash, out int length)
    {
        buffer[0] = domain;
        buffer[1] = (byte)context.Length;
        context.CopyTo(buffer[2..]);
        length = 2 + context.Length;
        if (hash is { } h)
        {
            // 06 09 60 86 48 01 65 03 04 02 <n>: 2.16.840.1.101.3.4.2.n
            ReadOnlySpan<byte> oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
            oid.CopyTo(buffer[length..]);
            length += oid.Length;
            buffer[length++] = (byte)h;
        }

        return buffer[..length];
    }

    internal static bool SignMu(MlDsaParameters p, ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> randomness,
        Span<byte> signature, out int bytesWritten)
    {
        if (signature.Length < p.SignatureSize)
        {
            bytesWritten = 0;
            return false;
        }

        if (!MlDsaCore.Sign(p, secretKey, mu, randomness, signature))
        {
            throw new CryptographicException("ML-DSA signing did not converge.");
        }

        bytesWritten = p.SignatureSize;
        return true;
    }

    /// <summary>Hashes <paramref name="message"/> with a hash the platform or our Keccak provides (HashML-DSA's PH function).</summary>
    internal static void PreHash(MlDsaPreHash hash, ReadOnlySpan<byte> message, Span<byte> digest)
    {
        switch (hash)
        {
            case MlDsaPreHash.Sha256:
                SHA256.HashData(message, digest);
                break;
            case MlDsaPreHash.Sha384:
                SHA384.HashData(message, digest);
                break;
            case MlDsaPreHash.Sha512:
                SHA512.HashData(message, digest);
                break;
            case MlDsaPreHash.Sha3D224:
                Keccak.Hash(Keccak.RateSha3_224, Keccak.SuffixSha3, digest, message);
                break;
            case MlDsaPreHash.Sha3D256:
                Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, digest, message);
                break;
            case MlDsaPreHash.Sha3D384:
                Keccak.Hash(Keccak.RateSha3_384, Keccak.SuffixSha3, digest, message);
                break;
            case MlDsaPreHash.Sha3D512:
                Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, digest, message);
                break;
            case MlDsaPreHash.Shake128:
                Keccak.Hash(Keccak.RateShake128, Keccak.SuffixShake, digest, message);
                break;
            case MlDsaPreHash.Shake256:
                Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, digest, message);
                break;
            case MlDsaPreHash.Sha224:
            case MlDsaPreHash.Sha512T224:
            case MlDsaPreHash.Sha512T256:
                throw new ArgumentException("This hash is not computed here; hash the message yourself and pass the digest.", nameof(hash));
            default:
                throw new ArgumentOutOfRangeException(nameof(hash));
        }
    }
}

/// <summary>
/// An ML-DSA public key. Immutable; checks nothing beyond the length, because every byte string of the right length is a
/// well-formed t1 (FIPS 204 Algorithm 22, pkDecode).
/// </summary>
public sealed class MlDsaPublicKey
{
    private readonly byte[] _bytes;
    private readonly byte[] _tr;

    private MlDsaPublicKey(MlDsaParameterSet set, byte[] bytes)
    {
        Parameters = set;
        _bytes = bytes;
        _tr = new byte[MlDsaParameters.TrSize];
        MlDsaCore.ComputeTr(bytes, _tr);
    }

    /// <summary>The parameter set of this key.</summary>
    public MlDsaParameterSet Parameters { get; }

    /// <summary>Wraps an encoded public key.</summary>
    /// <exception cref="ArgumentException">The length is not that of <paramref name="set"/>'s public key.</exception>
    public static MlDsaPublicKey FromBytes(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey)
    {
        MlDsaScheme.CheckExact(publicKey, MlDsaScheme.GetPublicKeySize(set), nameof(publicKey));
        return new MlDsaPublicKey(set, publicKey.ToArray());
    }

    /// <summary>Wraps an encoded public key; false if the length is wrong.</summary>
    public static bool TryFromBytes(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey, out MlDsaPublicKey? key)
    {
        key = publicKey.Length == MlDsaScheme.GetPublicKeySize(set) ? new MlDsaPublicKey(set, publicKey.ToArray()) : null;
        return key is not null;
    }

    /// <summary>The size of the encoded key in bytes.</summary>
    public int Size => _bytes.Length;

    /// <summary>Copies the encoded public key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is too short.</exception>
    public void Export(Span<byte> destination)
    {
        MlDsaScheme.CheckAtLeast(destination.Length, _bytes.Length, nameof(destination));
        _bytes.CopyTo(destination);
    }

    /// <summary>The encoded public key as a new array.</summary>
    public byte[] ToArray() => (byte[])_bytes.Clone();

    /// <summary>Verifies a signature made with <see cref="MlDsaPrivateKey.TrySign(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte}, out int)"/>.</summary>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>True only for a valid signature; false for any malformed input, including a wrong signature length or a non-canonical hint.</returns>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        if (context.Length > MlDsaScheme.MaxContextSize)
        {
            return false;
        }

        Span<byte> mu = stackalloc byte[MlDsaScheme.MuSize];
        ComputeMu(message, context, mu);
        return VerifyMu(mu, signature);
    }

    /// <summary>Verifies a HashML-DSA signature (FIPS 204 Algorithm 5), hashing the message with <paramref name="hash"/>.</summary>
    /// <param name="hash">The pre-hash function; SHA-224, SHA-512/224 and SHA-512/256 are not available here, use <see cref="VerifyDigest"/>.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="signature">The signature.</param>
    /// <exception cref="ArgumentException"><paramref name="hash"/> is one the library does not compute.</exception>
    public bool VerifyPreHash(MlDsaPreHash hash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        Span<byte> digest = stackalloc byte[64];
        digest = digest[..MlDsaScheme.GetDigestSize(hash)];
        MlDsaScheme.PreHash(hash, message, digest);
        return VerifyDigest(hash, digest, context, signature);
    }

    /// <summary>Verifies a HashML-DSA signature over a digest the caller computed with <paramref name="hash"/>.</summary>
    /// <param name="hash">The pre-hash function the digest came from.</param>
    /// <param name="digest">The digest; its length must be <see cref="MlDsaScheme.GetDigestSize"/> for the hash.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>False for a wrong digest length or any invalid input.</returns>
    public bool VerifyDigest(MlDsaPreHash hash, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        if (context.Length > MlDsaScheme.MaxContextSize || digest.Length != MlDsaScheme.GetDigestSize(hash))
        {
            return false;
        }

        Span<byte> mu = stackalloc byte[MlDsaScheme.MuSize];
        ComputeMuDigest(hash, digest, context, mu);
        return VerifyMu(mu, signature);
    }

    /// <summary>Verifies a signature from an externally computed message representative (FIPS 204 section 6, "external mu").</summary>
    /// <param name="mu">The 64-byte representative from <see cref="ComputeMu"/>.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>False for a wrong mu length or any invalid input.</returns>
    public bool VerifyMu(ReadOnlySpan<byte> mu, ReadOnlySpan<byte> signature) =>
        mu.Length == MlDsaScheme.MuSize && MlDsaCore.Verify(MlDsaScheme.Parameters(Parameters), _bytes, mu, signature);

    /// <summary>Computes mu = H(H(pk) || 0x00 || |ctx| || ctx || message), the value signing and verification work from (FIPS 204 Algorithm 2 line 10).</summary>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="mu">Receives 64 bytes.</param>
    /// <exception cref="ArgumentException">The context is too long or <paramref name="mu"/> is shorter than 64 bytes.</exception>
    public void ComputeMu(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> mu)
    {
        MlDsaScheme.CheckContext(context);
        MlDsaScheme.CheckAtLeast(mu.Length, MlDsaScheme.MuSize, nameof(mu));
        MlDsaCore.ComputeMu(_tr, MlDsaScheme.Header(stackalloc byte[2 + MlDsaScheme.MaxContextSize], 0, context, null, out _), message, mu);
    }

    /// <summary>Computes mu for a HashML-DSA signature over a digest (FIPS 204 Algorithm 4 line 23).</summary>
    /// <param name="hash">The pre-hash function.</param>
    /// <param name="digest">The digest.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="mu">Receives 64 bytes.</param>
    /// <exception cref="ArgumentException">The context or digest length is wrong, or <paramref name="mu"/> is shorter than 64 bytes.</exception>
    public void ComputeMuDigest(MlDsaPreHash hash, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> context, Span<byte> mu)
    {
        MlDsaScheme.CheckContext(context);
        MlDsaScheme.CheckExact(digest, MlDsaScheme.GetDigestSize(hash), nameof(digest));
        MlDsaScheme.CheckAtLeast(mu.Length, MlDsaScheme.MuSize, nameof(mu));
        MlDsaCore.ComputeMu(_tr, MlDsaScheme.Header(stackalloc byte[2 + MlDsaScheme.MaxContextSize + 11], 1, context, hash, out _), digest, mu);
    }
}

/// <summary>
/// An ML-DSA private key: the expanded signing key and, when the key came from a seed, the seed. Both live in a pinned buffer that is
/// zeroed on <see cref="Dispose"/>. The runtime cannot promise that no other copy of a secret exists; this narrows the window, it does
/// not close it.
/// </summary>
/// <remarks>
/// Signing is hedged unless a randomness argument is given; see <see cref="MlDsaScheme"/> for the context string, the timing statement
/// and the key forms. The same instance may sign from several threads.
/// </remarks>
public sealed class MlDsaPrivateKey : IDisposable
{
    // expanded signing key || seed (only when HasSeed)
    private readonly PinnedSecret _secret;
    private readonly MlDsaParameters _p;

    private MlDsaPrivateKey(MlDsaParameterSet set, MlDsaParameters p, PinnedSecret secret, bool hasSeed, MlDsaPublicKey publicKey)
    {
        Parameters = set;
        _p = p;
        _secret = secret;
        HasSeed = hasSeed;
        PublicKey = publicKey;
    }

    /// <summary>The parameter set of this key.</summary>
    public MlDsaParameterSet Parameters { get; }

    /// <summary>True if the key was made from a seed, so that <see cref="ExportSeed"/> works.</summary>
    public bool HasSeed { get; }

    /// <summary>The matching public key.</summary>
    public MlDsaPublicKey PublicKey { get; }

    /// <summary>Generates a key from a fresh random seed (FIPS 204 Algorithm 1, ML-DSA.KeyGen).</summary>
    public static MlDsaPrivateKey Generate(MlDsaParameterSet set)
    {
        Span<byte> seed = stackalloc byte[MlDsaScheme.SeedSize];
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

    /// <summary>Creates a key from its 32-byte seed.</summary>
    /// <exception cref="ArgumentException">The seed is not 32 bytes.</exception>
    public static MlDsaPrivateKey FromSeed(MlDsaParameterSet set, ReadOnlySpan<byte> seed)
    {
        MlDsaParameters p = MlDsaScheme.Parameters(set);
        MlDsaScheme.CheckExact(seed, MlDsaScheme.SeedSize, nameof(seed));
        var secret = new PinnedSecret(p.SecretKeySize + MlDsaScheme.SeedSize);
        try
        {
            var publicBytes = new byte[p.PublicKeySize];
            MlDsaCore.KeyGen(p, seed, publicBytes, secret.Span[..p.SecretKeySize]);
            seed.CopyTo(secret.Span[p.SecretKeySize..]);
            return new MlDsaPrivateKey(set, p, secret, true, MlDsaPublicKey.FromBytes(set, publicBytes));
        }
        catch
        {
            secret.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports an expanded signing key and checks it: the stored secret vectors are in range, t = A s1 + s2 splits into the stored t0,
    /// and the stored hash of the public key matches the public key those values produce. Such a key has no seed.
    /// </summary>
    /// <exception cref="ArgumentException">The length is not that of <paramref name="set"/>'s expanded signing key.</exception>
    /// <exception cref="CryptographicException">The key is not self-consistent.</exception>
    public static MlDsaPrivateKey FromExpanded(MlDsaParameterSet set, ReadOnlySpan<byte> secretKey)
    {
        MlDsaParameters p = MlDsaScheme.Parameters(set);
        MlDsaScheme.CheckExact(secretKey, p.SecretKeySize, nameof(secretKey));
        var publicBytes = new byte[p.PublicKeySize];
        if (!MlDsaCore.CheckSecretKey(p, secretKey, publicBytes))
        {
            throw new CryptographicException("The ML-DSA signing key is not self-consistent.");
        }

        return new MlDsaPrivateKey(set, p, new PinnedSecret(secretKey), false, MlDsaPublicKey.FromBytes(set, publicBytes));
    }

    /// <summary>Imports an expanded signing key as <see cref="FromExpanded"/> does; false for a wrong length or an inconsistent key.</summary>
    public static bool TryFromExpanded(MlDsaParameterSet set, ReadOnlySpan<byte> secretKey, out MlDsaPrivateKey? key)
    {
        key = null;
        if (secretKey.Length != MlDsaScheme.GetSecretKeySize(set))
        {
            return false;
        }

        try
        {
            key = FromExpanded(set, secretKey);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Copies the 32-byte seed into <paramref name="destination"/>.</summary>
    /// <exception cref="InvalidOperationException">The key was imported in expanded form and has no seed.</exception>
    /// <exception cref="ArgumentException">The destination is shorter than 32 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void ExportSeed(Span<byte> destination)
    {
        if (!HasSeed)
        {
            throw new InvalidOperationException("This key was imported in expanded form and has no seed.");
        }

        MlDsaScheme.CheckAtLeast(destination.Length, MlDsaScheme.SeedSize, nameof(destination));
        _secret.ReadOnlySpan.Slice(_p.SecretKeySize, MlDsaScheme.SeedSize).CopyTo(destination);
    }

    /// <summary>Copies the expanded signing key (FIPS 204 skEncode) into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is too short.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void ExportExpanded(Span<byte> destination)
    {
        MlDsaScheme.CheckAtLeast(destination.Length, _p.SecretKeySize, nameof(destination));
        _secret.ReadOnlySpan[.._p.SecretKeySize].CopyTo(destination);
    }

    /// <summary>Signs with fresh randomness (hedged, the default).</summary>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature length, or 0 if the destination is too short.</param>
    /// <returns>False if <paramref name="signature"/> is shorter than <see cref="MlDsaScheme.GetSignatureSize"/>.</returns>
    /// <exception cref="ArgumentException">The context is longer than 255 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TrySign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> signature, out int bytesWritten)
    {
        Span<byte> rnd = stackalloc byte[MlDsaScheme.RandomnessSize];
        RandomNumberGenerator.Fill(rnd);
        try
        {
            return TrySign(message, context, rnd, signature, out bytesWritten);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rnd); // the hedging randomness feeds the secret nonce derivation
        }
    }

    /// <summary>Signs with the given 32 bytes of randomness; <see cref="MlDsaScheme.DeterministicRandomness"/> gives the deterministic variant.</summary>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="randomness">Exactly 32 bytes.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature length, or 0 if the destination is too short.</param>
    /// <returns>False if <paramref name="signature"/> is too short.</returns>
    /// <exception cref="ArgumentException">The randomness is not 32 bytes or the context is too long.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TrySign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness, Span<byte> signature, out int bytesWritten)
    {
        MlDsaScheme.CheckContext(context);
        Span<byte> mu = stackalloc byte[MlDsaScheme.MuSize];
        PublicKey.ComputeMu(message, context, mu);
        return TrySignMu(mu, randomness, signature, out bytesWritten);
    }

    /// <summary>Signs a HashML-DSA signature (FIPS 204 Algorithm 4), hashing the message with <paramref name="hash"/>; hedged.</summary>
    /// <param name="hash">The pre-hash function; SHA-224, SHA-512/224 and SHA-512/256 are not available here, use <see cref="TrySignDigest"/>.</param>
    /// <param name="message">The message.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="randomness">Exactly 32 bytes, or <see cref="MlDsaScheme.DeterministicRandomness"/>.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature length, or 0 if the destination is too short.</param>
    /// <returns>False if <paramref name="signature"/> is too short.</returns>
    /// <exception cref="ArgumentException">The randomness length is wrong, the context is too long, or the hash is not computed here.</exception>
    public bool TrySignPreHash(MlDsaPreHash hash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness, Span<byte> signature, out int bytesWritten)
    {
        Span<byte> digest = stackalloc byte[64];
        digest = digest[..MlDsaScheme.GetDigestSize(hash)];
        MlDsaScheme.PreHash(hash, message, digest);
        return TrySignDigest(hash, digest, context, randomness, signature, out bytesWritten);
    }

    /// <summary>Signs a HashML-DSA signature over a digest the caller computed with <paramref name="hash"/>.</summary>
    /// <param name="hash">The pre-hash function the digest came from.</param>
    /// <param name="digest">The digest; its length must be <see cref="MlDsaScheme.GetDigestSize"/> for the hash.</param>
    /// <param name="context">The context string; at most 255 bytes.</param>
    /// <param name="randomness">Exactly 32 bytes, or <see cref="MlDsaScheme.DeterministicRandomness"/>.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature length, or 0 if the destination is too short.</param>
    /// <returns>False if <paramref name="signature"/> is too short.</returns>
    /// <exception cref="ArgumentException">A length is wrong or the context is too long.</exception>
    public bool TrySignDigest(MlDsaPreHash hash, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> context, ReadOnlySpan<byte> randomness, Span<byte> signature, out int bytesWritten)
    {
        Span<byte> mu = stackalloc byte[MlDsaScheme.MuSize];
        PublicKey.ComputeMuDigest(hash, digest, context, mu);
        return TrySignMu(mu, randomness, signature, out bytesWritten);
    }

    /// <summary>
    /// Signs from an externally computed message representative mu (FIPS 204 section 6, "external mu"), so a caller that holds the
    /// message elsewhere (a two-phase signing flow, an HSM) can hash it first with <see cref="MlDsaPublicKey.ComputeMu"/>.
    /// </summary>
    /// <param name="mu">The 64-byte representative.</param>
    /// <param name="randomness">Exactly 32 bytes, or <see cref="MlDsaScheme.DeterministicRandomness"/>.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="bytesWritten">The signature length, or 0 if the destination is too short.</param>
    /// <returns>False if <paramref name="signature"/> is too short.</returns>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TrySignMu(ReadOnlySpan<byte> mu, ReadOnlySpan<byte> randomness, Span<byte> signature, out int bytesWritten)
    {
        MlDsaScheme.CheckExact(mu, MlDsaScheme.MuSize, nameof(mu));
        MlDsaScheme.CheckExact(randomness, MlDsaScheme.RandomnessSize, nameof(randomness));
        return MlDsaScheme.SignMu(_p, _secret.ReadOnlySpan[.._p.SecretKeySize], mu, randomness, signature, out bytesWritten);
    }

    /// <summary>Zeroes the key material. Safe to call more than once.</summary>
    public void Dispose() => _secret.Dispose();
}
