using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>An SLH-DSA public key (PK.seed || PK.root, 2n bytes). Immutable; verification is on public data only.</summary>
public sealed class SlhDsaPublicKey
{
    private readonly byte[] _bytes;

    private SlhDsaPublicKey(SlhDsaVariant set, byte[] bytes)
    {
        ParameterSet = set;
        _bytes = bytes;
    }

    /// <summary>The parameter set.</summary>
    public SlhDsaVariant ParameterSet { get; }

    /// <summary>Wraps public key bytes. Nothing about the content is checked; a wrong key simply fails to verify.</summary>
    /// <exception cref="ArgumentException">The length is not the set's public key size.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static SlhDsaPublicKey FromBytes(SlhDsaVariant set, ReadOnlySpan<byte> publicKey)
    {
        SlhDsaScheme.CheckLength(publicKey, SlhParams.Get(set).PublicKeySize, nameof(publicKey));
        return new SlhDsaPublicKey(set, publicKey.ToArray());
    }

    /// <summary>Wraps public key bytes; false if the set is unknown or the length is wrong.</summary>
    public static bool TryFromBytes(SlhDsaVariant set, ReadOnlySpan<byte> publicKey, out SlhDsaPublicKey? key)
    {
        SlhParams? p = SlhParams.TryGet(set);
        key = p is not null && publicKey.Length == p.PublicKeySize ? new SlhDsaPublicKey(set, publicKey.ToArray()) : null;
        return key is not null;
    }

    /// <summary>The public key as a new array.</summary>
    public byte[] ToArray() => (byte[])_bytes.Clone();

    /// <summary>Copies the public key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is shorter than the key.</exception>
    public void Export(Span<byte> destination)
    {
        if (destination.Length < _bytes.Length)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _bytes.CopyTo(destination);
    }

    /// <summary>Verifies a pure signature; see <see cref="SlhDsaScheme.Verify"/>.</summary>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        SlhDsaScheme.Verify(ParameterSet, _bytes, message, context, signature);

    /// <summary>Verifies a HashSLH-DSA signature over a message; see <see cref="SlhDsaScheme.VerifyPreHashed"/>.</summary>
    public bool VerifyPreHashed(ReadOnlySpan<byte> message, SlhDsaPreHash hash, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        SlhDsaScheme.VerifyPreHashed(ParameterSet, _bytes, message, hash, context, signature);

    /// <summary>Verifies a HashSLH-DSA signature over a digest; see <see cref="SlhDsaScheme.VerifyHash"/>.</summary>
    public bool VerifyHash(ReadOnlySpan<byte> digest, SlhDsaPreHash hash, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        SlhDsaScheme.VerifyHash(ParameterSet, _bytes, digest, hash, context, signature);
}

/// <summary>
/// An SLH-DSA private key. The secret parts (SK.seed, SK.prf) live in a pinned buffer that is zeroed on <see cref="Dispose"/>; a
/// garbage-collected runtime cannot promise that no other copy exists.
/// </summary>
public sealed class SlhDsaPrivateKey : IDisposable
{
    private readonly PinnedSecret _secret; // SK.seed || SK.prf || PK.seed || PK.root
    private readonly SlhDsaPublicKey _publicKey;

    private SlhDsaPrivateKey(SlhDsaVariant set, PinnedSecret secret, SlhDsaPublicKey publicKey)
    {
        ParameterSet = set;
        _secret = secret;
        _publicKey = publicKey;
    }

    /// <summary>The parameter set.</summary>
    public SlhDsaVariant ParameterSet { get; }

    /// <summary>The matching public key.</summary>
    public SlhDsaPublicKey PublicKey => _publicKey;

    /// <summary>Generates a key from the platform's random number generator (FIPS 205 slh_keygen, section 10.1).</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not one of the twelve sets.</exception>
    public static SlhDsaPrivateKey Generate(SlhDsaVariant set)
    {
        SlhParams p = SlhParams.Get(set);
        Span<byte> seed = stackalloc byte[3 * SlhParams.MaxN]; // fixed small buffer
        seed = seed[..p.SeedSize];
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

    /// <summary>Creates the key the three seeds define (slh_keygen_internal); the cost is one top-layer tree.</summary>
    /// <param name="set">The parameter set.</param>
    /// <param name="seed">SK.seed || SK.prf || PK.seed, 3n bytes.</param>
    /// <exception cref="ArgumentException">The seed is not 3n bytes.</exception>
    public static SlhDsaPrivateKey FromSeed(SlhDsaVariant set, ReadOnlySpan<byte> seed)
    {
        SlhParams p = SlhParams.Get(set);
        SlhDsaScheme.CheckLength(seed, p.SeedSize, nameof(seed));
        var secret = new PinnedSecret(p.PrivateKeySize);
        SlhDsaScheme.ExpandPrivateKey(set, seed, secret.Span);
        return Wrap(set, p, secret);
    }

    /// <summary>
    /// Imports the 4n-byte private key SK.seed || SK.prf || PK.seed || PK.root. The stored PK.root is checked against the seeds
    /// (one key generation) so a damaged or mismatched key is refused.
    /// </summary>
    /// <exception cref="ArgumentException">The length is wrong.</exception>
    /// <exception cref="CryptographicException">PK.root does not match the seeds.</exception>
    public static SlhDsaPrivateKey FromPrivateKey(SlhDsaVariant set, ReadOnlySpan<byte> privateKey)
    {
        SlhParams p = SlhParams.Get(set);
        SlhDsaScheme.CheckLength(privateKey, p.PrivateKeySize, nameof(privateKey));
        Span<byte> root = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        root = root[..p.N];
        SlhCore.KeyGen(p, privateKey[..p.N], privateKey.Slice(2 * p.N, p.N), root);
        if (!CryptographicOperations.FixedTimeEquals(root, privateKey.Slice(3 * p.N, p.N)))
        {
            throw new CryptographicException("The SLH-DSA private key's PK.root does not match its seeds.");
        }

        return Wrap(set, p, new PinnedSecret(privateKey));
    }

    private static SlhDsaPrivateKey Wrap(SlhDsaVariant set, SlhParams p, PinnedSecret secret)
    {
        SlhDsaPublicKey pub = SlhDsaPublicKey.FromBytes(set, secret.ReadOnlySpan[(2 * p.N)..]);
        return new SlhDsaPrivateKey(set, secret, pub);
    }

    /// <summary>Copies SK.seed || SK.prf || PK.seed (3n bytes) into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is too short.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void ExportSeed(Span<byte> destination)
    {
        int size = SlhDsaScheme.GetSeedSize(ParameterSet);
        if (destination.Length < size)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _secret.ReadOnlySpan[..size].CopyTo(destination);
    }

    /// <summary>Copies the 4n-byte private key into <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The destination is too short.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public void ExportPrivateKey(Span<byte> destination)
    {
        if (destination.Length < _secret.Length)
        {
            throw new ArgumentException("The destination is too short.", nameof(destination));
        }

        _secret.ReadOnlySpan.CopyTo(destination);
    }

    /// <summary>Signs with pure SLH-DSA, hedged unless <paramref name="deterministic"/>; see <see cref="SlhDsaScheme.TrySign"/>.</summary>
    /// <exception cref="ArgumentException">The context is over 255 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TrySign(ReadOnlySpan<byte> message, Span<byte> signature, out int bytesWritten, ReadOnlySpan<byte> context = default, bool deterministic = false) =>
        SlhDsaScheme.TrySign(ParameterSet, _secret.ReadOnlySpan, message, context, signature, out bytesWritten, deterministic);

    /// <summary>Signs a message with HashSLH-DSA; see <see cref="SlhDsaScheme.TrySignPreHashed"/>.</summary>
    /// <exception cref="ArgumentException">The context is over 255 bytes.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The hash is SHA-224, SHA-512/224 or SHA-512/256; use <see cref="TrySignHash"/>.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TrySignPreHashed(ReadOnlySpan<byte> message, SlhDsaPreHash hash, Span<byte> signature, out int bytesWritten, ReadOnlySpan<byte> context = default, bool deterministic = false) =>
        SlhDsaScheme.TrySignPreHashed(ParameterSet, _secret.ReadOnlySpan, message, hash, context, signature, out bytesWritten, deterministic);

    /// <summary>Signs a caller-computed digest with HashSLH-DSA; see <see cref="SlhDsaScheme.TrySignHash"/>.</summary>
    /// <exception cref="ArgumentException">The digest length is wrong or the context is over 255 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public bool TrySignHash(ReadOnlySpan<byte> digest, SlhDsaPreHash hash, Span<byte> signature, out int bytesWritten, ReadOnlySpan<byte> context = default, bool deterministic = false) =>
        SlhDsaScheme.TrySignHash(ParameterSet, _secret.ReadOnlySpan, digest, hash, context, signature, out bytesWritten, deterministic);

    /// <summary>Zeroes the secret key material.</summary>
    public void Dispose() => _secret.Dispose();
}
