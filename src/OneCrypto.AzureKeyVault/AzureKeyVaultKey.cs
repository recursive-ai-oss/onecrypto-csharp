using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneCrypto.AzureKeyVault;

/// <summary>
/// A key that lives in Azure Key Vault (or Managed HSM) and signs through the vault's REST API: the private key never leaves the service. It implements the
/// OneCrypto signing interface, so it plugs into CMS, X.509 issuance, PAdES and OpenPGP like any other key, and a <see cref="PreparedSignature"/> can be signed
/// with it as the second phase of a two-phase signature. Open one with <see cref="AzureKeyVaultKeys"/>.
/// </summary>
/// <remarks>
/// The vault signs digests, so every signature request hashes locally and sends only the digest (the document never reaches the service). Every signature the
/// vault returns is checked against the key's public key before it is handed on. Instances are safe for concurrent use. Disposing releases nothing: the key
/// holds no secret.
/// </remarks>
public abstract class AzureKeyVaultKey : ISigningKey
{
    private const string Secp256k1 = "1.3.132.0.10";

    private readonly CryptographyClient _client;
    private readonly AzureKeyVaultOptions _options;

    internal AzureKeyVaultKey(Uri keyId, string name, string? version, PublicKeyInfo publicKey, bool hsmProtected, KeyCapabilities capabilities, CryptographyClient client, AzureKeyVaultOptions options)
    {
        KeyId = keyId;
        Name = name;
        Version = version;
        PublicKey = publicKey;
        IsHsmProtected = hsmProtected;
        Capabilities = capabilities;
        _client = client;
        _options = options;
        DefaultSpec = options.DefaultSpec ?? SignatureSpec.DefaultFor(publicKey);
    }

    /// <summary>The full identifier of this key version, <c>https://&lt;vault&gt;/keys/&lt;name&gt;/&lt;version&gt;</c>.</summary>
    public Uri KeyId { get; }

    /// <summary>The key's name in the vault.</summary>
    public string Name { get; }

    /// <summary>The key version this object is bound to, or null when it was opened by an identifier that names none and the service gave none.</summary>
    public string? Version { get; }

    /// <summary>True when the vault says the key is HSM-protected (<c>RSA-HSM</c> or <c>EC-HSM</c>, always so in Managed HSM).</summary>
    public bool IsHsmProtected { get; }

    /// <inheritdoc />
    public PublicKeyInfo PublicKey { get; }

    /// <summary>What the key's allowed operations in the vault permit: signing, and for RSA keys decryption. Key Vault offers no key agreement.</summary>
    public KeyCapabilities Capabilities { get; }

    /// <inheritdoc />
    public SignatureSpec DefaultSpec { get; }

    /// <summary>
    /// True for RSA PKCS #1 v1.5 and RSA-PSS (SHA-256, SHA-384, SHA-512) on an RSA key, and ECDSA (SHA-256, SHA-384, SHA-512) on an EC key, when the key allows
    /// signing. A digest of another length than the curve's is adjusted the way ECDSA does it (truncated to the leftmost bits, or read as a shorter integer), so
    /// ECDSA with SHA-256 on a P-384 key is offered too.
    /// </summary>
    public bool Supports(SignatureSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if ((Capabilities & KeyCapabilities.Sign) == 0 || !spec.SignsDigest || !spec.FitsKey(PublicKey) || DigestSize(spec.Hash) == 0)
        {
            return false;
        }

        return spec.Kind switch
        {
            SignatureKind.RsaPkcs1 or SignatureKind.RsaPss => PublicKey.KeyAlgorithm is KeyAlgorithm.Rsa or KeyAlgorithm.RsaPss,
            SignatureKind.Ecdsa => PublicKey.KeyAlgorithm == KeyAlgorithm.EllipticCurve && TryEcAlgorithm(out _),
            _ => false,
        };
    }

    /// <inheritdoc />
    public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
    {
        RequireSupported(spec);
        return SignDigest(CryptographicOperations.HashData(spec.Hash, data), spec);
    }

    /// <inheritdoc />
    public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec)
    {
        (SignatureAlgorithm alg, byte[] toSend) = Prepare(digest, spec);
        try
        {
            return Finish(_client.Sign(alg, toSend).Signature, digest, spec);
        }
        catch (RequestFailedException e)
        {
            throw Map(e, "signing");
        }
    }

    /// <inheritdoc />
    public ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, SignatureSpec spec, CancellationToken cancellationToken = default)
    {
        RequireSupported(spec);
        return SignDigestAsync(CryptographicOperations.HashData(spec.Hash, data.Span), spec, cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask<byte[]> SignDigestAsync(ReadOnlyMemory<byte> digest, SignatureSpec spec, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        (SignatureAlgorithm alg, byte[] toSend) = Prepare(digest.Span, spec);
        try
        {
            SignResult r = await _client.SignAsync(alg, toSend, cancellationToken).ConfigureAwait(false);
            return Finish(r.Signature, digest.Span, spec);
        }
        catch (RequestFailedException e)
        {
            throw Map(e, "signing");
        }
    }

    /// <inheritdoc />
    public void Dispose() => GC.SuppressFinalize(this);

    /// <summary>Decrypts with the vault's <c>decrypt</c> operation; the RSA key class uses it.</summary>
    private protected byte[] DecryptCore(ReadOnlySpan<byte> ciphertext, EncryptionAlgorithm alg)
    {
        try
        {
            return _client.Decrypt(alg, ciphertext.ToArray()).Plaintext;
        }
        catch (RequestFailedException e)
        {
            throw MapDecryption(e);
        }
    }

    private protected async ValueTask<byte[]> DecryptCoreAsync(ReadOnlyMemory<byte> ciphertext, EncryptionAlgorithm alg, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            DecryptResult r = await _client.DecryptAsync(alg, ciphertext.ToArray(), cancellationToken).ConfigureAwait(false);
            return r.Plaintext;
        }
        catch (RequestFailedException e)
        {
            throw MapDecryption(e);
        }
    }

    // IDecryptionKey: a ciphertext the key could not undo is a plain CryptographicException that does not say why. The service answers a failed
    // padding check with HTTP 400, which is that failure (RFC 8017 §7.2.2).
    private static Exception MapDecryption(RequestFailedException e)
    {
        Exception mapped = Map(e, "decryption");
        return mapped is AzureKeyVaultException { Outcome: AzureKeyVaultOutcome.BadRequest }
            ? new CryptographicException("The ciphertext could not be decrypted.")
            : mapped;
    }

    internal static string PlatformName => RuntimeInformation.OSDescription;

    internal static Exception Map(RequestFailedException e, string what)
    {
        TimeSpan? retryAfter = null;
        if (e.GetRawResponse()?.Headers.TryGetValue("Retry-After", out string? header) == true
            && double.TryParse(header, NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds) && seconds >= 0 && seconds < 86400)
        {
            retryAfter = TimeSpan.FromSeconds(seconds);
        }

        string detail = $"Azure Key Vault refused {what} (HTTP {e.Status}{(e.ErrorCode is { Length: > 0 } c ? ", " + c : string.Empty)}).";
        AzureKeyVaultOutcome outcome = e.Status switch
        {
            404 => AzureKeyVaultOutcome.KeyNotFound,
            403 => AzureKeyVaultOutcome.Forbidden,
            401 => AzureKeyVaultOutcome.Unauthenticated,
            429 => AzureKeyVaultOutcome.Throttled,
            400 => AzureKeyVaultOutcome.BadRequest,
            >= 500 or 0 => AzureKeyVaultOutcome.Unavailable,
            _ => AzureKeyVaultOutcome.Failed,
        };

        // A 400 that says the algorithm or key type is not offered is the typed unsupported-algorithm error, not a generic refusal.
        if (outcome == AzureKeyVaultOutcome.BadRequest && e.ErrorCode is { } code && code.Contains("Unsupported", StringComparison.OrdinalIgnoreCase))
        {
            return new AlgorithmNotSupportedException(what, "Azure Key Vault", detail, e);
        }

        return new AzureKeyVaultException(outcome, detail, e.Status, e.ErrorCode, retryAfter, e);
    }

    private static int DigestSize(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA256" => 32,
        "SHA384" => 48,
        "SHA512" => 64,
        _ => 0,
    };

    // SignatureAlgorithm and EncryptionAlgorithm are structs with an implicit conversion from string, so a bare null in a switch arm would be
    // converted by calling their constructor with null; the lookups below therefore return a flag instead of a nullable.
    private bool TryEcAlgorithm(out SignatureAlgorithm algorithm)
    {
        string? name = PublicKey.CurveOid switch
        {
            KnownOids.P256 => "ES256",
            KnownOids.P384 => "ES384",
            KnownOids.P521 => "ES512",
            Secp256k1 => "ES256K",
            _ => null,
        };
        algorithm = name is null ? default : new SignatureAlgorithm(name);
        return name is not null;
    }

    private void RequireSupported(SignatureSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (!Supports(spec))
        {
            throw new AlgorithmNotSupportedException(spec.ToString(), "Azure Key Vault", $"this {PublicKey} key signs RSA PKCS #1 v1.5, RSA-PSS and ECDSA over SHA-256, SHA-384 or SHA-512 digests, and only when its allowed operations include signing");
        }
    }

    private (SignatureAlgorithm Algorithm, byte[] Digest) Prepare(ReadOnlySpan<byte> digest, SignatureSpec spec)
    {
        RequireSupported(spec);
        int size = DigestSize(spec.Hash);
        if (digest.Length != size)
        {
            throw new ArgumentException("The digest does not have the length of the spec's hash.", nameof(digest));
        }

        if (spec.Kind == SignatureKind.Ecdsa)
        {
            _ = TryEcAlgorithm(out SignatureAlgorithm ec);
            int want = ec == SignatureAlgorithm.ES384 ? 48 : ec == SignatureAlgorithm.ES512 ? 64 : 32;
            // FIPS 186-5 §6.4.1: the integer e comes from the leftmost bits of the hash, so a longer digest is cut and a shorter one is the same number with leading zeros;
            // the vault takes a digest of exactly its algorithm's length.
            var fitted = new byte[want];
            if (digest.Length >= want)
            {
                digest[..want].CopyTo(fitted);
            }
            else
            {
                digest.CopyTo(fitted.AsSpan(want - digest.Length));
            }

            return (ec, fitted);
        }

        SignatureAlgorithm alg = (spec.Kind, spec.Hash.Name) switch
        {
            (SignatureKind.RsaPkcs1, "SHA256") => SignatureAlgorithm.RS256,
            (SignatureKind.RsaPkcs1, "SHA384") => SignatureAlgorithm.RS384,
            (SignatureKind.RsaPkcs1, "SHA512") => SignatureAlgorithm.RS512,
            (SignatureKind.RsaPss, "SHA256") => SignatureAlgorithm.PS256,
            (SignatureKind.RsaPss, "SHA384") => SignatureAlgorithm.PS384,
            _ => SignatureAlgorithm.PS512,
        };
        return (alg, digest.ToArray());
    }

    private byte[] Finish(byte[] signature, ReadOnlySpan<byte> digest, SignatureSpec spec)
    {
        byte[]? normalised = Normalise(signature, spec);
        SignatureStatus status = normalised is null ? SignatureStatus.Invalid : spec.VerifyDigest(PublicKey, digest, normalised).Status;
        if (status == SignatureStatus.AlgorithmNotSupported)
        {
            if (!_options.AllowUncheckedSignatures || normalised is null)
            {
                throw new AlgorithmNotSupportedException(spec.ToString(), PlatformName, "the platform cannot check this signature against the key's public key; AzureKeyVaultOptions.AllowUncheckedSignatures releases it unchecked");
            }

            return normalised;
        }

        if (status != SignatureStatus.Valid)
        {
            throw new AzureKeyVaultException(AzureKeyVaultOutcome.BadSignature, "Azure Key Vault returned a signature that does not verify against the key's public key; it was not released.");
        }

        return normalised!;
    }

    private byte[]? Normalise(byte[] signature, SignatureSpec spec)
    {
        if (spec.Kind != SignatureKind.Ecdsa)
        {
            return signature;
        }

        // The vault returns ECDSA as the fixed-width r || s of JWS (RFC 7518 §3.4); X.509 and CMS want the DER SEQUENCE, OpenPGP the two integers, so the
        // conversion is made here, once.
        if (spec.Format == EcdsaSignatureFormat.Rfc4754)
        {
            return signature.Length == 2 * ((PublicKey.KeySizeBits + 7) / 8) ? signature : null;
        }

        int size = (PublicKey.KeySizeBits + 7) / 8;
        if (size == 0 || signature.Length != 2 * size)
        {
            return null;
        }

        return DerWriter.Sequence(DerWriter.UnsignedInteger(signature.AsSpan(0, size)), DerWriter.UnsignedInteger(signature.AsSpan(size)));
    }
}

/// <summary>An RSA key in Azure Key Vault: signs (PKCS #1 v1.5, PSS) and decrypts (OAEP, PKCS #1 v1.5) inside the vault.</summary>
public sealed class AzureKeyVaultRsaKey : AzureKeyVaultKey, IRsaKey
{
    internal AzureKeyVaultRsaKey(Uri keyId, string name, string? version, PublicKeyInfo publicKey, bool hsm, KeyCapabilities caps, CryptographyClient client, AzureKeyVaultOptions options)
        : base(keyId, name, version, publicKey, hsm, caps, client, options)
    {
    }

    private static bool TryAlgorithm(DecryptionSpec spec, out EncryptionAlgorithm algorithm)
    {
        string? name = null;
        if (spec.Kind == DecryptionKind.RsaOaep && spec.Hash == HashAlgorithmName.SHA1)
        {
            name = "RSA-OAEP";
        }
        else if (spec.Kind == DecryptionKind.RsaOaep && spec.Hash == HashAlgorithmName.SHA256)
        {
            name = "RSA-OAEP-256";
        }
        else if (spec.Kind == DecryptionKind.RsaPkcs1)
        {
            name = "RSA1_5";
        }

        algorithm = name is null ? default : new EncryptionAlgorithm(name);
        return name is not null;
    }

    /// <summary>True for RSAES-OAEP with SHA-1 or SHA-256 and RSAES-PKCS1-v1_5, when the key allows decryption. The service offers no OAEP with SHA-384 or SHA-512.</summary>
    public bool Supports(DecryptionSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        return (Capabilities & KeyCapabilities.Decrypt) != 0 && TryAlgorithm(spec, out _);
    }

    /// <summary>
    /// Decrypts in the vault. A failure of the padding check comes back as <see cref="AzureKeyVaultException"/> with <see cref="AzureKeyVaultOutcome.BadRequest"/>:
    /// the service tells the caller, which makes PKCS #1 v1.5 decryption an oracle for whoever can see the error, so a protocol that decrypts untrusted
    /// PKCS #1 v1.5 data must hide it (CMS and OpenPGP decryption in OneCrypto do).
    /// </summary>
    /// <exception cref="AlgorithmNotSupportedException">The scheme is not one the service offers, or the key does not allow decryption.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec) => DecryptCore(ciphertext, Require(spec));

    /// <inheritdoc cref="Decrypt" />
    public ValueTask<byte[]> DecryptAsync(ReadOnlyMemory<byte> ciphertext, DecryptionSpec spec, CancellationToken cancellationToken = default) =>
        DecryptCoreAsync(ciphertext, Require(spec), cancellationToken);

    private EncryptionAlgorithm Require(DecryptionSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (!Supports(spec))
        {
            throw new AlgorithmNotSupportedException(spec.ToString(), "Azure Key Vault", "the service decrypts RSAES-OAEP (SHA-1, SHA-256) and RSAES-PKCS1-v1_5, with a key that allows decryption");
        }

        _ = TryAlgorithm(spec, out EncryptionAlgorithm algorithm);
        return algorithm;
    }
}

/// <summary>An elliptic-curve key in Azure Key Vault (P-256, P-384, P-521): signs with ECDSA inside the vault. The service offers no key agreement, so there is no <see cref="IAgreementKey"/>.</summary>
public sealed class AzureKeyVaultEcKey : AzureKeyVaultKey
{
    internal AzureKeyVaultEcKey(Uri keyId, string name, string? version, PublicKeyInfo publicKey, bool hsm, KeyCapabilities caps, CryptographyClient client, AzureKeyVaultOptions options)
        : base(keyId, name, version, publicKey, hsm, caps, client, options)
    {
    }
}
