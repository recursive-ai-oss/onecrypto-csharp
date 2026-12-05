using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>HKDF-SHA-256 helpers used by every age recipient type (C2SP age: the hash used with HKDF is always SHA-256).</summary>
internal static class AgeKdf
{
    /// <summary>
    /// HKDF-SHA-256 (RFC 5869) of at most 32 output bytes, built on HMAC so that an empty input keying material works on every platform
    /// (the platform's HKDF rejects it on some).
    /// </summary>
    public static byte[] Derive(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length = 32)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, 32);
        ReadOnlySpan<byte> key = salt.IsEmpty ? new byte[32] : salt;
        byte[] prk = HMACSHA256.HashData(key, ikm);
        byte[] t = HMACSHA256.HashData(prk, (ReadOnlySpan<byte>)[.. info, (byte)1]);
        CryptographicOperations.ZeroMemory(prk);
        return length == 32 ? t : t.AsSpan(0, length).ToArray();
    }

    private static readonly byte[] ZeroNonce = new byte[12];

    /// <summary>Seals a 16-byte file key under a wrap key with the all-zero nonce the native recipient types use.</summary>
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> fileKey)
    {
        byte[] body = new byte[fileKey.Length + 16];
        PlatformAead.ChaCha20Poly1305Encrypt(key, ZeroNonce, fileKey, body.AsSpan(0, fileKey.Length), body.AsSpan(fileKey.Length), default);
        return body;
    }

    /// <summary>Opens a 32-byte stanza body. Returns null when authentication fails.</summary>
    public static byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> body)
    {
        if (body.Length != 32)
        {
            return null;
        }

        byte[] fileKey = new byte[16];
        if (!PlatformAead.ChaCha20Poly1305TryDecrypt(key, ZeroNonce, body[..16], body[16..], fileKey, default))
        {
            return null;
        }

        return fileKey;
    }
}

/// <summary>Something a file key can be wrapped to: an age recipient (C2SP age, "Native recipient types").</summary>
public abstract class AgeRecipient
{
    /// <summary>Wraps the 16-byte file key into one or more recipient stanzas.</summary>
    public abstract IReadOnlyList<AgeStanza> Wrap(ReadOnlySpan<byte> fileKey);

    /// <summary>True when this recipient type must be the only recipient of a file (a passphrase), and the file must not mix it with others.</summary>
    public virtual bool RequiresSoleRecipient => false;

    /// <summary>
    /// True for recipients that are not quantum-resistant. A file addressed to a post-quantum recipient should not also be
    /// addressed to one of these, since the classical recipient would undo the protection.
    /// </summary>
    public virtual bool IsQuantumVulnerable => true;

    /// <summary>Reads an <c>age1…</c> or <c>age1pq1…</c> recipient, or an OpenSSH <c>ssh-ed25519</c>/<c>ssh-rsa</c> public key line.</summary>
    /// <exception cref="AgeException">The text is not a supported recipient.</exception>
    public static AgeRecipient Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string t = text.Trim();
        if (t.StartsWith("ssh-", StringComparison.Ordinal))
        {
            return AgeSshRecipient.Parse(t);
        }

        if (!AgeBech32.TryDecode(t, out string hrp, out byte[] data))
        {
            throw new AgeException(AgeError.KeyMalformed, "the recipient is not a valid Bech32 string");
        }

        if (hrp == "age" && data.Length == 32 && AgeBech32.IsLower(t))
        {
            return new AgeX25519Recipient(data);
        }

        if (hrp == "age1pq" && data.Length == AgeHybridRecipient.PublicKeySize && AgeBech32.IsLower(t))
        {
            return new AgeHybridRecipient(data);
        }

        throw new AgeException(AgeError.KeyMalformed, "the recipient type or length is not supported");
    }

    /// <summary>Reads a recipient, returning false instead of throwing.</summary>
    public static bool TryParse(string text, out AgeRecipient? recipient)
    {
        try
        {
            recipient = Parse(text);
            return true;
        }
        catch (Exception e) when (e is AgeException or ArgumentException or FormatException)
        {
            recipient = null;
            return false;
        }
    }
}

/// <summary>Something that can unwrap a file key: an age identity.</summary>
public abstract class AgeIdentity : IDisposable
{
    /// <summary>
    /// Looks for a stanza addressed to this identity and unwraps the file key. Returns null when no stanza is addressed to this
    /// identity or none authenticates under it.
    /// </summary>
    /// <exception cref="AgeException">A stanza of this identity's type is malformed (the header is rejected).</exception>
    public abstract byte[]? Unwrap(IReadOnlyList<AgeStanza> stanzas);

    /// <summary>Releases key material.</summary>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>Releases key material held by a derived identity.</summary>
    /// <param name="disposing">True when called from <see cref="Dispose()"/>.</param>
    protected virtual void Dispose(bool disposing)
    {
    }

    /// <summary>
    /// Reads an identity file: one <c>AGE-SECRET-KEY-1…</c> or <c>AGE-SECRET-KEY-PQ-1…</c> identity per line, with <c>#</c> comments and
    /// blank lines ignored, or an unencrypted OpenSSH private key.
    /// </summary>
    /// <exception cref="AgeException">An identity is malformed.</exception>
    public static IReadOnlyList<AgeIdentity> ParseFile(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Contains("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
        {
            return [AgeSshIdentity.FromPem(text)];
        }

        var list = new List<AgeIdentity>();
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            list.Add(Parse(line));
        }

        return list;
    }

    /// <summary>Reads one <c>AGE-SECRET-KEY-1…</c> (X25519) or <c>AGE-SECRET-KEY-PQ-1…</c> (post-quantum hybrid) identity.</summary>
    /// <exception cref="AgeException">The text is not a supported identity.</exception>
    public static AgeIdentity Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string t = text.Trim();
        if (!AgeBech32.TryDecode(t, out string hrp, out byte[] data) || !AgeBech32.IsUpper(t) || data.Length != 32)
        {
            throw new AgeException(AgeError.KeyMalformed, "the identity is not a valid Bech32 string of 32 bytes");
        }

        try
        {
            return hrp switch
            {
                "age-secret-key-" => new AgeX25519Identity(data),
                "age-secret-key-pq-" => new AgeHybridIdentity(data),
                _ => throw new AgeException(AgeError.KeyMalformed, "the identity type is not supported"),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}

/// <summary>An X25519 recipient (<c>age1…</c>): C2SP age, "The X25519 recipient type".</summary>
public sealed class AgeX25519Recipient : AgeRecipient
{
    private readonly byte[] _public;

    /// <summary>Creates a recipient from a 32-byte X25519 public key.</summary>
    public AgeX25519Recipient(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != 32)
        {
            throw new ArgumentException("An X25519 public key is 32 bytes.", nameof(publicKey));
        }

        _public = publicKey.ToArray();
    }

    /// <summary>The 32-byte public key.</summary>
    public ReadOnlyMemory<byte> PublicKey => _public;

    /// <inheritdoc/>
    public override IReadOnlyList<AgeStanza> Wrap(ReadOnlySpan<byte> fileKey)
    {
        using X25519PrivateKey eph = X25519PrivateKey.Generate();
        byte[] share = eph.PublicKey.ToArray();
        byte[] shared = new byte[32];
        if (!eph.TryDeriveSharedSecret(X25519PublicKey.FromBytes(_public), shared))
        {
            throw new AgeException(AgeError.KeyMalformed, "the recipient is a low-order point");
        }

        byte[] wrapKey = AgeKdf.Derive(shared, [.. share, .. _public], "age-encryption.org/v1/X25519"u8);
        byte[] body = AgeKdf.Seal(wrapKey, fileKey);
        CryptographicOperations.ZeroMemory(shared);
        CryptographicOperations.ZeroMemory(wrapKey);
        return [new AgeStanza(["X25519", AgeBase64.Encode(share)], body)];
    }

    /// <summary>The Bech32 form, <c>age1…</c>.</summary>
    public override string ToString() => AgeBech32.Encode("age", _public);
}

/// <summary>An X25519 identity (<c>AGE-SECRET-KEY-1…</c>).</summary>
public sealed class AgeX25519Identity : AgeIdentity
{
    private readonly X25519PrivateKey _key;

    /// <summary>Creates an identity from a 32-byte secret.</summary>
    public AgeX25519Identity(ReadOnlySpan<byte> secret) => _key = X25519PrivateKey.FromBytes(secret);

    /// <summary>Generates a new identity from the system's random source.</summary>
    public static AgeX25519Identity Generate()
    {
        byte[] s = RandomNumberGenerator.GetBytes(32);
        try
        {
            return new AgeX25519Identity(s);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(s);
        }
    }

    /// <summary>The matching recipient.</summary>
    public AgeX25519Recipient Recipient => new(_key.PublicKey.ToArray());

    /// <inheritdoc/>
    public override byte[]? Unwrap(IReadOnlyList<AgeStanza> stanzas)
    {
        foreach (AgeStanza s in stanzas)
        {
            if (s.Type != "X25519")
            {
                continue;
            }

            // C2SP age: exactly two arguments, a canonical 32-byte share, and a 32-byte body.
            if (s.Arguments.Count != 2 || !AgeBase64.TryDecode(s.Arguments[1], out byte[] share) || share.Length != 32)
            {
                throw new AgeException(AgeError.HeaderMalformed, "an X25519 stanza is malformed");
            }

            if (s.Body.Length != 32)
            {
                throw new AgeException(AgeError.HeaderMalformed, "an X25519 stanza body is not 32 bytes");
            }

            byte[] shared = new byte[32];
            if (!_key.TryDeriveSharedSecret(X25519PublicKey.FromBytes(share), shared))
            {
                throw new AgeException(AgeError.HeaderMalformed, "an X25519 share is a low-order point");
            }

            byte[] wrapKey = AgeKdf.Derive(shared, [.. share, .. _key.PublicKey.ToArray()], "age-encryption.org/v1/X25519"u8);
            byte[]? fileKey = AgeKdf.Open(wrapKey, s.Body.Span);
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(wrapKey);
            if (fileKey is not null)
            {
                return fileKey;
            }
        }

        return null;
    }

    /// <summary>The Bech32 form, <c>AGE-SECRET-KEY-1…</c>.</summary>
    public override string ToString()
    {
        byte[] s = new byte[32];
        _key.Export(s);
        string r = AgeBech32.Encode("AGE-SECRET-KEY-", s).ToUpperInvariant();
        CryptographicOperations.ZeroMemory(s);
        return r;
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _key.Dispose();
        }

        base.Dispose(disposing);
    }
}

/// <summary>A passphrase recipient: C2SP age, "The scrypt recipient type".</summary>
public sealed class AgeScryptRecipient : AgeRecipient
{
    private readonly byte[] _passphrase;

    /// <summary>The default work factor: scrypt N = 2^18.</summary>
    public const int DefaultWorkFactor = 18;

    /// <summary>Creates a passphrase recipient.</summary>
    /// <param name="passphrase">The passphrase, UTF-8 encoded for scrypt.</param>
    /// <param name="workFactor">log2 of the scrypt N, 1 to 30.</param>
    public AgeScryptRecipient(string passphrase, int workFactor = DefaultWorkFactor)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        ArgumentOutOfRangeException.ThrowIfLessThan(workFactor, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(workFactor, 30);
        _passphrase = Encoding.UTF8.GetBytes(passphrase);
        WorkFactor = workFactor;
    }

    /// <summary>log2 of the scrypt N used when wrapping.</summary>
    public int WorkFactor { get; }

    /// <inheritdoc/>
    public override bool RequiresSoleRecipient => true;

    /// <inheritdoc/>
    public override IReadOnlyList<AgeStanza> Wrap(ReadOnlySpan<byte> fileKey)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] wrapKey = AgeScryptIdentity.Stretch(_passphrase, salt, WorkFactor, AgeScryptIdentity.WideLimits);
        byte[] body = AgeKdf.Seal(wrapKey, fileKey);
        CryptographicOperations.ZeroMemory(wrapKey);
        return [new AgeStanza(["scrypt", AgeBase64.Encode(salt), WorkFactor.ToString(System.Globalization.CultureInfo.InvariantCulture)], body)];
    }
}

/// <summary>A passphrase identity. It only accepts a file whose single stanza is a passphrase stanza.</summary>
public sealed class AgeScryptIdentity : AgeIdentity
{
    private readonly byte[] _passphrase;

    /// <summary>Creates a passphrase identity.</summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <param name="maxWorkFactor">The largest log2(N) accepted from a file, 22 by default (a file's cost is chosen by its sender).</param>
    public AgeScryptIdentity(string passphrase, int maxWorkFactor = 22)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        // 1 << 30 is the largest N the scrypt implementation takes; a larger limit would only wrap the shift.
        ArgumentOutOfRangeException.ThrowIfLessThan(maxWorkFactor, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxWorkFactor, 30);
        _passphrase = Encoding.UTF8.GetBytes(passphrase);
        MaxWorkFactor = maxWorkFactor;
    }

    /// <summary>The largest work factor this identity will run.</summary>
    public int MaxWorkFactor { get; }

    // The sender picks the work factor; the identity bounds it with MaxWorkFactor, so the generic memory cap is lifted here.
    internal static readonly KdfLimits WideLimits = new() { MaxScryptWork = 1L << 40, MaxMemoryBytes = 1L << 40 };

    internal static byte[] Stretch(byte[] passphrase, byte[] salt, int workFactor, KdfLimits limits)
    {
        byte[] s = [.. "age-encryption.org/v1/scrypt"u8, .. salt];
        byte[] key = new byte[32];
        Scrypt.DeriveKey(passphrase, s, 1 << workFactor, 8, 1, key, limits);
        return key;
    }

    /// <inheritdoc/>
    public override byte[]? Unwrap(IReadOnlyList<AgeStanza> stanzas)
    {
        if (!stanzas.Any(s => s.Type == "scrypt"))
        {
            return null;
        }

        // C2SP age: a passphrase stanza must be the only stanza, so that passphrase encryption keeps its authentication meaning.
        if (stanzas.Count != 1)
        {
            throw new AgeException(AgeError.HeaderMalformed, "a passphrase stanza is mixed with other stanzas");
        }

        AgeStanza s = stanzas[0];
        if (s.Arguments.Count != 3 || !AgeBase64.TryDecode(s.Arguments[1], out byte[] salt) || salt.Length != 16)
        {
            throw new AgeException(AgeError.HeaderMalformed, "a passphrase stanza is malformed");
        }

        string w = s.Arguments[2];
        if (w.Length == 0 || w[0] is < '1' or > '9' || w.Any(c => c is < '0' or > '9') || w.Length > 9)
        {
            throw new AgeException(AgeError.HeaderMalformed, "the work factor is not a decimal number without leading zeroes");
        }

        int wf = int.Parse(w, System.Globalization.CultureInfo.InvariantCulture);
        if (s.Body.Length != 32)
        {
            throw new AgeException(AgeError.HeaderMalformed, "a passphrase stanza body is not 32 bytes");
        }

        if (wf > MaxWorkFactor)
        {
            throw new AgeException(AgeError.LimitExceeded, "the passphrase work factor exceeds the limit");
        }

        byte[] key = Stretch(_passphrase, salt, wf, AgeScryptIdentity.WideLimits);
        byte[]? fileKey = AgeKdf.Open(key, s.Body.Span);
        CryptographicOperations.ZeroMemory(key);
        return fileKey;
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CryptographicOperations.ZeroMemory(_passphrase);
        }

        base.Dispose(disposing);
    }
}
