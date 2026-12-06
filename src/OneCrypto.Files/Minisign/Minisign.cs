using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>What went wrong while reading a minisign or signify file.</summary>
public enum SignifyFormatError
{
    /// <summary>The file does not follow the layout (comment lines, base64 lines).</summary>
    Malformed,

    /// <summary>The signature algorithm field is not one this library supports.</summary>
    UnsupportedAlgorithm,

    /// <summary>The secret key is protected and the passphrase is wrong, or the key is damaged.</summary>
    WrongPasswordOrCorrupt,

    /// <summary>The key derivation cost exceeds the limit.</summary>
    LimitExceeded,
}

/// <summary>Raised for a malformed minisign or signify public key, signature or secret key.</summary>
public sealed class MinisignFormatException : FormatException
{
    /// <summary>Creates an exception.</summary>
    public MinisignFormatException(SignifyFormatError error, string message)
        : base(message) => Error = error;

    /// <summary>Creates an exception with no details.</summary>
    public MinisignFormatException()
        : this(SignifyFormatError.Malformed, "malformed minisign or signify data") { }

    /// <summary>Creates an exception with a message.</summary>
    public MinisignFormatException(string message)
        : this(SignifyFormatError.Malformed, message) { }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public MinisignFormatException(string message, Exception innerException)
        : base(message, innerException) { }

    /// <summary>The kind of failure.</summary>
    public SignifyFormatError Error { get; }
}

/// <summary>The two-line text files minisign and signify use: an untrusted comment line and a base64 line (and, for minisign signatures, two more).</summary>
internal static class SignifyText
{
    public const string UntrustedPrefix = "untrusted comment: ";
    public const string TrustedPrefix = "trusted comment: ";

    public static string[] Lines(string text)
    {
        // A trailing line break is normal; CRLF is accepted.
        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int n = lines.Length;
        while (n > 0 && lines[n - 1].Length == 0)
        {
            n--;
        }

        return lines[..n];
    }

    public static string Comment(string line, string prefix)
    {
        if (!line.StartsWith(prefix, StringComparison.Ordinal))
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, $"expected a line starting with \"{prefix}\"");
        }

        // A carriage return left after CRLF was normalised is a bare one inside the comment. It cannot survive a write and re-read
        // (a trailing one would merge with the line break), and the trusted comment is signed byte for byte, so it is refused.
        if (line.Contains('\r', StringComparison.Ordinal))
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a comment contains a bare carriage return");
        }

        return line[prefix.Length..];
    }

    public static byte[] Base64(string line, int length)
    {
        byte[] b;
        try
        {
            b = Convert.FromBase64String(line);
        }
        catch (FormatException)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "the base64 line is not valid base64");
        }

        if (b.Length != length)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, $"the decoded line is {b.Length} bytes, expected {length}");
        }

        return b;
    }
}

/// <summary>A minisign public key: Ed25519 plus an 8-byte key id (the minisign documentation, "Public key format").</summary>
public sealed class MinisignPublicKey
{
    private readonly byte[] _keyId;
    private readonly byte[] _key;

    /// <summary>Creates a public key.</summary>
    /// <param name="keyId">The 8-byte key id.</param>
    /// <param name="publicKey">The 32-byte Ed25519 public key.</param>
    /// <param name="comment">The untrusted comment.</param>
    public MinisignPublicKey(ReadOnlySpan<byte> keyId, ReadOnlySpan<byte> publicKey, string? comment = null)
    {
        if (keyId.Length != 8 || publicKey.Length != 32)
        {
            throw new ArgumentException("A key id is 8 bytes and an Ed25519 public key 32.");
        }

        _keyId = keyId.ToArray();
        _key = publicKey.ToArray();
        Comment = comment ?? "minisign public key " + Convert.ToHexString(keyId.ToArray().Reverse().ToArray());
    }

    /// <summary>The 8-byte key id.</summary>
    public ReadOnlyMemory<byte> KeyId => _keyId;

    /// <summary>The 32-byte Ed25519 public key.</summary>
    public ReadOnlyMemory<byte> PublicKey => _key;

    /// <summary>The untrusted comment line.</summary>
    public string Comment { get; }

    /// <summary>Reads a public key file (two lines) or the bare base64 line (<c>RWQ…</c>) that <c>minisign -V -P</c> takes.</summary>
    /// <exception cref="MinisignFormatException">The text is malformed.</exception>
    public static MinisignPublicKey Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string[] lines = SignifyText.Lines(text.Trim());
        string comment = "minisign public key";
        string b64;
        if (lines.Length == 1)
        {
            b64 = lines[0].Trim();
        }
        else if (lines.Length == 2)
        {
            comment = SignifyText.Comment(lines[0], SignifyText.UntrustedPrefix);
            b64 = lines[1].Trim();
        }
        else
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a public key has an optional comment line and one key line");
        }

        byte[] b = SignifyText.Base64(b64, 42);
        if (b[0] != (byte)'E' || b[1] != (byte)'d')
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the public key algorithm is not Ed");
        }

        return new MinisignPublicKey(b.AsSpan(2, 8), b.AsSpan(10, 32), comment);
    }

    /// <summary>Reads a public key, returning false instead of throwing.</summary>
    public static bool TryParse(string text, out MinisignPublicKey? key)
    {
        try
        {
            key = Parse(text);
            return true;
        }
        catch (MinisignFormatException)
        {
            key = null;
            return false;
        }
    }

    /// <summary>The key file text.</summary>
    public override string ToString() => $"{SignifyText.UntrustedPrefix}{Comment}\n{Base64Line()}\n";

    /// <summary>The bare base64 line.</summary>
    public string Base64Line() => Convert.ToBase64String([(byte)'E', (byte)'d', .. _keyId, .. _key]);
}

/// <summary>A minisign signature file: signature over the (pre-hashed) data, plus a signed trusted comment.</summary>
public sealed class MinisignSignature
{
    internal MinisignSignature(string untrustedComment, bool prehashed, byte[] keyId, byte[] signature, string trustedComment, byte[] globalSignature)
    {
        UntrustedComment = untrustedComment;
        Prehashed = prehashed;
        KeyId = keyId;
        Signature = signature;
        TrustedComment = trustedComment;
        GlobalSignature = globalSignature;
    }

    /// <summary>The untrusted comment: free text anyone can change.</summary>
    public string UntrustedComment { get; }

    /// <summary>True for the <c>ED</c> format (signature over BLAKE2b-512 of the data), false for legacy <c>Ed</c> (over the data itself).</summary>
    public bool Prehashed { get; }

    /// <summary>The 8-byte id of the signing key.</summary>
    public ReadOnlyMemory<byte> KeyId { get; }

    /// <summary>The 64-byte signature over the data or its hash.</summary>
    public ReadOnlyMemory<byte> Signature { get; }

    /// <summary>The trusted comment: covered by <see cref="GlobalSignature"/>.</summary>
    public string TrustedComment { get; }

    /// <summary>The 64-byte signature over the signature and the trusted comment.</summary>
    public ReadOnlyMemory<byte> GlobalSignature { get; }

    /// <summary>Reads a signature file (four lines).</summary>
    /// <exception cref="MinisignFormatException">The text is malformed.</exception>
    public static MinisignSignature Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string[] lines = SignifyText.Lines(text);
        if (lines.Length != 4)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a signature file has four lines");
        }

        string untrusted = SignifyText.Comment(lines[0], SignifyText.UntrustedPrefix);
        byte[] b = SignifyText.Base64(lines[1], 74);
        string trusted = SignifyText.Comment(lines[2], SignifyText.TrustedPrefix);
        byte[] global = SignifyText.Base64(lines[3], 64);
        bool pre;
        if (b[0] == (byte)'E' && b[1] == (byte)'D')
        {
            pre = true;
        }
        else if (b[0] == (byte)'E' && b[1] == (byte)'d')
        {
            pre = false;
        }
        else
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the signature algorithm is not Ed or ED");
        }

        return new MinisignSignature(untrusted, pre, b[2..10], b[10..74], trusted, global);
    }

    /// <summary>Reads a signature file, returning false instead of throwing.</summary>
    public static bool TryParse(string text, out MinisignSignature? signature)
    {
        try
        {
            signature = Parse(text);
            return true;
        }
        catch (MinisignFormatException)
        {
            signature = null;
            return false;
        }
    }

    /// <summary>The signature file text.</summary>
    public override string ToString() =>
        $"{SignifyText.UntrustedPrefix}{UntrustedComment}\n{Convert.ToBase64String([(byte)'E', (byte)(Prehashed ? 'D' : 'd'), .. KeyId.Span, .. Signature.Span])}\n{SignifyText.TrustedPrefix}{TrustedComment}\n{Convert.ToBase64String(GlobalSignature.Span)}\n";
}

/// <summary>The outcome of checking a minisign signature.</summary>
public enum MinisignStatus
{
    /// <summary>The signature and the trusted comment verify under the key.</summary>
    Valid,

    /// <summary>The signature's key id differs from the public key's.</summary>
    KeyIdMismatch,

    /// <summary>The signature over the data does not verify.</summary>
    SignatureInvalid,

    /// <summary>The data signature verifies but the trusted comment's signature does not.</summary>
    TrustedCommentInvalid,

    /// <summary>The signature uses the legacy non-hashed format and the caller did not allow it.</summary>
    LegacyNotAllowed,
}

/// <summary>The structured result of verifying a minisign signature.</summary>
/// <param name="Status">The verdict.</param>
/// <param name="Prehashed">True when the signature covers the BLAKE2b-512 hash of the data.</param>
/// <param name="TrustedComment">The trusted comment, meaningful only when <paramref name="Status"/> is <see cref="MinisignStatus.Valid"/>.</param>
/// <param name="Reason">A short explanation of the verdict.</param>
public sealed record MinisignVerification(MinisignStatus Status, bool Prehashed, string TrustedComment, string Reason)
{
    /// <summary>True when <see cref="Status"/> is <see cref="MinisignStatus.Valid"/>.</summary>
    public bool IsValid => Status == MinisignStatus.Valid;
}

/// <summary>An Ed25519 minisign secret key, optionally protected by a passphrase through scrypt.</summary>
public sealed class MinisignSecretKey : IDisposable
{
    // The sensitive parameters minisign uses by default: crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_SENSITIVE and MEMLIMIT_SENSITIVE.
    private const ulong SensitiveOps = 33554432;
    private const ulong SensitiveMem = 1073741824;

    private readonly byte[] _seed;
    private readonly byte[] _public;

    private MinisignSecretKey(byte[] keyId, byte[] seed, byte[] publicKey)
    {
        KeyId = keyId;
        _seed = seed;
        _public = publicKey;
    }

    /// <summary>The 8-byte key id.</summary>
    public byte[] KeyId { get; }

    /// <summary>The matching public key.</summary>
    public MinisignPublicKey PublicKey => new(KeyId, _public);

    /// <summary>Generates a key pair. A non-empty passphrase protects the saved key with scrypt (minisign's sensitive cost).</summary>
    public static MinisignSecretKey Generate()
    {
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        byte[] pub = new byte[32];
        Ed25519.DerivePublicKey(seed, pub);
        return new MinisignSecretKey(RandomNumberGenerator.GetBytes(8), seed, pub);
    }

    private static (int N, int R, int P) PickParams(ulong ops, ulong mem)
    {
        // The scryptsalsa208sha256 parameter choice: r = 8, then N and p from the operation and memory limits.
        const int r = 8;
        ops = Math.Max(ops, 32768);
        int log2;
        int p;
        if (ops < mem / 32)
        {
            p = 1;
            ulong maxN = ops / (r * 4);
            for (log2 = 1; log2 < 63; log2++)
            {
                if ((1UL << log2) > maxN / 2)
                {
                    break;
                }
            }
        }
        else
        {
            ulong maxN = mem / (r * 128);
            for (log2 = 1; log2 < 63; log2++)
            {
                if ((1UL << log2) > maxN / 2)
                {
                    break;
                }
            }

            ulong maxRp = Math.Min((ops / 4) / (1UL << log2), 0x3fffffff);
            p = (int)(maxRp / r);
        }

        if (log2 > 30)
        {
            // The cost parameters come from the file; a work factor that does not fit an int is over every limit.
            throw new MinisignFormatException(SignifyFormatError.LimitExceeded, "the key derivation cost in the file is larger than any implementation can run");
        }

        return (1 << log2, r, Math.Max(p, 1));
    }

    private static byte[] Checksum(ReadOnlySpan<byte> keyId, ReadOnlySpan<byte> secret64)
    {
        var b = new Blake2b(32);
        b.Update("Ed"u8);
        b.Update(keyId);
        b.Update(secret64);
        byte[] r = new byte[32];
        b.Finish(r);
        return r;
    }

    /// <summary>Reads a secret key file and opens it with the passphrase (ignored for an unprotected key).</summary>
    /// <param name="text">The key file.</param>
    /// <param name="passphrase">The passphrase, UTF-8 encoded for scrypt.</param>
    /// <param name="limits">Bounds on the scrypt cost a file may demand; <see cref="KdfLimits.Default"/> by default.</param>
    /// <exception cref="MinisignFormatException">The file is malformed, the passphrase is wrong, or the cost exceeds the limits.</exception>
    public static MinisignSecretKey Parse(string text, string passphrase, KdfLimits? limits = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        string[] lines = SignifyText.Lines(text);
        if (lines.Length != 2)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a secret key file has two lines");
        }

        _ = SignifyText.Comment(lines[0], SignifyText.UntrustedPrefix);
        byte[] b = SignifyText.Base64(lines[1].Trim(), 6 + 32 + 16 + 104);
        if (b[0] != (byte)'E' || b[1] != (byte)'d' || b[4] != (byte)'B' || b[5] != (byte)'2')
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the secret key algorithms are not Ed and B2");
        }

        byte[] data = b[54..];
        bool protectedKey = b[2] == (byte)'S' && b[3] == (byte)'c';
        if (!protectedKey && (b[2] != 0 || b[3] != 0))
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the key derivation algorithm is not Sc");
        }

        if (protectedKey)
        {
            ulong ops = BitConverter.ToUInt64(b, 38);
            ulong mem = BitConverter.ToUInt64(b, 46);
            (int n, int r, int p) = PickParams(ops, mem);
            byte[] stream = new byte[104];
            try
            {
                Scrypt.DeriveKey(Encoding.UTF8.GetBytes(passphrase), b.AsSpan(6, 32), n, r, p, stream, limits);
            }
            catch (KdfLimitExceededException e)
            {
                throw new MinisignFormatException(SignifyFormatError.LimitExceeded, e.Message);
            }

            for (int i = 0; i < 104; i++)
            {
                data[i] ^= stream[i];
            }

            CryptographicOperations.ZeroMemory(stream);
        }

        byte[] keyId = data[..8];
        byte[] sk = data[8..72];
        byte[] chk = data[72..104];
        byte[] expect = Checksum(keyId, sk);
        // An unprotected key written by minisign has an all-zero checksum field; a protected key always checks out.
        bool zeroChecksum = !protectedKey && !chk.Any(x => x != 0);
        if (!zeroChecksum && !CryptographicOperations.FixedTimeEquals(expect, chk))
        {
            throw new MinisignFormatException(SignifyFormatError.WrongPasswordOrCorrupt, "the passphrase is wrong or the key file is damaged");
        }

        byte[] seed = sk[..32];
        byte[] pub = new byte[32];
        Ed25519.DerivePublicKey(seed, pub);
        if (!CryptographicOperations.FixedTimeEquals(pub, sk.AsSpan(32, 32)))
        {
            throw new MinisignFormatException(SignifyFormatError.WrongPasswordOrCorrupt, "the key's public half does not match its secret half");
        }

        CryptographicOperations.ZeroMemory(sk);
        return new MinisignSecretKey(keyId, seed, pub);
    }

    /// <summary>The key file text. With a non-empty passphrase the secret is encrypted with scrypt at minisign's default cost.</summary>
    public string ToFile(string passphrase)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        byte[] sk = [.. _seed, .. _public];
        byte[] data = [.. KeyId, .. sk, .. Checksum(KeyId, sk)];
        byte[] header = new byte[6 + 32 + 16];
        header[0] = (byte)'E';
        header[1] = (byte)'d';
        header[4] = (byte)'B';
        header[5] = (byte)'2';
        if (passphrase.Length > 0)
        {
            header[2] = (byte)'S';
            header[3] = (byte)'c';
            RandomNumberGenerator.Fill(header.AsSpan(6, 32));
            BitConverter.TryWriteBytes(header.AsSpan(38, 8), SensitiveOps);
            BitConverter.TryWriteBytes(header.AsSpan(46, 8), SensitiveMem);
            (int n, int r, int p) = PickParams(SensitiveOps, SensitiveMem);
            byte[] stream = new byte[104];
            Scrypt.DeriveKey(Encoding.UTF8.GetBytes(passphrase), header.AsSpan(6, 32), n, r, p, stream, new KdfLimits { MaxScryptWork = 1L << 40, MaxMemoryBytes = 1L << 40 });
            for (int i = 0; i < 104; i++)
            {
                data[i] ^= stream[i];
            }

            CryptographicOperations.ZeroMemory(stream);
        }

        CryptographicOperations.ZeroMemory(sk);
        return $"{SignifyText.UntrustedPrefix}minisign encrypted secret key\n{Convert.ToBase64String([.. header, .. data])}\n";
    }

    /// <summary>Signs data in the pre-hashed (<c>ED</c>) format: Ed25519 over BLAKE2b-512 of the data, then over the signature and the trusted comment.</summary>
    /// <param name="data">The data.</param>
    /// <param name="trustedComment">The trusted comment, signed with the data; one line, no line breaks.</param>
    /// <param name="untrustedComment">The untrusted comment.</param>
    public MinisignSignature Sign(Stream data, string trustedComment, string? untrustedComment = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        return SignHash(MinisignVerifier.Hash(data), trustedComment, untrustedComment);
    }

    /// <summary>Signs a buffer in the pre-hashed format.</summary>
    public MinisignSignature Sign(ReadOnlySpan<byte> data, string trustedComment, string? untrustedComment = null)
    {
        var h = new Blake2b(64);
        h.Update(data);
        byte[] hash = new byte[64];
        h.Finish(hash);
        return SignHash(hash, trustedComment, untrustedComment);
    }

    private MinisignSignature SignHash(byte[] hash, string trustedComment, string? untrustedComment)
    {
        if (trustedComment.Contains('\n', StringComparison.Ordinal) || trustedComment.Contains('\r', StringComparison.Ordinal))
        {
            throw new ArgumentException("A trusted comment is one line.", nameof(trustedComment));
        }

        byte[] sig = new byte[64];
        Ed25519.TrySign(_seed, hash, sig, out _);
        byte[] gm = [.. sig, .. Encoding.UTF8.GetBytes(trustedComment)];
        byte[] global = new byte[64];
        Ed25519.TrySign(_seed, gm, global, out _);
        return new MinisignSignature(untrustedComment ?? "signature from minisign secret key", true, KeyId, sig, trustedComment, global);
    }

    /// <summary>Zeroes the secret.</summary>
    public void Dispose() => CryptographicOperations.ZeroMemory(_seed);
}

/// <summary>Checks minisign signatures.</summary>
public static class MinisignVerifier
{
    internal static byte[] Hash(Stream data)
    {
        var h = new Blake2b(64);
        byte[] buf = new byte[81920];
        int n;
        while ((n = data.Read(buf, 0, buf.Length)) > 0)
        {
            h.Update(buf.AsSpan(0, n));
        }

        byte[] r = new byte[64];
        h.Finish(r);
        return r;
    }

    private static MinisignVerification Check(MinisignPublicKey key, MinisignSignature sig, byte[] message, bool allowLegacy)
    {
        if (!sig.KeyId.Span.SequenceEqual(key.KeyId.Span))
        {
            return new MinisignVerification(MinisignStatus.KeyIdMismatch, sig.Prehashed, string.Empty, "the signature was made by a key with a different id");
        }

        if (!sig.Prehashed && !allowLegacy)
        {
            return new MinisignVerification(MinisignStatus.LegacyNotAllowed, false, string.Empty, "the signature is in the legacy format that signs the data directly");
        }

        if (!Ed25519.Verify(key.PublicKey.Span, message, sig.Signature.Span))
        {
            return new MinisignVerification(MinisignStatus.SignatureInvalid, sig.Prehashed, string.Empty, "the signature over the data does not verify");
        }

        byte[] gm = [.. sig.Signature.Span, .. Encoding.UTF8.GetBytes(sig.TrustedComment)];
        if (!Ed25519.Verify(key.PublicKey.Span, gm, sig.GlobalSignature.Span))
        {
            return new MinisignVerification(MinisignStatus.TrustedCommentInvalid, sig.Prehashed, string.Empty, "the signature over the trusted comment does not verify");
        }

        return new MinisignVerification(MinisignStatus.Valid, sig.Prehashed, sig.TrustedComment, "the signature and the trusted comment verify");
    }

    /// <summary>Verifies a signature over a stream. Pre-hashed signatures are checked with constant memory.</summary>
    /// <param name="key">The public key.</param>
    /// <param name="signature">The signature file.</param>
    /// <param name="data">The signed data.</param>
    /// <param name="allowLegacy">Accept the legacy <c>Ed</c> format, which signs the whole data and so reads it into memory; off by default.</param>
    public static MinisignVerification Verify(MinisignPublicKey key, MinisignSignature signature, Stream data, bool allowLegacy = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(data);
        if (!signature.Prehashed)
        {
            if (!allowLegacy)
            {
                return Check(key, signature, [], false);
            }

            using var ms = new MemoryStream();
            data.CopyTo(ms);
            return Check(key, signature, ms.ToArray(), true);
        }

        return Check(key, signature, Hash(data), allowLegacy);
    }

    /// <summary>Verifies a signature over a buffer.</summary>
    public static MinisignVerification Verify(MinisignPublicKey key, MinisignSignature signature, ReadOnlySpan<byte> data, bool allowLegacy = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(signature);
        if (!signature.Prehashed)
        {
            return Check(key, signature, allowLegacy ? data.ToArray() : [], allowLegacy);
        }

        var h = new Blake2b(64);
        h.Update(data);
        byte[] hash = new byte[64];
        h.Finish(hash);
        return Check(key, signature, hash, allowLegacy);
    }
}
