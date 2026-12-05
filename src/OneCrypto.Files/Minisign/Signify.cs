using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>A signify public key (OpenBSD signify(1)): Ed25519 plus an 8-byte key number.</summary>
public sealed class SignifyPublicKey
{
    private readonly byte[] _keyNumber;
    private readonly byte[] _key;

    /// <summary>Creates a public key.</summary>
    public SignifyPublicKey(ReadOnlySpan<byte> keyNumber, ReadOnlySpan<byte> publicKey, string? comment = null)
    {
        if (keyNumber.Length != 8 || publicKey.Length != 32)
        {
            throw new ArgumentException("A key number is 8 bytes and an Ed25519 public key 32.");
        }

        _keyNumber = keyNumber.ToArray();
        _key = publicKey.ToArray();
        Comment = comment ?? "signify public key";
    }

    /// <summary>The 8-byte key number.</summary>
    public ReadOnlyMemory<byte> KeyNumber => _keyNumber;

    /// <summary>The 32-byte Ed25519 public key.</summary>
    public ReadOnlyMemory<byte> PublicKey => _key;

    /// <summary>The untrusted comment line.</summary>
    public string Comment { get; }

    /// <summary>Reads a public key file.</summary>
    /// <exception cref="MinisignFormatException">The text is malformed.</exception>
    public static SignifyPublicKey Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string[] lines = SignifyText.Lines(text);
        if (lines.Length != 2)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a public key file has two lines");
        }

        string comment = SignifyText.Comment(lines[0], SignifyText.UntrustedPrefix);
        byte[] b = SignifyText.Base64(lines[1].Trim(), 42);
        if (b[0] != (byte)'E' || b[1] != (byte)'d')
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the public key algorithm is not Ed");
        }

        return new SignifyPublicKey(b.AsSpan(2, 8), b.AsSpan(10, 32), comment);
    }

    /// <summary>Reads a public key, returning false instead of throwing.</summary>
    public static bool TryParse(string text, out SignifyPublicKey? key)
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
    public override string ToString() => $"{SignifyText.UntrustedPrefix}{Comment}\n{Convert.ToBase64String([(byte)'E', (byte)'d', .. _keyNumber, .. _key])}\n";
}

/// <summary>A signify signature: Ed25519 over the message, tagged with the key number.</summary>
public sealed class SignifySignature
{
    internal SignifySignature(string comment, byte[] keyNumber, byte[] signature)
    {
        Comment = comment;
        KeyNumber = keyNumber;
        Signature = signature;
    }

    /// <summary>The untrusted comment line.</summary>
    public string Comment { get; }

    /// <summary>The key number of the signing key.</summary>
    public ReadOnlyMemory<byte> KeyNumber { get; }

    /// <summary>The 64-byte signature.</summary>
    public ReadOnlyMemory<byte> Signature { get; }

    /// <summary>Reads a signature file (two lines). A signed-message file (<c>signify -e</c>) is read with <see cref="ParseEmbedded"/>.</summary>
    /// <exception cref="MinisignFormatException">The text is malformed.</exception>
    public static SignifySignature Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        string[] lines = SignifyText.Lines(text);
        if (lines.Length != 2)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a signature file has two lines");
        }

        return FromLines(lines[0], lines[1]);
    }

    private static SignifySignature FromLines(string commentLine, string b64)
    {
        string comment = SignifyText.Comment(commentLine, SignifyText.UntrustedPrefix);
        byte[] b = SignifyText.Base64(b64.Trim(), 74);
        if (b[0] != (byte)'E' || b[1] != (byte)'d')
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the signature algorithm is not Ed");
        }

        return new SignifySignature(comment, b[2..10], b[10..74]);
    }

    /// <summary>Reads a signed message made with <c>signify -e</c>: the signature lines, then the message exactly as signed.</summary>
    /// <param name="signedMessage">The whole file.</param>
    /// <param name="message">The message bytes that follow the two signature lines.</param>
    /// <exception cref="MinisignFormatException">The prefix is malformed.</exception>
    public static SignifySignature ParseEmbedded(ReadOnlySpan<byte> signedMessage, out ReadOnlyMemory<byte> message)
    {
        int first = signedMessage.IndexOf((byte)'\n');
        if (first < 0)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a signed message starts with two signature lines");
        }

        int second = signedMessage[(first + 1)..].IndexOf((byte)'\n');
        if (second < 0)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a signed message starts with two signature lines");
        }

        second += first + 1;
        SignifySignature sig = FromLines(Encoding.UTF8.GetString(signedMessage[..first]), Encoding.UTF8.GetString(signedMessage[(first + 1)..second]));
        message = signedMessage[(second + 1)..].ToArray();
        return sig;
    }

    /// <summary>The signature file text.</summary>
    public override string ToString() => $"{SignifyText.UntrustedPrefix}{Comment}\n{Convert.ToBase64String([(byte)'E', (byte)'d', .. KeyNumber.Span, .. Signature.Span])}\n";
}

/// <summary>An Ed25519 signify secret key, optionally protected by bcrypt-pbkdf.</summary>
public sealed class SignifySecretKey : IDisposable
{
    private readonly byte[] _seed;
    private readonly byte[] _public;

    private SignifySecretKey(byte[] keyNumber, byte[] seed, byte[] publicKey)
    {
        KeyNumber = keyNumber;
        _seed = seed;
        _public = publicKey;
    }

    /// <summary>The 8-byte key number.</summary>
    public byte[] KeyNumber { get; }

    /// <summary>The matching public key.</summary>
    public SignifyPublicKey PublicKey => new(KeyNumber, _public);

    /// <summary>Generates a key pair.</summary>
    public static SignifySecretKey Generate()
    {
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        byte[] pub = new byte[32];
        Ed25519.DerivePublicKey(seed, pub);
        return new SignifySecretKey(RandomNumberGenerator.GetBytes(8), seed, pub);
    }

    /// <summary>Reads a secret key file and opens it with the passphrase (ignored when the key is not protected: a zero round count).</summary>
    /// <param name="text">The key file.</param>
    /// <param name="passphrase">The passphrase, UTF-8.</param>
    /// <param name="limits">Bounds on the bcrypt-pbkdf round count a file may demand.</param>
    /// <exception cref="MinisignFormatException">The file is malformed, the passphrase is wrong, or the cost exceeds the limits.</exception>
    public static SignifySecretKey Parse(string text, string passphrase, KdfLimits? limits = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        string[] lines = SignifyText.Lines(text);
        if (lines.Length != 2)
        {
            throw new MinisignFormatException(SignifyFormatError.Malformed, "a secret key file has two lines");
        }

        _ = SignifyText.Comment(lines[0], SignifyText.UntrustedPrefix);
        // pkalg[2] kdfalg[2] kdfrounds[4, big endian] salt[16] checksum[8] keynum[8] seckey[64]
        byte[] b = SignifyText.Base64(lines[1].Trim(), 104);
        if (b[0] != (byte)'E' || b[1] != (byte)'d' || b[2] != (byte)'B' || b[3] != (byte)'K')
        {
            throw new MinisignFormatException(SignifyFormatError.UnsupportedAlgorithm, "the secret key algorithms are not Ed and BK");
        }

        uint rounds = (uint)((b[4] << 24) | (b[5] << 16) | (b[6] << 8) | b[7]);
        byte[] sk = b[40..104];
        if (rounds > int.MaxValue)
        {
            // The count comes from the file: a number no key derivation could run is a limit error, never an arithmetic one.
            throw new MinisignFormatException(SignifyFormatError.LimitExceeded, "the key derivation round count is larger than any implementation can run");
        }

        if (rounds > 0)
        {
            byte[] stream = new byte[64];
            try
            {
                BcryptPbkdf.DeriveKey(Encoding.UTF8.GetBytes(passphrase), b.AsSpan(8, 16), checked((int)rounds), stream, limits);
            }
            catch (KdfLimitExceededException e)
            {
                throw new MinisignFormatException(SignifyFormatError.LimitExceeded, e.Message);
            }

            for (int i = 0; i < 64; i++)
            {
                sk[i] ^= stream[i];
            }

            CryptographicOperations.ZeroMemory(stream);
        }

        byte[] checksum = SHA512.HashData(sk).AsSpan(0, 8).ToArray();
        if (!CryptographicOperations.FixedTimeEquals(checksum, b.AsSpan(24, 8)))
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
        return new SignifySecretKey(b[32..40], seed, pub);
    }

    /// <summary>The key file text. A non-empty passphrase protects the secret with bcrypt-pbkdf at <paramref name="rounds"/> rounds (signify's default is 42).</summary>
    public string ToFile(string passphrase, int rounds = 42)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        byte[] sk = [.. _seed, .. _public];
        byte[] checksum = SHA512.HashData(sk).AsSpan(0, 8).ToArray();
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        int r = passphrase.Length > 0 ? rounds : 0;
        if (r > 0)
        {
            byte[] stream = new byte[64];
            BcryptPbkdf.DeriveKey(Encoding.UTF8.GetBytes(passphrase), salt, r, stream);
            for (int i = 0; i < 64; i++)
            {
                sk[i] ^= stream[i];
            }

            CryptographicOperations.ZeroMemory(stream);
        }

        byte[] all = [(byte)'E', (byte)'d', (byte)'B', (byte)'K', (byte)(r >> 24), (byte)(r >> 16), (byte)(r >> 8), (byte)r, .. salt, .. checksum, .. KeyNumber, .. sk];
        CryptographicOperations.ZeroMemory(sk);
        return $"{SignifyText.UntrustedPrefix}signify secret key\n{Convert.ToBase64String(all)}\n";
    }

    /// <summary>Signs a buffer.</summary>
    public SignifySignature Sign(ReadOnlySpan<byte> message, string? comment = null)
    {
        byte[] sig = new byte[64];
        Ed25519.TrySign(_seed, message, sig, out _);
        return new SignifySignature(comment ?? "signature from signify secret key", KeyNumber, sig);
    }

    /// <summary>Zeroes the secret.</summary>
    public void Dispose() => CryptographicOperations.ZeroMemory(_seed);
}

/// <summary>The outcome of checking a signify signature.</summary>
public enum SignifyStatus
{
    /// <summary>The signature verifies under the key.</summary>
    Valid,

    /// <summary>The signature's key number differs from the public key's.</summary>
    KeyNumberMismatch,

    /// <summary>The signature does not verify.</summary>
    SignatureInvalid,
}

/// <summary>The structured result of verifying a signify signature.</summary>
/// <param name="Status">The verdict.</param>
/// <param name="Reason">A short explanation.</param>
public sealed record SignifyVerification(SignifyStatus Status, string Reason)
{
    /// <summary>True when <see cref="Status"/> is <see cref="SignifyStatus.Valid"/>.</summary>
    public bool IsValid => Status == SignifyStatus.Valid;
}

/// <summary>Checks signify signatures.</summary>
public static class SignifyVerifier
{
    /// <summary>Verifies a signature over a buffer.</summary>
    public static SignifyVerification Verify(SignifyPublicKey key, SignifySignature signature, ReadOnlySpan<byte> message)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(signature);
        if (!signature.KeyNumber.Span.SequenceEqual(key.KeyNumber.Span))
        {
            return new SignifyVerification(SignifyStatus.KeyNumberMismatch, "the signature was made by a key with a different number");
        }

        return Ed25519.Verify(key.PublicKey.Span, message, signature.Signature.Span)
            ? new SignifyVerification(SignifyStatus.Valid, "the signature verifies")
            : new SignifyVerification(SignifyStatus.SignatureInvalid, "the signature does not verify");
    }
}
