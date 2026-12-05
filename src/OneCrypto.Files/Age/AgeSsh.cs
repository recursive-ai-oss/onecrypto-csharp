using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>
/// An OpenSSH public key as an age recipient (<c>ssh-ed25519</c> or <c>ssh-rsa</c>). The stanza formats are the ones the age
/// command-line tool produces; they are not in the C2SP specification and were settled by black-box experiments with released age
/// binaries (see docs/files.md).
/// </summary>
public sealed class AgeSshRecipient : AgeRecipient
{
    private readonly SshPublicKey _key;

    /// <summary>Creates a recipient from an Ed25519 or RSA OpenSSH public key.</summary>
    /// <exception cref="AgeException">The key type is not <c>ssh-ed25519</c> or <c>ssh-rsa</c>, or an RSA key is shorter than 2048 bits.</exception>
    public AgeSshRecipient(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Type == SshKeyType.Rsa)
        {
            if (key.KeySizeBits < 2048)
            {
                throw new AgeException(AgeError.KeyMalformed, "an RSA recipient key is shorter than 2048 bits");
            }
        }
        else if (key.Type != SshKeyType.Ed25519)
        {
            throw new AgeException(AgeError.KeyMalformed, "only ssh-ed25519 and ssh-rsa keys are age recipients");
        }

        _key = key;
    }

    /// <summary>Reads an <c>authorized_keys</c>-style public key line.</summary>
    public static new AgeSshRecipient Parse(string line)
    {
        try
        {
            return new AgeSshRecipient(SshPublicKey.ParseAuthorizedKey(line));
        }
        catch (SshParseException e)
        {
            throw new AgeException(AgeError.KeyMalformed, "the SSH public key is malformed: " + e.Message);
        }
    }

    internal static string Tag(SshPublicKey key) => AgeBase64.Encode(SHA256.HashData(key.Blob.Span).AsSpan(0, 4));

    /// <inheritdoc/>
    public override IReadOnlyList<AgeStanza> Wrap(ReadOnlySpan<byte> fileKey)
    {
        string tag = Tag(_key);
        if (_key.Type == SshKeyType.Rsa)
        {
            byte[] ct = RsaOaepLabel.Encrypt(_key.RsaModulus.Span, _key.RsaExponent.Span, "age-encryption.org/v1/ssh-rsa"u8, fileKey);
            return [new AgeStanza(["ssh-rsa", tag], ct)];
        }

        // Ed25519: the key's Montgomery form, tweaked by a value derived from the whole SSH public key (so the same key
        // pair is not used for two different purposes without domain separation).
        byte[] mont = SshEd25519.ToMontgomery(_key.Ed25519Key.Span);
        byte[] tweak = AgeKdf.Derive([], _key.Blob.Span, SshEd25519.Info);
        byte[] tweaked = new byte[32];
        X25519.ScalarMult(tweak, mont, tweaked);
        using X25519PrivateKey eph = X25519PrivateKey.Generate();
        byte[] share = eph.PublicKey.ToArray();
        byte[] shared = new byte[32];
        if (!eph.TryDeriveSharedSecret(X25519PublicKey.FromBytes(tweaked), shared))
        {
            throw new AgeException(AgeError.KeyMalformed, "the recipient key is a low-order point");
        }

        byte[] wrapKey = AgeKdf.Derive(shared, [.. share, .. mont], SshEd25519.Info);
        byte[] body = AgeKdf.Seal(wrapKey, fileKey);
        CryptographicOperations.ZeroMemory(shared);
        CryptographicOperations.ZeroMemory(wrapKey);
        return [new AgeStanza(["ssh-ed25519", tag, AgeBase64.Encode(share)], body)];
    }

    /// <summary>The OpenSSH public key line.</summary>
    public override string ToString() => _key.ToAuthorizedKey();
}

/// <summary>An OpenSSH private key as an age identity. Ed25519 keys unwrap files; RSA keys are recognised but cannot unwrap (see remarks).</summary>
/// <remarks>
/// The RSA stanza uses RSA-OAEP with SHA-256 and the label <c>age-encryption.org/v1/ssh-rsa</c>. The platform's RSA does not take an
/// OAEP label and OneCrypto never does a private-key RSA operation in managed code, so decrypting that stanza raises
/// <see cref="AlgorithmNotSupportedException"/>.
/// </remarks>
public sealed class AgeSshIdentity : AgeIdentity
{
    private readonly SshPublicKey _public;
    private readonly PinnedSecret? _scalar;

    private AgeSshIdentity(SshPublicKey publicKey, PinnedSecret? scalar)
    {
        _public = publicKey;
        _scalar = scalar;
    }

    /// <summary>Reads an unencrypted <c>OPENSSH PRIVATE KEY</c> block.</summary>
    /// <exception cref="AgeException">The key is malformed, encrypted, or of a type age does not use.</exception>
    public static AgeSshIdentity FromPem(string pem) => FromKey(SshPrivateKey.FromPem(ExtractBlock(pem)), []);

    /// <summary>Reads an <c>OPENSSH PRIVATE KEY</c> block, decrypting it with a passphrase.</summary>
    public static AgeSshIdentity FromPem(string pem, ReadOnlySpan<char> passphrase) => FromKey(SshPrivateKey.FromPem(ExtractBlock(pem)), passphrase);

    private static string ExtractBlock(string text)
    {
        int a = text.IndexOf("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal);
        int b = text.IndexOf("-----END OPENSSH PRIVATE KEY-----", StringComparison.Ordinal);
        if (a < 0 || b < a)
        {
            throw new AgeException(AgeError.KeyMalformed, "no OPENSSH PRIVATE KEY block");
        }

        return text[a..(b + "-----END OPENSSH PRIVATE KEY-----".Length)];
    }

    /// <summary>Uses an opened OpenSSH private key.</summary>
    public static AgeSshIdentity FromKey(SshPrivateKey key, ReadOnlySpan<char> passphrase)
    {
        ArgumentNullException.ThrowIfNull(key);
        PkcsStatus st = key.TryOpen(passphrase, out SshPrivateKeyContents? contents);
        if (st != PkcsStatus.Ok || contents is null)
        {
            throw new AgeException(AgeError.KeyMalformed, st == PkcsStatus.WrongPasswordOrCorrupt ? "the SSH key is encrypted and the passphrase is wrong, or the file is damaged" : "the SSH private key cannot be read: " + st);
        }

        using (contents)
        {
            if (contents.PublicKey.Type == SshKeyType.Rsa)
            {
                return new AgeSshIdentity(contents.PublicKey, null);
            }

            if (contents.PublicKey.Type != SshKeyType.Ed25519 || contents.PrivateKey is null)
            {
                throw new AgeException(AgeError.KeyMalformed, "only ssh-ed25519 and ssh-rsa keys are age identities");
            }

            using Ed25519PrivateKey ed = contents.PrivateKey.ToEd25519();
            byte[] seed = new byte[32];
            ed.ExportSeed(seed);
            // The X25519 scalar of an Ed25519 key is the first half of SHA-512(seed); X25519 clamps it.
            byte[] h = SHA512.HashData(seed);
            var scalar = new PinnedSecret(h.AsSpan(0, 32));
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(h);
            return new AgeSshIdentity(contents.PublicKey, scalar);
        }
    }

    /// <inheritdoc/>
    public override byte[]? Unwrap(IReadOnlyList<AgeStanza> stanzas)
    {
        string tag = AgeSshRecipient.Tag(_public);
        foreach (AgeStanza s in stanzas)
        {
            if (_public.Type == SshKeyType.Rsa && s.Type == "ssh-rsa")
            {
                if (s.Arguments.Count != 2)
                {
                    throw new AgeException(AgeError.HeaderMalformed, "an ssh-rsa stanza is malformed");
                }

                if (s.Arguments[1] == tag)
                {
                    throw new AlgorithmNotSupportedException("RSA-OAEP with label", RuntimeInformation.OSDescription, "the platform's RSA has no OAEP label and OneCrypto does not do RSA private-key operations in managed code");
                }
            }

            if (_public.Type != SshKeyType.Ed25519 || s.Type != "ssh-ed25519")
            {
                continue;
            }

            if (s.Arguments.Count != 3 || !AgeBase64.TryDecode(s.Arguments[2], out byte[] share) || share.Length != 32 || !AgeBase64.TryDecode(s.Arguments[1], out byte[] tagBytes) || tagBytes.Length != 4)
            {
                throw new AgeException(AgeError.HeaderMalformed, "an ssh-ed25519 stanza is malformed");
            }

            if (s.Arguments[1] != tag)
            {
                continue;
            }

            if (s.Body.Length != 32)
            {
                throw new AgeException(AgeError.HeaderMalformed, "an ssh-ed25519 stanza body is not 32 bytes");
            }

            byte[] tweak = AgeKdf.Derive([], _public.Blob.Span, SshEd25519.Info);
            byte[] t = new byte[32];
            X25519.ScalarMult(tweak, share, t);
            byte[] shared = new byte[32];
            if (!X25519.TryDeriveSharedSecret(_scalar!.ReadOnlySpan, t, shared))
            {
                throw new AgeException(AgeError.HeaderMalformed, "an ssh-ed25519 share is a low-order point");
            }

            byte[] mont = SshEd25519.ToMontgomery(_public.Ed25519Key.Span);
            byte[] wrapKey = AgeKdf.Derive(shared, [.. share, .. mont], SshEd25519.Info);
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

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _scalar?.Dispose();
        }

        base.Dispose(disposing);
    }
}

internal static class SshEd25519
{
    public static readonly byte[] Info = Encoding.ASCII.GetBytes("age-encryption.org/v1/ssh-ed25519");

    /// <summary>The Montgomery u-coordinate u = (1 + y) / (1 − y) of an Ed25519 public key (RFC 7748 §4.1).</summary>
    public static byte[] ToMontgomery(ReadOnlySpan<byte> edPublic)
    {
        byte[] yb = new byte[32];
        edPublic.CopyTo(yb);
        yb[31] &= 0x7f;
        Fe25519 y = Fe25519.FromBytes(yb);
        Fe25519 u = Fe25519.Mul(Fe25519.Add(Fe25519.One, y), Fe25519.Invert(Fe25519.Sub(Fe25519.One, y)));
        byte[] r = new byte[32];
        u.ToBytes(r);
        return r;
    }
}

/// <summary>RSAES-OAEP (RFC 8017 §7.1.1) with SHA-256 and a caller-chosen label, public-key side only.</summary>
internal static class RsaOaepLabel
{
    public static byte[] Encrypt(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent, ReadOnlySpan<byte> label, ReadOnlySpan<byte> message)
    {
        // Public values only: the modulus and exponent are public, and OAEP's random seed masks the message before exponentiation.
        var n = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
        var e = new BigInteger(exponent, isUnsigned: true, isBigEndian: true);
        int k = (int)((n.GetBitLength() + 7) / 8);
        const int hLen = 32;
        if (message.Length > k - (2 * hLen) - 2)
        {
            throw new ArgumentException("The message is too long for the key.", nameof(message));
        }

        byte[] db = new byte[k - hLen - 1];
        SHA256.HashData(label, db);
        db[^(message.Length + 1)] = 1;
        message.CopyTo(db.AsSpan(db.Length - message.Length));
        byte[] seed = RandomNumberGenerator.GetBytes(hLen);
        byte[] dbMask = Mgf1(seed, db.Length);
        for (int i = 0; i < db.Length; i++)
        {
            db[i] ^= dbMask[i];
        }

        byte[] seedMask = Mgf1(db, hLen);
        for (int i = 0; i < hLen; i++)
        {
            seed[i] ^= seedMask[i];
        }

        byte[] em = new byte[k];
        seed.CopyTo(em, 1);
        db.CopyTo(em, 1 + hLen);
        BigInteger c = BigInteger.ModPow(new BigInteger(em, isUnsigned: true, isBigEndian: true), e, n);
        byte[] ct = new byte[k];
        c.TryWriteBytes(ct.AsSpan(), out int written, isUnsigned: true, isBigEndian: true);
        if (written < k)
        {
            Array.Copy(ct, 0, ct, k - written, written);
            Array.Clear(ct, 0, k - written);
        }

        CryptographicOperations.ZeroMemory(db);
        return ct;
    }

    private static byte[] Mgf1(ReadOnlySpan<byte> seed, int length)
    {
        byte[] output = new byte[length];
        byte[] input = new byte[seed.Length + 4];
        seed.CopyTo(input);
        for (int counter = 0, pos = 0; pos < length; counter++)
        {
            input[^4] = (byte)(counter >> 24);
            input[^3] = (byte)(counter >> 16);
            input[^2] = (byte)(counter >> 8);
            input[^1] = (byte)counter;
            byte[] h = SHA256.HashData(input);
            int n = Math.Min(h.Length, length - pos);
            h.AsSpan(0, n).CopyTo(output.AsSpan(pos));
            pos += n;
        }

        return output;
    }
}
