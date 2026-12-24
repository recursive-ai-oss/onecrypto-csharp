using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>An SSH signature (OpenSSH PROTOCOL.sshsig): the signing key, namespace, hash algorithm and the signature, as a detached armored blob.</summary>
public sealed class SshSignature
{
    private const string Begin = "-----BEGIN SSH SIGNATURE-----";
    private const string End = "-----END SSH SIGNATURE-----";
    private static readonly byte[] Magic = "SSHSIG"u8.ToArray();

    internal SshSignature(SshPublicKey publicKey, string ns, byte[] reserved, string hashAlgorithm, byte[] signatureBlob, string signatureAlgorithm)
    {
        PublicKey = publicKey;
        Namespace = ns;
        Reserved = reserved;
        HashAlgorithm = hashAlgorithm;
        SignatureBlob = signatureBlob;
        SignatureAlgorithm = signatureAlgorithm;
    }

    /// <summary>The key that made the signature, as the signature carries it. Whether to trust it is the caller's decision (see <see cref="SshAllowedSigners"/>).</summary>
    public SshPublicKey PublicKey { get; }

    /// <summary>The namespace: the interpretation domain the signature was made for, such as <c>file</c> or <c>git</c>.</summary>
    public string Namespace { get; }

    /// <summary>The reserved field; ignored by verification when not empty.</summary>
    public ReadOnlyMemory<byte> Reserved { get; }

    /// <summary><c>sha256</c> or <c>sha512</c>, the hash applied to the message.</summary>
    public string HashAlgorithm { get; }

    /// <summary>The SSH signature algorithm: <c>ssh-ed25519</c>, <c>ecdsa-sha2-nistp256</c> and so on, or <c>rsa-sha2-256</c>/<c>rsa-sha2-512</c>.</summary>
    public string SignatureAlgorithm { get; }

    /// <summary>The SSH signature blob (algorithm name and signature, RFC 4253 §6.6).</summary>
    public ReadOnlyMemory<byte> SignatureBlob { get; }

    /// <summary>Reads an armored signature.</summary>
    /// <exception cref="SshParseException">The armor or the blob is malformed.</exception>
    public static SshSignature Parse(string armored)
    {
        ArgumentNullException.ThrowIfNull(armored);
        string[] lines = armored.Replace("\r\n", "\n", StringComparison.Ordinal).Trim().Split('\n');
        if (lines.Length < 3 || lines[0] != Begin || lines[^1] != End)
        {
            throw new SshParseException("SSH signature", SshError.InvalidValue, "the armor header or footer is missing");
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(string.Concat(lines.Skip(1).Take(lines.Length - 2)));
        }
        catch (FormatException)
        {
            throw new SshParseException("SSH signature", SshError.InvalidValue, "the armored body is not base64");
        }

        return ParseBlob(blob);
    }

    /// <summary>Reads a signature blob (the decoded armor body).</summary>
    /// <exception cref="SshParseException">The blob is malformed.</exception>
    public static SshSignature ParseBlob(ReadOnlySpan<byte> blob)
    {
        var r = new SshReader(blob, "SSH signature");
        if (blob.Length < 10 || !blob[..6].SequenceEqual(Magic))
        {
            throw new SshParseException("SSH signature", SshError.InvalidValue, "the SSHSIG magic is missing");
        }

        r = new SshReader(blob[6..], "SSH signature");
        uint version = r.ReadUInt32();
        if (version != 1)
        {
            throw new SshParseException("SSH signature", SshError.Unsupported, $"signature version {version} is not supported");
        }

        SshPublicKey key = SshPublicKey.Parse(r.ReadString());
        string ns = Encoding.UTF8.GetString(r.ReadString());
        if (ns.Length == 0)
        {
            throw new SshParseException("SSH signature", SshError.InvalidValue, "the namespace is empty (PROTOCOL.sshsig §2)");
        }

        byte[] reserved = r.ReadString().ToArray();
        string hash = r.ReadAscii();
        byte[] sig = r.ReadString().ToArray();
        r.ThrowIfNotEmpty();
        string alg = new SshReader(sig, "SSH signature").ReadAscii();
        return new SshSignature(key, ns, reserved, hash, sig, alg);
    }

    /// <summary>Reads an armored signature, returning false instead of throwing.</summary>
    public static bool TryParse(string armored, out SshSignature? signature)
    {
        try
        {
            signature = Parse(armored);
            return true;
        }
        catch (Exception e) when (e is SshParseException or FormatException)
        {
            signature = null;
            return false;
        }
    }

    internal byte[] ToBlob()
    {
        using var w = new SshWriter();
        w.WriteRaw(Magic);
        w.WriteUInt32(1);
        w.WriteString(PublicKey.Blob.Span);
        w.WriteString(Encoding.UTF8.GetBytes(Namespace));
        w.WriteString(Reserved.Span);
        w.WriteString(HashAlgorithm);
        w.WriteString(SignatureBlob.Span);
        return w.ToArray();
    }

    /// <summary>The armored form: base64 in 76-column lines between the begin and end lines.</summary>
    public override string ToString()
    {
        string b64 = Convert.ToBase64String(ToBlob());
        var sb = new StringBuilder();
        sb.Append(Begin).Append('\n');
        for (int i = 0; i < b64.Length; i += 76)
        {
            sb.Append(b64, i, Math.Min(76, b64.Length - i)).Append('\n');
        }

        sb.Append(End).Append('\n');
        return sb.ToString();
    }

    /// <summary>The bytes the signature covers: SSHSIG, namespace, reserved, hash algorithm and the hash of the message (PROTOCOL.sshsig §3).</summary>
    internal static byte[] SignedData(string ns, ReadOnlySpan<byte> reserved, string hashAlgorithm, ReadOnlySpan<byte> messageHash)
    {
        using var w = new SshWriter();
        w.WriteRaw(Magic);
        w.WriteString(Encoding.UTF8.GetBytes(ns));
        w.WriteString(reserved);
        w.WriteString(hashAlgorithm);
        w.WriteString(messageHash);
        return w.ToArray();
    }

    internal static byte[]? Hash(string algorithm, Stream data)
    {
        HashAlgorithmName? name = algorithm switch
        {
            "sha256" => HashAlgorithmName.SHA256,
            "sha512" => HashAlgorithmName.SHA512,
            _ => null,
        };
        if (name is null)
        {
            return null;
        }

        using IncrementalHash h = IncrementalHash.CreateHash(name.Value);
        byte[] buf = new byte[81920];
        int n;
        while ((n = data.Read(buf, 0, buf.Length)) > 0)
        {
            h.AppendData(buf, 0, n);
        }

        return h.GetHashAndReset();
    }
}

/// <summary>Makes SSH signatures.</summary>
public static class SshSigner
{
    /// <summary>
    /// Signs a message with a key from the key interfaces (in-memory, OS, PKCS#11 or an agent-backed key). Ed25519, ECDSA and RSA keys are
    /// supported; RSA keys sign with <c>rsa-sha2-512</c>, never SHA-1.
    /// </summary>
    /// <param name="key">The signing key.</param>
    /// <param name="ns">The namespace, for example <c>file</c>; never empty.</param>
    /// <param name="data">The message; hashed with <paramref name="hashAlgorithm"/> as it is read.</param>
    /// <param name="hashAlgorithm"><c>sha512</c> (default) or <c>sha256</c>.</param>
    /// <exception cref="ArgumentException">The namespace is empty or the hash algorithm is not supported.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The key type cannot be an SSH key.</exception>
    public static SshSignature Sign(ISigningKey key, string ns, Stream data, string hashAlgorithm = "sha512")
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentException.ThrowIfNullOrEmpty(ns);
        byte[] hash = SshSignature.Hash(hashAlgorithm, data) ?? throw new ArgumentException("The hash algorithm is sha256 or sha512.", nameof(hashAlgorithm));
        SshPublicKey pub = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
        byte[] signed = SshSignature.SignedData(ns, [], hashAlgorithm, hash);
        string alg;
        byte[] raw;
        switch (pub.Type)
        {
            case SshKeyType.Ed25519:
                alg = "ssh-ed25519";
                raw = key.Sign(signed, SignatureSpec.Ed25519());
                break;
            case SshKeyType.Rsa:
                alg = "rsa-sha2-512";
                raw = key.Sign(signed, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512));
                break;
            case SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521:
            {
                alg = pub.TypeName;
                HashAlgorithmName h = pub.Type == SshKeyType.EcdsaP256 ? HashAlgorithmName.SHA256 : pub.Type == SshKeyType.EcdsaP384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
                byte[] p1363 = key.Sign(signed, SignatureSpec.Ecdsa(h, EcdsaSignatureFormat.Rfc4754));
                using var inner = new SshWriter();
                inner.WriteMpint(p1363.AsSpan(0, p1363.Length / 2));
                inner.WriteMpint(p1363.AsSpan(p1363.Length / 2));
                raw = inner.ToArray();
                break;
            }

            default:
                throw new AlgorithmNotSupportedException(pub.TypeName, System.Runtime.InteropServices.RuntimeInformation.OSDescription, "SSH signatures are made with Ed25519, ECDSA and RSA keys");
        }

        using var sw = new SshWriter();
        sw.WriteString(alg);
        sw.WriteString(raw);
        byte[] blob = sw.ToArray();
        return new SshSignature(pub, ns, [], hashAlgorithm, blob, alg);
    }

    /// <summary>Signs a buffer.</summary>
    public static SshSignature Sign(ISigningKey key, string ns, ReadOnlySpan<byte> data, string hashAlgorithm = "sha512")
    {
        using var ms = new MemoryStream(data.ToArray());
        return Sign(key, ns, ms, hashAlgorithm);
    }
}

/// <summary>The verdict of checking an SSH signature.</summary>
public enum SshSigStatus
{
    /// <summary>The signature verifies, in the expected namespace, under the key it carries.</summary>
    Valid,

    /// <summary>The namespace in the signature is not the one the caller expects.</summary>
    NamespaceMismatch,

    /// <summary>The hash algorithm is not <c>sha256</c> or <c>sha512</c>.</summary>
    UnsupportedHash,

    /// <summary>The signature algorithm is not acceptable for the key (for example SHA-1 RSA, or a different key type).</summary>
    UnsupportedAlgorithm,

    /// <summary>The signature does not verify.</summary>
    SignatureInvalid,

    /// <summary>The signature is valid but its key is not among the allowed signers, or none matches the identity, namespace and time.</summary>
    SignerNotAllowed,
}

/// <summary>The structured result of verifying an SSH signature.</summary>
/// <param name="Status">The verdict.</param>
/// <param name="Signer">The key the signature carries.</param>
/// <param name="Principals">The principals of the matching allowed-signers entries, when one was consulted.</param>
/// <param name="Reason">A short explanation with the PROTOCOL.sshsig rule behind it.</param>
public sealed record SshSigVerification(SshSigStatus Status, SshPublicKey Signer, IReadOnlyList<string> Principals, string Reason)
{
    /// <summary>True when <see cref="Status"/> is <see cref="SshSigStatus.Valid"/>.</summary>
    public bool IsValid => Status == SshSigStatus.Valid;
}

/// <summary>Checks SSH signatures.</summary>
public static class SshSigVerifier
{
    /// <summary>
    /// Verifies that the signature is a valid signature of the message under the key it carries, made for the given namespace. This
    /// does not say the key is trusted: use <see cref="SshAllowedSigners"/> for that. For a security key it does not require that a
    /// person touched it, and does not report a web origin.
    /// </summary>
    /// <param name="signature">The signature.</param>
    /// <param name="data">The message.</param>
    /// <param name="ns">The namespace the caller expects; a signature for another namespace is rejected.</param>
    public static SshSigVerification VerifyCryptography(SshSignature signature, Stream data, string ns)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentException.ThrowIfNullOrEmpty(ns);
        if (signature.Namespace != ns)
        {
            return new SshSigVerification(SshSigStatus.NamespaceMismatch, signature.PublicKey, [], "the signature was made for another namespace (PROTOCOL.sshsig §2)");
        }

        byte[]? hash = SshSignature.Hash(signature.HashAlgorithm, data);
        if (hash is null)
        {
            return new SshSigVerification(SshSigStatus.UnsupportedHash, signature.PublicKey, [], "the hash algorithm is not sha256 or sha512 (PROTOCOL.sshsig §2)");
        }

        byte[] signed = SshSignature.SignedData(signature.Namespace, signature.Reserved.Span, signature.HashAlgorithm, hash);
        SshSignatureStatus st = signature.PublicKey.Verify(signed, signature.SignatureBlob.Span);
        return st switch
        {
            SshSignatureStatus.Valid => new SshSigVerification(SshSigStatus.Valid, signature.PublicKey, [], "the signature verifies"),
            SshSignatureStatus.UnsupportedAlgorithm => new SshSigVerification(SshSigStatus.UnsupportedAlgorithm, signature.PublicKey, [], "the signature algorithm is not acceptable for this key: ssh-rsa (SHA-1) is refused (PROTOCOL.sshsig §2), as are RSA keys under 1024 or over 16384 bits"),
            _ => new SshSigVerification(SshSigStatus.SignatureInvalid, signature.PublicKey, [], "the signature does not verify"),
        };
    }

    /// <summary>Verifies a signature over a buffer.</summary>
    public static SshSigVerification VerifyCryptography(SshSignature signature, ReadOnlySpan<byte> data, string ns)
    {
        using var ms = new MemoryStream(data.ToArray());
        return VerifyCryptography(signature, ms, ns);
    }
}
