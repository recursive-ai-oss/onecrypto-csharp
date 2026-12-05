using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Files;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.X509;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// age file encryption in one call. Recipients and identities are the strings age prints: <c>age1…</c> and <c>age1pq1…</c> recipients,
/// <c>ssh-ed25519</c> and <c>ssh-rsa</c> public keys, <c>AGE-SECRET-KEY-…</c> identities and OpenSSH private keys. For the layers
/// underneath (streams, armor, recipient and identity objects) see <see cref="AgeFile"/>.
/// </summary>
public static class Age
{
    /// <summary>
    /// Generates a post-quantum hybrid identity (ML-KEM-768 with X25519). Files encrypted to its recipient are read by age 1.3 and later and
    /// by rage 0.13 and later; older releases cannot open them. For those use <see cref="GenerateClassicalIdentity"/>.
    /// </summary>
    /// <returns>The identity string to keep secret and the recipient string to share.</returns>
    public static (string Identity, string Recipient) GenerateIdentity()
    {
        using AgeHybridIdentity id = AgeHybridIdentity.Generate();
        return (id.ToString(), id.Recipient.ToString());
    }

    /// <summary>Generates an X25519 identity that every age release reads. It is not safe against a future quantum computer.</summary>
    public static (string Identity, string Recipient) GenerateClassicalIdentity()
    {
        using AgeX25519Identity id = AgeX25519Identity.Generate();
        return (id.ToString(), id.Recipient.ToString());
    }

    private static AgeRecipient[] Recipients(string[] recipients)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        return [.. recipients.Select(AgeRecipient.Parse)];
    }

    /// <summary>Encrypts to one or more recipients.</summary>
    /// <param name="data">The plaintext.</param>
    /// <param name="recipients">Recipient strings; post-quantum and classical recipients cannot be mixed.</param>
    /// <returns>The age file.</returns>
    /// <exception cref="AgeException">A recipient is malformed.</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> data, params string[] recipients) => AgeFile.Encrypt(data, Recipients(recipients));

    /// <summary>Encrypts a stream to one or more recipients in constant memory.</summary>
    public static void Encrypt(Stream plaintext, Stream destination, params string[] recipients) => AgeFile.Encrypt(plaintext, destination, Recipients(recipients));

    /// <summary>Encrypts with a passphrase (scrypt).</summary>
    public static byte[] EncryptWithPassphrase(ReadOnlySpan<byte> data, string passphrase) => AgeFile.Encrypt(data, [new AgeScryptRecipient(passphrase)]);

    /// <summary>Encrypts a stream with a passphrase in constant memory.</summary>
    public static void EncryptWithPassphrase(Stream plaintext, Stream destination, string passphrase) => AgeFile.Encrypt(plaintext, destination, [new AgeScryptRecipient(passphrase)]);

    /// <summary>Decrypts with identities given as an identity file's text (one per line) or an OpenSSH private key.</summary>
    /// <exception cref="AgeException">The file is malformed, no identity matches or authentication fails; nothing is returned.</exception>
    public static byte[] Decrypt(ReadOnlySpan<byte> file, string identities)
    {
        ArgumentNullException.ThrowIfNull(identities);
        IReadOnlyList<AgeIdentity> ids = AgeIdentity.ParseFile(identities);
        try
        {
            return AgeFile.Decrypt(file, ids);
        }
        finally
        {
            foreach (AgeIdentity i in ids)
            {
                i.Dispose();
            }
        }
    }

    /// <summary>Decrypts a stream with identities in constant memory. Plaintext of chunks that authenticated before a failure has been written when the failure is raised.</summary>
    public static void Decrypt(Stream file, Stream destination, string identities)
    {
        ArgumentNullException.ThrowIfNull(identities);
        IReadOnlyList<AgeIdentity> ids = AgeIdentity.ParseFile(identities);
        try
        {
            AgeFile.Decrypt(file, destination, ids);
        }
        finally
        {
            foreach (AgeIdentity i in ids)
            {
                i.Dispose();
            }
        }
    }

    /// <summary>Decrypts a passphrase-encrypted file.</summary>
    public static byte[] DecryptWithPassphrase(ReadOnlySpan<byte> file, string passphrase)
    {
        using var id = new AgeScryptIdentity(passphrase);
        return AgeFile.Decrypt(file, [id]);
    }
}

/// <summary>SSH signatures (SSHSIG) and OpenSSH keys in one call, as <c>ssh-keygen -Y</c> does them.</summary>
public static class Ssh
{
    /// <summary>Opens an OpenSSH private key (<c>OPENSSH PRIVATE KEY</c>) as a signing key for the key interfaces. Dispose it to erase the key.</summary>
    /// <param name="privateKeyPem">The key file's text.</param>
    /// <param name="passphrase">The passphrase when the key is encrypted.</param>
    /// <exception cref="CryptographicException">The passphrase is wrong, the file is damaged, or the key type cannot sign.</exception>
    public static ISigningKey LoadSigningKey(string privateKeyPem, string? passphrase = null)
    {
        ArgumentNullException.ThrowIfNull(privateKeyPem);
        SshPrivateKey file = SshPrivateKey.FromPem(privateKeyPem);
        PkcsStatus st = file.TryOpen(passphrase ?? string.Empty, out SshPrivateKeyContents? contents);
        if (st != PkcsStatus.Ok || contents?.PrivateKey is null)
        {
            throw new CryptographicException("The SSH private key cannot be opened: " + st);
        }

        using (contents)
        {
            PrivateKeyInfo info = contents.PrivateKey;
            return info.KeyAlgorithm switch
            {
                KeyAlgorithm.Ed25519 => PrivateKey.FromEd25519(info.ToEd25519(), ownsKey: true),
                KeyAlgorithm.Rsa => PrivateKey.FromRsa(info.ToRsa(), ownsKey: true),
                KeyAlgorithm.EllipticCurve => PrivateKey.FromECDsa(info.ToECDsa(), ownsKey: true),
                _ => throw new CryptographicException($"A {info.KeyAlgorithm} SSH key cannot make SSH signatures."),
            };
        }
    }

    /// <summary>Reads an OpenSSH public key line (<c>ssh-ed25519 AAAA… comment</c>).</summary>
    /// <exception cref="SshParseException">The line is malformed or the key type is not supported.</exception>
    public static SshPublicKey LoadPublicKey(string line) => SshPublicKey.ParseAuthorizedKey(line);

    /// <summary>Signs data with an OpenSSH private key; the result is the armored signature <c>ssh-keygen -Y verify</c> reads.</summary>
    /// <param name="privateKeyPem">The key file's text.</param>
    /// <param name="ns">The namespace, such as <c>file</c> or <c>git</c>.</param>
    /// <param name="data">The data.</param>
    /// <param name="passphrase">The passphrase when the key is encrypted.</param>
    public static string Sign(string privateKeyPem, string ns, ReadOnlySpan<byte> data, string? passphrase = null)
    {
        using ISigningKey key = LoadSigningKey(privateKeyPem, passphrase);
        return SshSigner.Sign(key, ns, data).ToString();
    }

    /// <summary>Verifies an armored signature against an <c>allowed_signers</c> file for an identity and namespace.</summary>
    /// <param name="signature">The armored signature.</param>
    /// <param name="data">The signed data.</param>
    /// <param name="allowedSigners">The allowed-signers file's text.</param>
    /// <param name="identity">The identity the signer claims.</param>
    /// <param name="ns">The expected namespace.</param>
    /// <param name="timeProvider">The clock for the entries' validity periods; the system clock when null.</param>
    /// <returns>A report; a bad signature is reported, not thrown.</returns>
    /// <exception cref="SshParseException">The signature or the allowed-signers file is malformed.</exception>
    public static SshSigVerification Verify(string signature, ReadOnlySpan<byte> data, string allowedSigners, string identity, string ns, TimeProvider? timeProvider = null)
    {
        SshSignature sig = SshSignature.Parse(signature);
        SshAllowedSigners signers = SshAllowedSigners.Parse(allowedSigners);
        return signers.Verify(sig, data, identity, ns, (timeProvider ?? TimeProvider.System).GetUtcNow());
    }

    /// <summary>The principals an <c>allowed_signers</c> file lists for the key that made a signature.</summary>
    public static IReadOnlyList<string> FindPrincipals(string signature, string allowedSigners, TimeProvider? timeProvider = null) =>
        SshAllowedSigners.Parse(allowedSigners).FindPrincipals(SshSignature.Parse(signature).PublicKey, (timeProvider ?? TimeProvider.System).GetUtcNow());
}

/// <summary>minisign and signify keys and signatures in one call.</summary>
public static class Minisign
{
    /// <summary>Generates a minisign key pair. A non-empty passphrase protects the secret key file with scrypt.</summary>
    /// <returns>The public key file text and the secret key file text.</returns>
    public static (string PublicKey, string SecretKey) GenerateKeyPair(string passphrase)
    {
        using MinisignSecretKey key = MinisignSecretKey.Generate();
        return (key.PublicKey.ToString(), key.ToFile(passphrase));
    }

    /// <summary>Signs data in minisign's pre-hashed format and returns the signature file text.</summary>
    /// <param name="secretKey">The secret key file's text.</param>
    /// <param name="passphrase">The passphrase, empty for an unprotected key.</param>
    /// <param name="data">The data.</param>
    /// <param name="trustedComment">The trusted comment (one line), signed together with the data.</param>
    public static string Sign(string secretKey, string passphrase, ReadOnlySpan<byte> data, string trustedComment)
    {
        using MinisignSecretKey key = MinisignSecretKey.Parse(secretKey, passphrase);
        return key.Sign(data, trustedComment).ToString();
    }

    /// <summary>Verifies a minisign signature file. Legacy non-hashed signatures are refused.</summary>
    /// <param name="publicKey">The public key file's text, or the bare <c>RWQ…</c> line.</param>
    /// <param name="signature">The signature file's text.</param>
    /// <param name="data">The signed data.</param>
    /// <returns>A report; a bad signature is reported, not thrown.</returns>
    /// <exception cref="MinisignFormatException">A key or signature file is malformed.</exception>
    public static MinisignVerification Verify(string publicKey, string signature, ReadOnlySpan<byte> data) =>
        MinisignVerifier.Verify(MinisignPublicKey.Parse(publicKey), MinisignSignature.Parse(signature), data);

    /// <summary>Verifies a minisign signature over a stream with constant memory.</summary>
    public static MinisignVerification Verify(string publicKey, string signature, Stream data) =>
        MinisignVerifier.Verify(MinisignPublicKey.Parse(publicKey), MinisignSignature.Parse(signature), data);

    /// <summary>Generates a signify key pair (a non-empty passphrase protects the secret key with bcrypt-pbkdf).</summary>
    public static (string PublicKey, string SecretKey) GenerateSignifyKeyPair(string passphrase)
    {
        using SignifySecretKey key = SignifySecretKey.Generate();
        return (key.PublicKey.ToString(), key.ToFile(passphrase));
    }

    /// <summary>Signs data with a signify secret key and returns the signature file text.</summary>
    public static string SignifySign(string secretKey, string passphrase, ReadOnlySpan<byte> data)
    {
        using SignifySecretKey key = SignifySecretKey.Parse(secretKey, passphrase);
        return key.Sign(data).ToString();
    }

    /// <summary>Verifies a signify signature file.</summary>
    /// <exception cref="MinisignFormatException">A key or signature file is malformed.</exception>
    public static SignifyVerification SignifyVerify(string publicKey, string signature, ReadOnlySpan<byte> data) =>
        SignifyVerifier.Verify(SignifyPublicKey.Parse(publicKey), SignifySignature.Parse(signature), data);
}

/// <summary>Offline Sigstore bundle verification in one call.</summary>
public static class Sigstore
{
    /// <summary>Verifies a Sigstore bundle for an artifact against a signer identity and a trusted root. Nothing is fetched.</summary>
    /// <param name="bundleJson">The bundle (<c>.sigstore.json</c>) text.</param>
    /// <param name="artifact">The signed artifact.</param>
    /// <param name="identity">The signer identity the certificate must carry (an e-mail address or a URI).</param>
    /// <param name="issuer">The OIDC issuer the certificate must record.</param>
    /// <param name="trustedRootJson">The trusted root (<c>trusted_root.json</c>) text, obtained and refreshed by the caller.</param>
    /// <returns>A report with every rule; a failed rule is reported, not thrown.</returns>
    /// <exception cref="SigstoreParseException">The bundle or the trusted root is malformed.</exception>
    public static SigstoreVerification Verify(string bundleJson, ReadOnlySpan<byte> artifact, string identity, string issuer, string trustedRootJson) =>
        SigstoreVerifier.Verify(SigstoreBundle.Parse(bundleJson), SigstoreArtifact.FromBytes(artifact), SigstorePolicy.ForIdentity(identity, issuer), SigstoreTrustedRoot.Parse(trustedRootJson));
}
