using System.Text;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto;

/// <summary>What <see cref="Pgp.Decrypt(ReadOnlySpan{byte}, PgpCertificate, string?, IReadOnlyList{PgpCertificate}?, CryptoPolicy?, TimeProvider?)"/> and the verifying calls return: the data and the report.</summary>
/// <param name="Content">The plaintext (or, for a signed message, the signed data). It is released only after the message's integrity check has passed.</param>
/// <param name="Result">The full report: whether the message was encrypted, how it was protected, and a verdict for every signature (<see cref="PgpReadResult.Signatures"/>).</param>
public sealed record PgpOpenedMessage(byte[] Content, PgpReadResult Result)
{
    /// <summary>True when at least one signature in the message is valid. A message with no signatures has none: check <see cref="PgpReadResult.Signatures"/> when a signature is required.</summary>
    public bool HasValidSignature => Result.HasValidSignature;
}

public static partial class Pgp
{
    // ---- encrypting ----

    /// <summary>
    /// Encrypts <paramref name="data"/> to a recipient's certificate. The container and ciphers come from the recipient's key preferences and the policy
    /// (authenticated encryption: SEIPD v2 with AEAD for modern keys, SEIPD v1 with an integrity check for older ones), and a recipient with a post-quantum
    /// encryption subkey gets it used (<see cref="PgpWriteOptions.ClassicalOnlyRecipients"/> opts out, one level down).
    /// </summary>
    /// <param name="data">The plaintext.</param>
    /// <param name="recipient">The recipient's certificate; secret key material in it is not used.</param>
    /// <param name="armor">True for ASCII armor (text, for mail and pasting), false for the binary form (files).</param>
    /// <param name="policy">Judges the recipient's key and the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the key's validity at encryption time; the system clock when null.</param>
    /// <returns>The encrypted message.</returns>
    /// <exception cref="PgpException">The recipient has no usable encryption key at that time, or the policy refuses the choice.</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> data, PgpCertificate recipient, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        Encrypt(data, [recipient], null, null, armor, policy, time);

    /// <summary>
    /// Encrypts to several recipients, and signs the data as well when <paramref name="signer"/> is given (a certificate with its secret key).
    /// </summary>
    /// <param name="data">The plaintext.</param>
    /// <param name="recipients">At least one certificate; any one of them can decrypt.</param>
    /// <param name="signer">A certificate with secret key material to sign with, or null for no signature.</param>
    /// <param name="signerPassword">The password of the signer's secret key; null for an unprotected key.</param>
    /// <param name="armor">True for ASCII armor, false for the binary form.</param>
    /// <param name="policy">Judges the keys and the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing time and the keys' validity; the system clock when null.</param>
    /// <returns>The encrypted message.</returns>
    /// <exception cref="PgpException">A recipient has no usable encryption key, the signer cannot sign, or the policy refuses the choice.</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> data, IReadOnlyList<PgpCertificate> recipients, PgpCertificate? signer, string? signerPassword = null, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        using var input = new MemoryStream(data.ToArray(), writable: false);
        using var output = new MemoryStream();
        Encrypt(input, output, recipients, signer, signerPassword, armor, policy, time);
        return output.ToArray();
    }

    /// <summary>Encrypts a stream in constant memory. See <see cref="Encrypt(ReadOnlySpan{byte}, IReadOnlyList{PgpCertificate}, PgpCertificate?, string?, bool, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="plaintext">The data, read once to the end.</param>
    /// <param name="output">Receives the message.</param>
    /// <param name="recipients">At least one certificate.</param>
    /// <param name="signer">A certificate with secret key material to sign with, or null.</param>
    /// <param name="signerPassword">The password of the signer's secret key; null for an unprotected key.</param>
    /// <param name="armor">True for ASCII armor, false for the binary form.</param>
    /// <param name="policy">Judges the keys and the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    public static void Encrypt(Stream plaintext, Stream output, IReadOnlyList<PgpCertificate> recipients, PgpCertificate? signer = null, string? signerPassword = null, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (recipients.Count == 0)
        {
            throw new ArgumentException("There must be at least one recipient.", nameof(recipients));
        }

        DateTimeOffset now = Now(time);
        using SignerHolder holder = Unlock(signer, signerPassword, now);
        PgpMessageWriter.Write(plaintext, output, new PgpWriteOptions { Now = now, Recipients = recipients, Signers = holder.Keys, Armor = armor, Policy = policy });
    }

    /// <summary>Encrypts <paramref name="data"/> with a password (a symmetric-key encrypted message). The writer picks the key derivation and the container.</summary>
    /// <param name="data">The plaintext.</param>
    /// <param name="password">The password; it is encoded as UTF-8.</param>
    /// <param name="armor">True for ASCII armor, false for the binary form.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The encrypted message.</returns>
    public static byte[] EncryptWithPassword(ReadOnlySpan<byte> data, string password, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        using var input = new MemoryStream(data.ToArray(), writable: false);
        using var output = new MemoryStream();
        PgpMessageWriter.Write(input, output, new PgpWriteOptions { Now = Now(time), Passwords = [Encoding.UTF8.GetBytes(password)], Armor = armor, Policy = policy });
        return output.ToArray();
    }

    // ---- decrypting ----

    /// <summary>
    /// Decrypts a message with a certificate that holds its secret key. The plaintext is released only after the integrity check (the AEAD tag or the MDC) has passed.
    /// Signatures inside the message are checked against <paramref name="signers"/> and reported, not required.
    /// </summary>
    /// <param name="message">The message, binary or armored.</param>
    /// <param name="secretKey">The recipient's certificate with its secret key material.</param>
    /// <param name="keyPassword">The password of the secret key; null for an unprotected key.</param>
    /// <param name="signers">Certificates to verify the message's signatures against; none when null.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for key validity and signature checks; the system clock when null.</param>
    /// <returns>The plaintext and the report.</returns>
    /// <exception cref="PgpException">The message is malformed, was changed, or no key in the certificate can open it.</exception>
    public static PgpOpenedMessage Decrypt(ReadOnlySpan<byte> message, PgpCertificate secretKey, string? keyPassword = null, IReadOnlyList<PgpCertificate>? signers = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        return Read(message, new PgpReadOptions
        {
            Now = Now(time),
            SecretKeys = [secretKey],
            KeyPasswords = keyPassword is null ? [] : [Encoding.UTF8.GetBytes(keyPassword)],
            Certificates = signers ?? [],
            Policy = policy,
        }, signedOnly: false);
    }

    /// <summary>Decrypts a password-encrypted message. See <see cref="EncryptWithPassword"/>.</summary>
    /// <param name="message">The message, binary or armored.</param>
    /// <param name="password">The password; it is encoded as UTF-8.</param>
    /// <param name="signers">Certificates to verify the message's signatures against; none when null.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The plaintext and the report.</returns>
    /// <exception cref="PgpException">The message is malformed, was changed, or the password is wrong.</exception>
    public static PgpOpenedMessage DecryptWithPassword(ReadOnlySpan<byte> message, string password, IReadOnlyList<PgpCertificate>? signers = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        return Read(message, new PgpReadOptions
        {
            Now = Now(time),
            MessagePasswords = [Encoding.UTF8.GetBytes(password)],
            Certificates = signers ?? [],
            Policy = policy,
        }, signedOnly: false);
    }

    /// <summary>Decrypts a stream in constant memory; the plaintext reaches <paramref name="plaintext"/> only as each authenticated chunk verifies. See <see cref="Decrypt(ReadOnlySpan{byte}, PgpCertificate, string?, IReadOnlyList{PgpCertificate}?, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="message">The message, binary or armored, read once.</param>
    /// <param name="plaintext">Receives the plaintext.</param>
    /// <param name="secretKey">The recipient's certificate with its secret key material.</param>
    /// <param name="keyPassword">The password of the secret key; null for an unprotected key.</param>
    /// <param name="signers">Certificates to verify the message's signatures against; none when null.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The report.</returns>
    public static PgpReadResult Decrypt(Stream message, Stream plaintext, PgpCertificate secretKey, string? keyPassword = null, IReadOnlyList<PgpCertificate>? signers = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        return PgpMessageReader.Read(message, plaintext, new PgpReadOptions
        {
            Now = Now(time),
            SecretKeys = [secretKey],
            KeyPasswords = keyPassword is null ? [] : [Encoding.UTF8.GetBytes(keyPassword)],
            Certificates = signers ?? [],
            Policy = policy,
        });
    }

    // ---- signing ----

    /// <summary>
    /// Makes a detached signature over <paramref name="data"/>, the form for signing a file and publishing the signature beside it (<c>file.sig</c>).
    /// The hash and signature algorithms come from the signing key and the policy.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <param name="signer">A certificate with its secret key material; the signing key valid at that time is used.</param>
    /// <param name="password">The password of the secret key; null for an unprotected key.</param>
    /// <param name="armor">True for ASCII armor, false for the binary form.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing time; the system clock when null.</param>
    /// <returns>The signature packet(s).</returns>
    /// <exception cref="PgpException">The certificate has no usable signing key, or the policy refuses it.</exception>
    public static byte[] SignDetached(ReadOnlySpan<byte> data, PgpCertificate signer, string? password = null, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        using var input = new MemoryStream(data.ToArray(), writable: false);
        using var output = new MemoryStream();
        SignDetached(input, output, signer, password, armor, policy, time);
        return output.ToArray();
    }

    /// <summary>Makes a detached signature over a stream in constant memory. See <see cref="SignDetached(ReadOnlySpan{byte}, PgpCertificate, string?, bool, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="data">The data to sign, read once to the end.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="signer">A certificate with its secret key material.</param>
    /// <param name="password">The password of the secret key; null for an unprotected key.</param>
    /// <param name="armor">True for ASCII armor, false for the binary form.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing time; the system clock when null.</param>
    public static void SignDetached(Stream data, Stream signature, PgpCertificate signer, string? password = null, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        DateTimeOffset now = Now(time);
        using SignerHolder holder = Unlock(signer, password, now);
        PgpMessageWriter.SignDetached(data, signature, new PgpWriteOptions { Now = now, Signers = holder.Keys, Armor = armor, Policy = policy });
    }

    /// <summary>Signs <paramref name="data"/> into a message that carries it (an "inline" signature: the data is inside the signed message).</summary>
    /// <param name="data">The data to sign.</param>
    /// <param name="signer">A certificate with its secret key material.</param>
    /// <param name="password">The password of the secret key; null for an unprotected key.</param>
    /// <param name="armor">True for ASCII armor, false for the binary form.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing time; the system clock when null.</param>
    /// <returns>The signed message.</returns>
    public static byte[] Sign(ReadOnlySpan<byte> data, PgpCertificate signer, string? password = null, bool armor = false, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        DateTimeOffset now = Now(time);
        using SignerHolder holder = Unlock(signer, password, now);
        using var input = new MemoryStream(data.ToArray(), writable: false);
        using var output = new MemoryStream();
        PgpMessageWriter.Write(input, output, new PgpWriteOptions { Now = now, Signers = holder.Keys, Armor = armor, Policy = policy });
        return output.ToArray();
    }

    // ---- verifying ----

    /// <summary>Verifies a detached signature over <paramref name="data"/> against the certificates you trust to have signed it.</summary>
    /// <param name="data">The signed data, byte for byte.</param>
    /// <param name="signature">The signature, binary or armored.</param>
    /// <param name="signers">The certificates a signature may come from. A signature by any other key is reported as unknown, not valid.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>A verdict per signature in <see cref="PgpReadResult.Signatures"/>; <see cref="PgpReadResult.HasValidSignature"/> is the one-line answer.</returns>
    /// <exception cref="PgpException">The signature input holds no signature.</exception>
    public static PgpReadResult VerifyDetached(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, IReadOnlyList<PgpCertificate> signers, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        using var d = new MemoryStream(data.ToArray(), writable: false);
        using var s = new MemoryStream(signature.ToArray(), writable: false);
        return VerifyDetached(d, s, signers, policy, time);
    }

    /// <summary>Verifies a detached signature over a stream in constant memory. See <see cref="VerifyDetached(ReadOnlySpan{byte}, ReadOnlySpan{byte}, IReadOnlyList{PgpCertificate}, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="data">The signed data, read once to the end.</param>
    /// <param name="signature">The signature, binary or armored.</param>
    /// <param name="signers">The certificates a signature may come from.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>A verdict per signature.</returns>
    public static PgpReadResult VerifyDetached(Stream data, Stream signature, IReadOnlyList<PgpCertificate> signers, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(signers);
        return PgpMessageReader.VerifyDetached(data, signature, new PgpReadOptions { Now = Now(time), Certificates = signers, Policy = policy });
    }

    /// <summary>Verifies an inline-signed message (binary, armored, or the cleartext form) and returns the signed data.</summary>
    /// <param name="message">The signed message.</param>
    /// <param name="signers">The certificates a signature may come from.</param>
    /// <param name="policy">Judges the algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>The data and a verdict per signature.</returns>
    public static PgpOpenedMessage Verify(ReadOnlySpan<byte> message, IReadOnlyList<PgpCertificate> signers, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(signers);
        return Read(message, new PgpReadOptions { Now = Now(time), Certificates = signers, Policy = policy }, signedOnly: true);
    }

    // ---- helpers ----

    private static PgpOpenedMessage Read(ReadOnlySpan<byte> message, PgpReadOptions options, bool signedOnly)
    {
        using var input = new MemoryStream(message.ToArray(), writable: false);
        using var output = new MemoryStream();
        PgpReadResult result = signedOnly ? PgpMessageReader.ReadSigned(input, output, options) : PgpMessageReader.Read(input, output, options);
        return new PgpOpenedMessage(output.ToArray(), result);
    }

    private static DateTimeOffset Now(TimeProvider? time) => (time ?? TimeProvider.System).GetUtcNow();

    private static SignerHolder Unlock(PgpCertificate? signer, string? password, DateTimeOffset now)
    {
        if (signer is null)
        {
            return new SignerHolder([]);
        }

        PgpKey key = signer.FindSigningKey(now) ?? throw new PgpException(PgpFailure.Unsupported, "The certificate has no signing key that is valid now.");
        return new SignerHolder([PgpSecretKey.Unlock(key, password is null ? [] : [Encoding.UTF8.GetBytes(password)])]);
    }

    private sealed class SignerHolder(PgpSecretKey[] keys) : IDisposable
    {
        public IReadOnlyList<PgpSecretKey> Keys { get; } = keys;

        public void Dispose()
        {
            foreach (PgpSecretKey k in keys)
            {
                k.Dispose();
            }
        }
    }
}
