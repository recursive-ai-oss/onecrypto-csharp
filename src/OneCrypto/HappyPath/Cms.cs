using System.Linq;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// The happy path for CMS (RFC 5652, the format behind S/MIME, <c>openssl cms</c> and PKCS #7): sign, verify, encrypt and decrypt in one call each.
/// The algorithms come from the keys, the recipients' certificates and the <see cref="CryptoPolicy"/> you pass (<see cref="CryptoPolicy.Standard"/> when null),
/// never from a parameter here: a post-quantum or hybrid key signs and decrypts the same way a classical one does, and a recipient's certificate decides how
/// the content key reaches them (RSA key transport, EC/X25519/X448 key agreement, or ML-KEM key encapsulation, RFC 9629).
/// Every call that needs the time takes a <see cref="TimeProvider"/>, <see cref="TimeProvider.System"/> when null.
/// Drop to <see cref="SignedData"/>, <see cref="EnvelopedData"/> and <see cref="AuthEnvelopedData"/> to choose digests, attributes, content types or recipient kinds.
/// </summary>
public static class Cms
{
    // ---- signing ----

    /// <summary>
    /// Signs <paramref name="content"/> and returns a SignedData message that carries the content (an "opaque" or "attached" signature) and the signer's certificate and chain.
    /// </summary>
    /// <param name="content">The data to sign.</param>
    /// <param name="signer">The signer's certificate, key and chain, for example from a PFX through <see cref="PkiIdentity.Load"/>.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    /// <exception cref="PolicyViolationException">The policy refuses the signer's algorithm or key.</exception>
    /// <exception cref="ArgumentException">The signer's key cannot sign.</exception>
    public static byte[] Sign(ReadOnlySpan<byte> content, PkiIdentity signer, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        return Sign(content, signer.Certificate, signer.SigningKey ?? throw NotSigning(), signer.Chain, policy, time);
    }

    /// <summary>As <see cref="Sign(ReadOnlySpan{byte}, PkiIdentity, CryptoPolicy?, TimeProvider?)"/>, with a PKCS #12 (PFX) file on disk.</summary>
    /// <param name="content">The data to sign.</param>
    /// <param name="pfxPath">The PFX file.</param>
    /// <param name="password">The file's password; null for none.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    /// <exception cref="CryptoLoadException">The file cannot be read or the password is wrong.</exception>
    public static byte[] Sign(ReadOnlySpan<byte> content, string pfxPath, string? password, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        using PkiIdentity signer = PkiIdentity.Load(pfxPath, password);
        return Sign(content, signer, policy, time);
    }

    /// <summary>As <see cref="Sign(ReadOnlySpan{byte}, PkiIdentity, CryptoPolicy?, TimeProvider?)"/>, for a key from any backend (in memory, operating system, token, agent, remote service).</summary>
    /// <param name="content">The data to sign.</param>
    /// <param name="certificate">The signer's certificate; its public key must be the key's.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="chain">Certificates to embed besides the signer's; none when null.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    public static byte[] Sign(ReadOnlySpan<byte> content, Certificate certificate, ISigningKey key, IEnumerable<Certificate>? chain = null, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        SignedData.Create(content, [Signer(certificate, key, time)], Options(detached: false, chain, policy)).Encoded.ToArray();

    /// <summary>
    /// Signs <paramref name="content"/> and returns a SignedData message without the content (a "detached" signature): the content travels separately and is
    /// given again to <see cref="VerifyDetached(ReadOnlySpan{byte}, ReadOnlySpan{byte}, IEnumerable{Certificate}, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>.
    /// </summary>
    /// <param name="content">The data to sign.</param>
    /// <param name="signer">The signer's certificate, key and chain.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    public static byte[] SignDetached(ReadOnlySpan<byte> content, PkiIdentity signer, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        return SignDetached(content, signer.Certificate, signer.SigningKey ?? throw NotSigning(), signer.Chain, policy, time);
    }

    /// <summary>As <see cref="SignDetached(ReadOnlySpan{byte}, PkiIdentity, CryptoPolicy?, TimeProvider?)"/>, with a PKCS #12 (PFX) file on disk.</summary>
    /// <param name="content">The data to sign.</param>
    /// <param name="pfxPath">The PFX file.</param>
    /// <param name="password">The file's password; null for none.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    /// <exception cref="CryptoLoadException">The file cannot be read or the password is wrong.</exception>
    public static byte[] SignDetached(ReadOnlySpan<byte> content, string pfxPath, string? password, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        using PkiIdentity signer = PkiIdentity.Load(pfxPath, password);
        return SignDetached(content, signer, policy, time);
    }

    /// <summary>As <see cref="SignDetached(ReadOnlySpan{byte}, PkiIdentity, CryptoPolicy?, TimeProvider?)"/>, for a key from any backend.</summary>
    /// <param name="content">The data to sign.</param>
    /// <param name="certificate">The signer's certificate.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="chain">Certificates to embed besides the signer's; none when null.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    public static byte[] SignDetached(ReadOnlySpan<byte> content, Certificate certificate, ISigningKey key, IEnumerable<Certificate>? chain = null, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        SignedData.Create(content, [Signer(certificate, key, time)], Options(detached: true, chain, policy)).Encoded.ToArray();

    /// <summary>Signs a stream in constant memory and writes a detached SignedData message to <paramref name="output"/>. See <see cref="SignDetached(ReadOnlySpan{byte}, Certificate, ISigningKey, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="content">The data to sign, read once to the end.</param>
    /// <param name="output">Receives the message.</param>
    /// <param name="certificate">The signer's certificate.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="chain">Certificates to embed besides the signer's; none when null.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    public static void SignDetached(Stream content, Stream output, Certificate certificate, ISigningKey key, IEnumerable<Certificate>? chain = null, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        SignedData.SignStream(content, output, [Signer(certificate, key, time)], Options(detached: true, chain, policy));

    /// <summary>Asynchronous twin of <see cref="SignDetached(Stream, Stream, Certificate, ISigningKey, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="content">The data to sign, read once to the end.</param>
    /// <param name="output">Receives the message.</param>
    /// <param name="certificate">The signer's certificate.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="chain">Certificates to embed besides the signer's; none when null.</param>
    /// <param name="policy">Judges the signer's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the signing-time attribute; the system clock when null.</param>
    /// <param name="cancellationToken">Cancels the signing.</param>
    /// <returns>A task that completes when the message is written.</returns>
    public static Task SignDetachedAsync(Stream content, Stream output, Certificate certificate, ISigningKey key, IEnumerable<Certificate>? chain = null, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default) =>
        SignedData.SignStreamAsync(content, output, [Signer(certificate, key, time)], Options(detached: true, chain, policy), cancellationToken);

    // ---- verifying ----

    /// <summary>
    /// Verifies a SignedData message that carries its content: the signature, the signer's certificate and its chain to a trust anchor you name, all judged by the policy at the time.
    /// </summary>
    /// <param name="message">The DER (or BER) message.</param>
    /// <param name="trusted">The trust anchors. Only these are trusted: for a dev CA's signer pass the CA's certificate, for a self-signed signer pass its own certificate. Empty trusts nothing, and the report says so.</param>
    /// <param name="intermediates">Untrusted certificates that may help build the signer's path, besides those in the message.</param>
    /// <param name="policy">Judges every algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>One report per signer with a result per rule. <see cref="SignedDataReport.IsValid"/> is true only when every rule held, and a chain without revocation data says so rather than passing silently.</returns>
    /// <exception cref="CmsParseException">The message is not well-formed CMS.</exception>
    public static SignedDataReport Verify(ReadOnlySpan<byte> message, IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates = null, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        SignedData.Parse(message.ToArray()).Verify(VerifyOptions(trusted, intermediates, policy, time));

    /// <summary>Verifies a detached SignedData message against the content it was made over.</summary>
    /// <param name="message">The DER (or BER) message.</param>
    /// <param name="content">The signed data, byte for byte.</param>
    /// <param name="trusted">The trust anchors; see <see cref="Verify(ReadOnlySpan{byte}, IEnumerable{Certificate}, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>.</param>
    /// <param name="intermediates">Untrusted certificates that may help build the signer's path.</param>
    /// <param name="policy">Judges every algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>One report per signer.</returns>
    /// <exception cref="CmsParseException">The message is not well-formed CMS.</exception>
    public static SignedDataReport VerifyDetached(ReadOnlySpan<byte> message, ReadOnlySpan<byte> content, IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates = null, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        SignedData.Parse(message.ToArray()).Verify(content, VerifyOptions(trusted, intermediates, policy, time));

    /// <summary>Verifies a detached SignedData message against content read from a stream, in constant memory.</summary>
    /// <param name="message">The DER (or BER) message.</param>
    /// <param name="content">The signed data, read once to the end.</param>
    /// <param name="trusted">The trust anchors; see <see cref="Verify(ReadOnlySpan{byte}, IEnumerable{Certificate}, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>.</param>
    /// <param name="intermediates">Untrusted certificates that may help build the signer's path.</param>
    /// <param name="policy">Judges every algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>One report per signer.</returns>
    /// <exception cref="CmsParseException">The message is not well-formed CMS.</exception>
    public static SignedDataReport VerifyDetached(ReadOnlySpan<byte> message, Stream content, IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates = null, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        SignedData.Parse(message.ToArray()).Verify(content, VerifyOptions(trusted, intermediates, policy, time));

    /// <summary>Asynchronous twin of <see cref="VerifyDetached(ReadOnlySpan{byte}, Stream, IEnumerable{Certificate}, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="message">The DER (or BER) message.</param>
    /// <param name="content">The signed data, read once to the end.</param>
    /// <param name="trusted">The trust anchors.</param>
    /// <param name="intermediates">Untrusted certificates that may help build the signer's path.</param>
    /// <param name="policy">Judges every algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>One report per signer.</returns>
    /// <exception cref="CmsParseException">The message is not well-formed CMS.</exception>
    public static Task<SignedDataReport> VerifyDetachedAsync(ReadOnlyMemory<byte> message, Stream content, IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates = null, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default) =>
        SignedData.Parse(message.ToArray()).VerifyAsync(content, VerifyOptions(trusted, intermediates, policy, time), cancellationToken);

    // ---- encrypting ----

    /// <summary>
    /// Encrypts <paramref name="content"/> to one recipient as AuthEnvelopedData (RFC 5083): AES-256-GCM, so a changed message is refused rather than decrypted to garbage.
    /// The recipient's certificate decides how the content key is delivered: RSA key transport (OAEP), key agreement for EC, X25519 and X448 keys, or ML-KEM
    /// key encapsulation for ML-KEM and composite ML-KEM keys (RFC 9629).
    /// </summary>
    /// <param name="content">The plaintext.</param>
    /// <param name="recipient">The recipient's certificate, for example from <see cref="Pki.IssueEncryption"/>.</param>
    /// <param name="policy">Judges the recipient's key and the cipher; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    /// <exception cref="PolicyViolationException">The policy refuses the recipient's key.</exception>
    /// <exception cref="ArgumentException">The certificate's key is not one that can receive an encrypted key.</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> content, Certificate recipient, CryptoPolicy? policy = null) =>
        Encrypt(content, [recipient], policy);

    /// <summary>As <see cref="Encrypt(ReadOnlySpan{byte}, Certificate, CryptoPolicy?)"/>, to several recipients; any one of them can decrypt.</summary>
    /// <param name="content">The plaintext.</param>
    /// <param name="recipients">At least one recipient certificate.</param>
    /// <param name="policy">Judges the recipients' keys and the cipher; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <returns>The DER-encoded ContentInfo.</returns>
    /// <exception cref="ArgumentException">No recipients, or a key that cannot receive an encrypted key.</exception>
    public static byte[] Encrypt(ReadOnlySpan<byte> content, IReadOnlyList<Certificate> recipients, CryptoPolicy? policy = null) =>
        AuthEnvelopedData.Create(content, Recipients(recipients, policy), new CmsEncryptOptions { Policy = policy }).Encoded.ToArray();

    /// <summary>Encrypts a stream to the recipients in constant memory, as <see cref="Encrypt(ReadOnlySpan{byte}, IReadOnlyList{Certificate}, CryptoPolicy?)"/>.</summary>
    /// <param name="plaintext">The data, read once to the end.</param>
    /// <param name="output">Receives the message.</param>
    /// <param name="recipients">At least one recipient certificate.</param>
    /// <param name="policy">Judges the recipients' keys and the cipher; <see cref="CryptoPolicy.Standard"/> when null.</param>
    public static void Encrypt(Stream plaintext, Stream output, IReadOnlyList<Certificate> recipients, CryptoPolicy? policy = null) =>
        AuthEnvelopedData.EncryptStream(plaintext, output, Recipients(recipients, policy), new CmsEncryptOptions { Policy = policy });

    /// <summary>
    /// Decrypts an EnvelopedData or AuthEnvelopedData message with the recipient's key. An authenticated message is released only after its tag has verified.
    /// CBC-encrypted EnvelopedData (what older mail clients write) is decrypted under <c>Standard</c> and refused under <c>Strict</c> and <c>Cnsa2</c>.
    /// </summary>
    /// <param name="message">The DER (or BER) message.</param>
    /// <param name="recipient">The recipient's certificate and key.</param>
    /// <param name="policy">Judges the cipher and the key; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the policy's reference time; the system clock when null.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CmsParseException">The message is not well-formed CMS, or is not encrypted data.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The key is not a recipient, or the message was changed.</exception>
    public static byte[] Decrypt(ReadOnlySpan<byte> message, PkiIdentity recipient, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        return Decrypt(message, recipient.Key, recipient.Certificate, policy, time);
    }

    /// <summary>As <see cref="Decrypt(ReadOnlySpan{byte}, PkiIdentity, CryptoPolicy?, TimeProvider?)"/>, for a key from any backend.</summary>
    /// <param name="message">The DER (or BER) message.</param>
    /// <param name="key">The decryption or agreement key.</param>
    /// <param name="certificate">The recipient's certificate, which lets the library find the recipient entry. With null the entries are tried; for a message with several RSA PKCS #1 v1.5 entries that can fail, see <see cref="CmsDecryptOptions.RecipientIndex"/> and the certificate.</param>
    /// <param name="policy">Judges the cipher and the key; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the policy's reference time; the system clock when null.</param>
    /// <returns>The plaintext.</returns>
    public static byte[] Decrypt(ReadOnlySpan<byte> message, IKey key, Certificate? certificate = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] bytes = message.ToArray();
        ContentInfo info = ContentInfo.Parse(bytes);
        CmsDecryptionKey decryptionKey = CmsDecryptionKey.FromKey(key, certificate);
        var options = new CmsDecryptOptions { Policy = policy, ReferenceTime = policy is null ? null : (time ?? TimeProvider.System).GetUtcNow() };
        return info.ContentType switch
        {
            CmsOids.AuthEnvelopedData => AuthEnvelopedData.Parse(bytes).Decrypt(decryptionKey, options),
            CmsOids.EnvelopedData => EnvelopedData.Parse(bytes).Decrypt(decryptionKey, options),
            _ => throw new CmsParseException("ContentInfo", CmsError.UnexpectedStructure, "The message is not EnvelopedData or AuthEnvelopedData."),
        };
    }

    /// <summary>Decrypts an AuthEnvelopedData stream (what <see cref="Encrypt(Stream, Stream, IReadOnlyList{Certificate}, CryptoPolicy?)"/> writes) in constant memory.</summary>
    /// <param name="message">The message, read once to the end.</param>
    /// <param name="plaintext">Receives the plaintext.</param>
    /// <param name="recipient">The recipient's certificate and key.</param>
    /// <param name="policy">Judges the cipher and the key; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the policy's reference time; the system clock when null.</param>
    public static void Decrypt(Stream message, Stream plaintext, PkiIdentity recipient, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        AuthEnvelopedData.DecryptStream(message, plaintext, CmsDecryptionKey.FromKey(recipient.Key, recipient.Certificate),
            new CmsDecryptOptions { Policy = policy, ReferenceTime = policy is null ? null : (time ?? TimeProvider.System).GetUtcNow() });
    }

    // ---- helpers ----

    private static CmsSignerSpec Signer(Certificate certificate, ISigningKey key, TimeProvider? time)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(key);
        return new CmsSignerSpec { Certificate = certificate, Key = key, SigningTime = (time ?? TimeProvider.System).GetUtcNow() };
    }

    private static SignedDataOptions Options(bool detached, IEnumerable<Certificate>? chain, CryptoPolicy? policy) => new()
    {
        Detached = detached,
        Certificates = [.. chain ?? []],
        Policy = policy,
    };

    private static SignedDataVerifyOptions VerifyOptions(IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates, CryptoPolicy? policy, TimeProvider? time)
    {
        ArgumentNullException.ThrowIfNull(trusted);
        policy ??= CryptoPolicy.Standard;
        DateTimeOffset now = (time ?? TimeProvider.System).GetUtcNow();
        return new SignedDataVerifyOptions
        {
            Policy = policy,
            ReferenceTime = now,
            Chain = new ValidationOptions
            {
                TrustAnchors = [.. trusted.Select(TrustAnchor.FromCertificate)],
                Intermediates = [.. intermediates ?? []],
                ReferenceTime = now,
                Policy = policy,
            },
        };
    }

    // The recipient's key decides the delivery (RFC 5652 §6.2: ktri for RSA, kari for EC/X25519/X448; RFC 9629: KEMRecipientInfo).
    private static List<CmsRecipient> Recipients(IReadOnlyList<Certificate> certificates, CryptoPolicy? policy)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        if (certificates.Count == 0)
        {
            throw new ArgumentException("There must be at least one recipient.", nameof(certificates));
        }

        var list = new List<CmsRecipient>(certificates.Count);
        foreach (Certificate c in certificates)
        {
            list.Add(c.PublicKey.KeyAlgorithm switch
            {
                KeyAlgorithm.Rsa or KeyAlgorithm.RsaOaep => CmsRecipient.KeyTransport(c),
                KeyAlgorithm.EllipticCurve or KeyAlgorithm.X25519 or KeyAlgorithm.X448 => CmsRecipient.KeyAgreement(c),
                KeyAlgorithm.MlKem or KeyAlgorithm.CompositeMlKem => CmsRecipient.Kem(c, CmsIdentifierKind.IssuerAndSerialNumber, policy ?? CryptoPolicy.Standard),
                _ => throw new ArgumentException($"A certificate with a {c.PublicKey.KeyAlgorithm} key cannot receive an encrypted key.", nameof(certificates)),
            });
        }

        return list;
    }

    private static ArgumentException NotSigning() => new("The identity's key cannot sign.", "signer");
}
