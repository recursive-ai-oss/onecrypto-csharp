using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto;

/// <summary>Choices for building encrypted CMS messages.</summary>
public sealed class CmsEncryptOptions
{
    /// <summary>The content type of the plaintext (default id-data).</summary>
    public string ContentType { get; init; } = CmsOids.Data;

    /// <summary>
    /// The content-encryption algorithm. The default is AES-256-CBC for EnvelopedData and EncryptedData, and AES-256-GCM for AuthEnvelopedData.
    /// </summary>
    public string? ContentEncryption { get; init; }

    /// <summary>Allow writing legacy forms (RSA PKCS #1 v1.5 key transport). Reading them is governed by <see cref="CmsDecryptOptions"/>.</summary>
    public bool AllowLegacy { get; init; }

    /// <summary>Unprotected (or unauthenticated) attributes to add.</summary>
    public IReadOnlyList<CmsAttributeEntry> UnprotectedAttributes { get; init; } = [];

    /// <summary>Authenticated attributes for AuthEnvelopedData; they are the AEAD's associated data. Content-type is added when the type is not id-data.</summary>
    public IReadOnlyList<CmsAttributeEntry> AuthenticatedAttributes { get; init; } = [];

    /// <summary>
    /// The policy for new data (default <see cref="Policy.CryptoPolicy.Standard"/>): it judges the content cipher and each recipient's public key
    /// (RSA under 2048 bits is refused, 3072 under Strict). Standard flags CBC content encryption and still writes it; Strict refuses it.
    /// </summary>
    public Policy.CryptoPolicy? Policy { get; init; }
}

/// <summary>Choices for opening encrypted CMS messages. The defaults refuse legacy ciphers.</summary>
public sealed class CmsDecryptOptions
{
    /// <summary>Limits applied while reading and decrypting.</summary>
    public CmsLimits Limits { get; init; } = CmsLimits.Default;

    /// <summary>Accept Triple-DES content (legacy, default false).</summary>
    public bool AllowLegacyCiphers { get; init; }

    /// <summary>
    /// Accept RSA PKCS #1 v1.5 key transport; its failures are made indistinguishable (RFC 3218 §2.3). Default true, except when <see cref="Policy"/> is in FIPS
    /// mode, where NIST SP 800-131A Rev. 2 no longer approves it: then a message that only such a recipient info could open throws
    /// <see cref="Policy.PolicyViolationException"/>, before any private-key operation. Set it to true to read such messages in FIPS mode all the same.
    /// </summary>
    public bool AllowPkcs1V15KeyTransport
    {
        get => _allowPkcs1V15 ?? Policy?.FipsMode != true;
        init => _allowPkcs1V15 = value;
    }

    private readonly bool? _allowPkcs1V15;

    // The policy, not the caller, is what keeps v1.5 out: the refusal is then reported as the policy's.
    internal bool Pkcs1V15RefusedByPolicy => _allowPkcs1V15 is null && Policy?.FipsMode == true;

    /// <summary>
    /// The position in <c>RecipientInfos</c> (from 0, in the order received) of the recipient info that is the caller's. Null (default) picks by the
    /// key's certificate, or else by the subject key identifier of the key. When set, only that recipient info is tried; a certificate given with the
    /// key must still match it. A position the message does not have fails with <see cref="CmsError.NoMatchingRecipient"/>. An RSA PKCS #1 v1.5
    /// recipient info chosen this way still never says whether its RSA block was well formed.
    /// </summary>
    public int? RecipientIndex { get; init; }

    /// <summary>
    /// Try every RSA PKCS #1 v1.5 recipient info in turn and use one whose RSA block comes out (default false). It is needed only for a message with
    /// several such recipient infos, read without the recipient's certificate, a matching subject key identifier or <see cref="RecipientIndex"/>.
    /// Turning it on makes a badly formed RSA block behave differently from a well-formed one, which lets someone who can submit messages and see
    /// whether they decrypt recover keys (RFC 3218 §2.3). Use it only where no sender ever learns whether decryption worked, such as someone opening
    /// their own mail; never in a service. Reading a stream, the first recipient info that comes out is the one used.
    /// </summary>
    public bool TryEveryPkcs1V15Recipient { get; init; }

    /// <summary>
    /// The policy that judges the message's content cipher and the key that opens it. Null applies none. Standard flags CBC content encryption (no
    /// integrity of its own) and decrypts it; Strict refuses it. A refusal throws <see cref="Policy.PolicyViolationException"/> before any key is used.
    /// </summary>
    public Policy.CryptoPolicy? Policy { get; init; }

    /// <summary>The instant the policy is asked about. Required when <see cref="Policy"/> is set; the library never reads a clock.</summary>
    public DateTimeOffset? ReferenceTime { get; init; }
}

/// <summary>The <c>EncryptedContentInfo</c> (RFC 5652 §6.1) shared by EnvelopedData, AuthEnvelopedData and EncryptedData.</summary>
internal sealed class EncryptedContentInfoData
{
    public string ContentType { get; init; } = string.Empty;

    public AlgorithmIdentifier Algorithm { get; init; } = null!;

    public ReadOnlyMemory<byte> Ciphertext { get; init; }

    public bool HasCiphertext { get; init; }

    public static EncryptedContentInfoData Read(ref Asn1Reader r, ReadOnlyMemory<byte> root)
    {
        Asn1Reader s = r.ReadSequence();
        string type = s.ReadObjectIdentifier();
        AlgorithmIdentifier alg = CmsRead.Alg(ref s, root);
        ReadOnlyMemory<byte> data = default;
        bool has = false;
        if (s.HasData)
        {
            // [0] IMPLICIT OCTET STRING, primitive or (BER) constructed.
            data = s.PeekTag().IsConstructed ? s.ReadOctetStringBytes(Asn1Tag.Context(0, true)) : CmsRead.Slice(root, s.ReadOctetString(Asn1Tag.Context(0)));
            has = true;
        }

        s.ThrowIfNotEmpty();
        return new EncryptedContentInfoData { ContentType = type, Algorithm = alg, Ciphertext = data, HasCiphertext = has };
    }

    public static byte[] Encode(string contentType, AlgorithmIdentifier alg, ReadOnlySpan<byte> ciphertext) =>
        DerWriter.Sequence(DerWriter.Oid(contentType), alg.Encoded.ToArray(), DerWriter.ContextPrimitive(0, ciphertext));
}

/// <summary>The content-encryption (or MAC) keys a message gave for one decryption key.</summary>
/// <param name="Keys">The keys to use; empty when nothing could be opened. More than one only when the key has no certificate and several recipients could be it.</param>
/// <param name="Reject">The key only keeps the work going: the operation fails whatever it yields.</param>
/// <param name="Matched">A recipient info was meant for the key.</param>
/// <param name="Several">Several RSA PKCS #1 v1.5 recipient infos could be the key's and none was singled out. Public: it follows from the message and options.</param>
internal readonly record struct OpenedKeys(List<byte[]> Keys, bool Reject, bool Matched, bool Several = false);

/// <summary>Opens recipient infos with a key and returns the content-encryption key.</summary>
internal static class RecipientOpener
{
    /// <summary>Most RSA PKCS #1 v1.5 recipients tried against the whole content when a key has no certificate to pick one.</summary>
    public const int MaxTrials = 16;

    /// <summary>
    /// Tries the recipient infos meant for <paramref name="key"/>. A recipient that fails in no way depending on padding wins when it opens. RSA PKCS #1
    /// v1.5 key transport never says whether it failed: a stand-in key, fixed for this private key and encrypted key, takes the place of the one that did
    /// not come out, and the caller uses it like any other (RFC 3218 §2.3). Which recipient is used never depends on padding either.
    /// </summary>
    /// <param name="recipients">The recipient infos of the message.</param>
    /// <param name="key">The decryption key.</param>
    /// <param name="cekLength">The key length the content algorithm needs, or zero when any length will do (a MAC key).</param>
    /// <param name="standInLength">The length of a stand-in key.</param>
    /// <param name="maxTrials">How many v1.5 candidates the caller can try; one when the content can only be read once.</param>
    /// <param name="options">Decryption options.</param>
    public static OpenedKeys Open(IReadOnlyList<RecipientInfo> recipients, CmsDecryptionKey key, int cekLength, int standInLength, int maxTrials, CmsDecryptOptions options)
    {
        bool matched = false;
        bool transportFailed = false;
        bool refused = false;
        var pkcs1 = new List<KeyTransRecipientInfo>();
        // One PBKDF2 budget for the whole call: each PasswordRecipientInfo asks for its own iteration count, so without it a message with many
        // recipients multiplies the work a wrong password costs (RFC 8018 §5.2 leaves the count to the sender).
        long pbkdf2Budget = options.Limits.MaxPbkdf2IterationsPerMessage;
        bool budgetExceeded = false;
        if (options.RecipientIndex is { } index)
        {
            recipients = index >= 0 && index < recipients.Count
                ? [recipients[index]]
                : throw new CmsParseException("RecipientInfo", CmsError.NoMatchingRecipient, "the message has no recipient info at position CmsDecryptOptions.RecipientIndex");
        }

        foreach (RecipientInfo ri in recipients)
        {
            byte[]? found = null;
            try
            {
                switch (ri)
                {
                    case KeyTransRecipientInfo kt when key.Certificate is null || kt.Identifier.Matches(key.Certificate):
                        if (kt.KeyEncryptionAlgorithm.Oid == KnownOids.RsaEncryption)
                        {
                            if (options.AllowPkcs1V15KeyTransport)
                            {
                                matched = true;
                                pkcs1.Add(kt);
                            }
                            else
                            {
                                refused |= options.Pkcs1V15RefusedByPolicy && key.CanUnwrapPkcs1;
                            }

                            break;
                        }

                        matched = true;
                        found = key.UnwrapKeyTransport(kt.KeyEncryptionAlgorithm, kt.EncryptedKey.Span);
                        transportFailed |= found is null || (cekLength > 0 && found.Length != cekLength);
                        break;
                    case KeyAgreeRecipientInfo ka:
                        found = OpenAgreement(ka, key, ref matched);
                        break;
                    case KekRecipientInfo kek:
                        found = OpenKek(kek, key, ref matched);
                        break;
                    case PasswordRecipientInfo pw:
                        found = OpenPassword(pw, key, options, ref pbkdf2Budget, ref budgetExceeded, ref matched);
                        break;
                    case KemRecipientInfo kem when key.Certificate is null || kem.Identifier.Matches(key.Certificate):
                        matched = true;
                        found = OpenKem(kem, key);
                        break;
                    default:
                        break;
                }
            }
            catch (Exception e) when (!CmsDecryptionKey.IsKeyFailure(e) && e is CryptographicException or ArgumentException or Asn1ParseException or X509ParseException or CmsParseException or (NotSupportedException and not AlgorithmNotSupportedException))
            {
                // A platform that lacks a primitive says so by type: that does not depend on the message, so it is no oracle, and "could not be decrypted" would hide it.
                found = null;
                transportFailed |= ri is KeyTransRecipientInfo;
            }

            if (found is not null && (cekLength == 0 || found.Length == cekLength))
            {
                return new OpenedKeys([found], false, true);
            }
        }

        if (pkcs1.Count > 0)
        {
            if (key.Certificate is null && options.RecipientIndex is null)
            {
                pkcs1 = NamingThisKey(pkcs1, key);
            }

            bool every = options.TryEveryPkcs1V15Recipient;
            var keys = new List<byte[]>();
            foreach (KeyTransRecipientInfo kt in every ? pkcs1 : Candidates(pkcs1, key, maxTrials))
            {
                byte[]? k = key.UnwrapPkcs1(kt.KeyEncryptionAlgorithm, kt.EncryptedKey.Span, cekLength, standInLength, out bool cameOut);
                if (k is null || (every && !cameOut))
                {
                    transportFailed = true;
                }
                else
                {
                    keys.Add(k);
                    if (every && keys.Count == Math.Min(maxTrials, MaxTrials))
                    {
                        break;
                    }
                }
            }

            if (keys.Count > 0)
            {
                return new OpenedKeys(keys, false, true, !every && keys.Count > 1);
            }
        }

        if (transportFailed)
        {
            return new OpenedKeys([RandomNumberGenerator.GetBytes(standInLength)], true, true);
        }

        // Decided by the algorithm identifiers alone: no recipient info meant for this key was opened or tried.
        if (refused && !matched)
        {
            throw new Policy.PolicyViolationException(new Policy.PolicyReport(
            [
                new Policy.PolicyDecision(Policy.PolicyVerdict.Rejected, Policy.CryptoUse.Decrypt, "RSAES-PKCS1-v1_5", "cms.key-transport.pkcs1-v1_5.fips",
                    "RSA PKCS #1 v1.5 key transport is not approved in FIPS mode; set CmsDecryptOptions.AllowPkcs1V15KeyTransport to read the message all the same.",
                    "NIST SP 800-131A Rev. 2 §6"),
            ]));
        }

        if (budgetExceeded)
        {
            throw new CmsParseException("PasswordRecipientInfo", CmsError.LimitExceeded, "the recipients together ask for more PBKDF2 iterations than the limit");
        }

        return new OpenedKeys([], false, matched);
    }

    // A recipient info that names the key by an identifier computed from its public key is the key's, and then only such count. RFC 5280 §4.2.1.2
    // method 1 and 2 (SHA-1 of the subjectPublicKey bits), RFC 7093 §2 methods 1 to 3 (truncated SHA-2) and 4 (a hash of the SubjectPublicKeyInfo).
    private static List<KeyTransRecipientInfo> NamingThisKey(List<KeyTransRecipientInfo> all, CmsDecryptionKey key)
    {
        if (key.PublicKey is not { } pub || !all.Exists(static k => k.Identifier.Kind == CmsIdentifierKind.SubjectKeyIdentifier))
        {
            return all;
        }

        ReadOnlySpan<byte> bits = pub.KeyBits.Span, spki = pub.Encoded.Span;
#pragma warning disable CA5350 // RFC 5280 §4.2.1.2 defines the key identifier with SHA-1; it is a name for a public key and protects nothing.
        byte[] sha1 = SHA1.HashData(bits);
#pragma warning restore CA5350
        byte[] method2 = sha1[^8..];
        method2[0] = (byte)(0x40 | (method2[0] & 0x0F));
        List<byte[]> ids =
        [
            sha1, method2,
            SHA256.HashData(bits)[..20], SHA384.HashData(bits)[..20], SHA512.HashData(bits)[..20],
            SHA256.HashData(spki), SHA384.HashData(spki), SHA512.HashData(spki),
        ];
        List<KeyTransRecipientInfo> named = all.FindAll(k => k.Identifier.Kind == CmsIdentifierKind.SubjectKeyIdentifier
            && ids.Exists(id => k.Identifier.SubjectKeyIdentifier.Span.SequenceEqual(id)));
        return named.Count > 0 ? named : all;
    }

    // Which v1.5 recipients to open, from public data only: the one the certificate names, else those whose encrypted key is as long as the modulus.
    private static List<KeyTransRecipientInfo> Candidates(List<KeyTransRecipientInfo> all, CmsDecryptionKey key, int maxTrials)
    {
        if (all.Count == 1 || key.Certificate is not null)
        {
            return [all[0]];
        }

        List<KeyTransRecipientInfo> fitting = all;
        if (key.PublicKey is { KeyAlgorithm: KeyAlgorithm.Rsa } pub)
        {
            int size = (pub.KeySizeBits + 7) / 8;
            fitting = all.FindAll(k => k.EncryptedKey.Length == size);
            if (fitting.Count == 0)
            {
                return [all[0]];
            }
        }

        if (fitting.Count > maxTrials)
        {
            throw new CmsParseException("RecipientInfo", CmsError.NoMatchingRecipient, "the recipient's certificate is needed: several RSA PKCS #1 v1.5 recipient infos could be this key's. " + EnvelopedData.RecipientHelp);
        }

        return fitting;
    }

    private static byte[]? OpenAgreement(KeyAgreeRecipientInfo ka, CmsDecryptionKey key, ref bool matched)
    {
        if (ka.OriginatorKey is null)
        {
            return null;
        }

        foreach (RecipientEncryptedKey rek in ka.RecipientEncryptedKeys)
        {
            if (key.Certificate is not null && !rek.Identifier.Matches(key.Certificate))
            {
                continue;
            }

            matched = true;
            byte[]? z = key.DeriveAgreementSecret(ka.OriginatorKey);
            if (z is null)
            {
                continue;
            }

            AlgorithmIdentifier wrap = AlgorithmIdentifier.Parse(ka.KeyEncryptionAlgorithm.Parameters);
            int kekBytes = CmsCiphers.WrapKeyBytes(wrap.Oid);
            if (kekBytes == 0)
            {
                continue;
            }

            byte[] kek = CmsCiphers.AgreementKek(ka.KeyEncryptionAlgorithm.Oid, z, wrap, ka.Ukm.Span, kekBytes);
            CryptographicOperations.ZeroMemory(z);
            byte[]? cek = CmsCiphers.Unwrap(wrap.Oid, kek, rek.EncryptedKey.Span);
            CryptographicOperations.ZeroMemory(kek);
            if (cek is not null)
            {
                return cek;
            }
        }

        return null;
    }

    private static byte[]? OpenKek(KekRecipientInfo ri, CmsDecryptionKey key, ref bool matched)
    {
        byte[]? kek = key.GetKeyEncryptionKey(ri.KeyIdentifier.Span);
        if (kek is null)
        {
            return null;
        }

        matched = true;
        byte[]? cek = CmsCiphers.WrapKeyBytes(ri.KeyEncryptionAlgorithm.Oid) == kek.Length ? CmsCiphers.Unwrap(ri.KeyEncryptionAlgorithm.Oid, kek, ri.EncryptedKey.Span) : null;
        CryptographicOperations.ZeroMemory(kek);
        return cek;
    }

    private static byte[]? OpenPassword(PasswordRecipientInfo ri, CmsDecryptionKey key, CmsDecryptOptions options, ref long budget, ref bool budgetExceeded, ref bool matched)
    {
        if (ri.KeyDerivationAlgorithm is not { Oid: CmsOids.Pbkdf2 } kdf || ri.KeyEncryptionAlgorithm.Oid != CmsOids.PwriKek)
        {
            return null;
        }

        // PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER, keyLength INTEGER OPTIONAL, prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
        var r = new Asn1Reader(kdf.Parameters.Span, Asn1Rules.Ber, options.Limits.Asn1);
        Asn1Reader p = r.ReadSequence();
        ReadOnlySpan<byte> salt = p.ReadOctetString();
        int iterations = p.ReadInt32();
        if (p.HasData && p.PeekTag() == new Asn1Tag(Asn1Tags.IntegerType))
        {
            p.ReadInt32();
        }

        string prf = CmsOids.HmacSha1;
        if (p.HasData)
        {
            prf = AlgorithmIdentifier.Parse(p.ReadEncodedValue().ToArray()).Oid;
        }

        HashAlgorithmName hash = prf switch
        {
            CmsOids.HmacSha1 or "1.2.840.113549.2.7" => HashAlgorithmName.SHA1,
            CmsOids.HmacSha256 => HashAlgorithmName.SHA256,
            CmsOids.HmacSha384 => HashAlgorithmName.SHA384,
            CmsOids.HmacSha512 => HashAlgorithmName.SHA512,
            _ => default,
        };
        if (hash == default || iterations < 1 || iterations > options.Limits.MaxPbkdf2Iterations)
        {
            return null;
        }

        // The parameter of id-alg-PWRI-KEK names the cipher that wraps the key; AES-CBC (16-octet blocks) is the one supported.
        AlgorithmIdentifier cipherAlg = AlgorithmIdentifier.Parse(ri.KeyEncryptionAlgorithm.Parameters);
        if (!CmsCiphers.TryGet(cipherAlg.Oid, out ContentCipher c) || c.Kind != CipherKind.Cbc)
        {
            return null;
        }

        CmsCiphers.ReadParameters(c, cipherAlg, out byte[] iv, out _);
        if (iterations > budget)
        {
            budgetExceeded = true;
            return null;
        }

        budget -= iterations;
        byte[]? kek = key.DerivePasswordKey(salt, iterations, hash, c.KeyBytes);
        if (kek is null)
        {
            budget += iterations; // not a password key: nothing was spent
            return null;
        }

        matched = true;
        byte[]? cek = CmsCiphers.Rfc3211Unwrap(kek, iv, ri.EncryptedKey.Span);
        CryptographicOperations.ZeroMemory(kek);
        return cek;
    }

    private static byte[]? OpenKem(KemRecipientInfo ri, CmsDecryptionKey key)
    {
        byte[]? ss = key.Decapsulate(ri.Kem, ri.KemCiphertext.Span);
        if (ss is null)
        {
            return null;
        }

        try
        {
            int kekBytes = CmsCiphers.WrapKeyBytes(ri.Wrap.Oid);
            if (kekBytes == 0 || kekBytes != ri.KekLength)
            {
                return null;
            }

            byte[] kek = CmsCiphers.KemKek(ri.Kdf.Oid, ss, ri.Wrap, ri.KekLength, ri.Ukm.Span);
            try
            {
                return CmsCiphers.Unwrap(ri.Wrap.Oid, kek, ri.EncryptedKey.Span);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
        finally
        {
            // The KEM secret is wiped on every path, including a refused wrap size and an unsupported KDF.
            CryptographicOperations.ZeroMemory(ss);
        }
    }

    /// <summary>The version of EnvelopedData and AuthEnvelopedData's recipient-dependent rule (RFC 5652 §6.1).</summary>
    public static int EnvelopedVersion(IEnumerable<int> recipientVersions, IEnumerable<RecipientKind> kinds, bool hasUnprotectedAttrs)
    {
        if (kinds.Any(static k => k is RecipientKind.Password or RecipientKind.Other))
        {
            return 3;
        }

        return !hasUnprotectedAttrs && recipientVersions.All(static v => v == 0) ? 0 : 2;
    }
}

/// <summary>The kinds of RecipientInfo, for choosing a message version.</summary>
internal enum RecipientKind
{
    KeyTransport,
    KeyAgreement,
    Kek,
    Password,
    Other,
}

/// <summary>
/// A CMS <c>EnvelopedData</c> (RFC 5652 §6): content encrypted with a random key that each recipient gets in their own way. Kept as received.
/// </summary>
public sealed partial class EnvelopedData
{
    private EnvelopedData(int version, ReadOnlyMemory<byte> originator, IReadOnlyList<RecipientInfo> recipients, string contentType, AlgorithmIdentifier alg,
        ReadOnlyMemory<byte> ciphertext, bool hasCiphertext, IReadOnlyList<CmsAttributeEntry>? unprotected, ReadOnlyMemory<byte> encoded, CmsLimits limits)
    {
        Version = version;
        OriginatorInfo = originator;
        RecipientInfos = recipients;
        EncryptedContentType = contentType;
        ContentEncryptionAlgorithm = alg;
        EncryptedContent = ciphertext;
        HasEncryptedContent = hasCiphertext;
        UnprotectedAttributes = unprotected;
        Encoded = encoded;
        Limits = limits;
    }

    /// <summary>The CMS version.</summary>
    public int Version { get; }

    /// <summary>The originatorInfo element as received (certificates and revocation lists of the sender); empty when absent.</summary>
    public ReadOnlyMemory<byte> OriginatorInfo { get; }

    /// <summary>The recipient infos in the order received.</summary>
    public IReadOnlyList<RecipientInfo> RecipientInfos { get; }

    /// <summary>The content type of the plaintext.</summary>
    public string EncryptedContentType { get; }

    /// <summary>The content-encryption algorithm with its parameters (IV).</summary>
    public AlgorithmIdentifier ContentEncryptionAlgorithm { get; }

    /// <summary>The encrypted content octets; empty when <see cref="HasEncryptedContent"/> is false.</summary>
    public ReadOnlyMemory<byte> EncryptedContent { get; }

    /// <summary>False when the encrypted content is held elsewhere.</summary>
    public bool HasEncryptedContent { get; }

    /// <summary>The unprotected attributes, or null.</summary>
    public IReadOnlyList<CmsAttributeEntry>? UnprotectedAttributes { get; }

    /// <summary>The ContentInfo as received or built.</summary>
    public ReadOnlyMemory<byte> Encoded { get; }

    /// <summary>The limits the message was read with.</summary>
    public CmsLimits Limits { get; }

    /// <summary>Reads a ContentInfo holding EnvelopedData.</summary>
    /// <exception cref="CmsParseException">The octets are not EnvelopedData, or exceed a limit.</exception>
    public static EnvelopedData Parse(ReadOnlyMemory<byte> encoded, CmsLimits? limits = null)
    {
        limits ??= CmsLimits.Default;
        ContentInfo ci = ContentInfo.Parse(encoded, limits);
        if (ci.ContentType != CmsOids.EnvelopedData || ci.Content.IsEmpty)
        {
            throw new CmsParseException("EnvelopedData", CmsError.UnexpectedContentType, $"the ContentInfo holds {ci.ContentType}");
        }

        ReadOnlyMemory<byte> root = ci.Content;
        return CmsRead.Run("EnvelopedData", () => ReadBody(root, ci.Encoded, limits));
    }

    /// <summary>Reads a ContentInfo holding EnvelopedData, returning false instead of throwing.</summary>
    public static bool TryParse(ReadOnlyMemory<byte> encoded, out EnvelopedData? value, CmsLimits? limits = null) => CmsRead.Try(() => Parse(encoded, limits), out value);

    private static EnvelopedData ReadBody(ReadOnlyMemory<byte> root, ReadOnlyMemory<byte> ci, CmsLimits limits)
    {
        var top = new Asn1Reader(root.Span, Asn1Rules.Ber, limits.Asn1);
        Asn1Reader s = top.ReadSequence();
        top.ThrowIfNotEmpty();
        int version = s.ReadInt32();
        if (version is < 0 or > 4)
        {
            throw CmsRead.Unsupported("EnvelopedData", $"version {version}");
        }

        ReadOnlyMemory<byte> originator = default;
        if (s.HasData && s.PeekTag() == Asn1Tag.Context(0))
        {
            originator = CmsRead.Slice(root, s.ReadEncodedValue());
        }

        IReadOnlyList<RecipientInfo> recipients = ReadRecipients(ref s, root, limits);
        EncryptedContentInfoData eci = EncryptedContentInfoData.Read(ref s, root);
        List<CmsAttributeEntry>? unprotected = null;
        if (s.HasData && s.PeekTag() == Asn1Tag.Context(1))
        {
            unprotected = CmsAttributeEntry.ReadSet(ref s, root, limits, Asn1Tag.Context(1, true));
        }

        s.ThrowIfNotEmpty();
        return new EnvelopedData(version, originator, recipients, eci.ContentType, eci.Algorithm, eci.Ciphertext, eci.HasCiphertext, unprotected, ci, limits);
    }

    internal static List<RecipientInfo> ReadRecipients(ref Asn1Reader s, ReadOnlyMemory<byte> root, CmsLimits limits)
    {
        Asn1Reader set = s.ReadSet();
        var list = new List<RecipientInfo>();
        while (set.HasData)
        {
            if (list.Count >= limits.MaxRecipients)
            {
                throw CmsRead.Limit("RecipientInfos", $"more than {limits.MaxRecipients} recipients");
            }

            list.Add(RecipientInfo.Read(ref set, root, limits));
        }

        if (list.Count == 0)
        {
            throw CmsRead.Bad("RecipientInfos", "there is no recipient");
        }

        return list;
    }

    internal static RecipientKind KindOf(RecipientInfo r) => r switch
    {
        KeyTransRecipientInfo => RecipientKind.KeyTransport,
        KeyAgreeRecipientInfo => RecipientKind.KeyAgreement,
        KekRecipientInfo => RecipientKind.Kek,
        PasswordRecipientInfo => RecipientKind.Password,
        _ => RecipientKind.Other,
    };

    /// <summary>Encrypts <paramref name="plaintext"/> for the recipients and returns the message (definite-length DER).</summary>
    /// <param name="plaintext">The content.</param>
    /// <param name="recipients">One or more recipients.</param>
    /// <param name="options">Choices, or null for AES-256-CBC.</param>
    public static EnvelopedData Create(ReadOnlySpan<byte> plaintext, IReadOnlyList<CmsRecipient> recipients, CmsEncryptOptions? options = null)
    {
        options ??= new CmsEncryptOptions();
        ContentCipher cipher = PrepareCipher(options, recipients, authenticated: false);
        byte[] cek = RandomNumberGenerator.GetBytes(cipher.KeyBytes);
        byte[] iv = RandomNumberGenerator.GetBytes(cipher.BlockBytes);
        byte[] ciphertext = CmsCiphers.EncryptCbc(cipher, cek, iv, plaintext);
        AlgorithmIdentifier alg = CmsCiphers.Describe(cipher, iv, 0);
        byte[] eci = EncryptedContentInfoData.Encode(options.ContentType, alg, ciphertext);
        return Assemble(recipients, cek, eci, options);
    }

    internal static ContentCipher PrepareCipher(CmsEncryptOptions options, IReadOnlyList<CmsRecipient> recipients, bool authenticated)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (recipients.Count == 0)
        {
            throw new ArgumentException("There must be at least one recipient.", nameof(recipients));
        }

        if (!options.AllowLegacy && recipients.Any(static r => r.IsLegacy))
        {
            throw new NotSupportedException("RSA PKCS #1 v1.5 key transport is legacy: set CmsEncryptOptions.AllowLegacy to write it.");
        }

        ContentCipher cipher = CmsCiphers.Require(options.ContentEncryption ?? (authenticated ? CmsOids.Aes256Gcm : CmsOids.Aes256Cbc));
        if (cipher.Kind == CipherKind.TripleDesCbc || cipher.Authenticated != authenticated)
        {
            throw new NotSupportedException($"{cipher.Name} cannot be written in this content type.");
        }

        // New data: the cipher and every recipient's key go through the policy before a key is generated.
        Policy.CryptoPolicy policy = options.Policy ?? Policy.CryptoPolicy.Standard;
        var decisions = new List<Policy.PolicyDecision>(CmsPolicyChecks.Cipher(policy, cipher, Policy.CryptoUse.Encrypt).Decisions);
        decisions.AddRange(CmsPolicyChecks.Recipients(policy, recipients).Decisions);
        CmsPolicyChecks.ThrowIfRejected(new Policy.PolicyReport(decisions));

        return cipher;
    }

    /// <summary>Wraps the key for every recipient and assembles the EnvelopedData ContentInfo.</summary>
    internal static EnvelopedData Assemble(IReadOnlyList<CmsRecipient> recipients, byte[] cek, byte[] encryptedContentInfo, CmsEncryptOptions options)
    {
        var infos = new List<byte[]>();
        foreach (CmsRecipient r in recipients)
        {
            infos.Add(r.Build(cek, options.Policy));
        }

        CryptographicOperations.ZeroMemory(cek);
        byte[] body = AssembleBody(recipients, infos, encryptedContentInfo, options);
        return Parse(DerWriter.Sequence(DerWriter.Oid(CmsOids.EnvelopedData), DerWriter.Context(0, body)));
    }

    internal static int VersionFor(IReadOnlyList<CmsRecipient> recipients, List<byte[]> infos, CmsEncryptOptions options)
    {
        var kinds = new List<RecipientKind>();
        foreach (byte[] i in infos)
        {
            kinds.Add(i[0] switch { 0x30 => RecipientKind.KeyTransport, 0xA1 => RecipientKind.KeyAgreement, 0xA2 => RecipientKind.Kek, 0xA3 => RecipientKind.Password, _ => RecipientKind.Other });
        }

        return RecipientOpener.EnvelopedVersion(recipients.Select(static r => r.Version), kinds, options.UnprotectedAttributes.Count > 0);
    }

    internal static byte[] AssembleBody(IReadOnlyList<CmsRecipient> recipients, List<byte[]> infos, byte[] encryptedContentInfo, CmsEncryptOptions options)
    {
        int version = VersionFor(recipients, infos, options);
        var parts = new List<byte[]> { DerWriter.SignedInteger(version), DerWriter.Set([.. infos]), encryptedContentInfo };
        if (options.UnprotectedAttributes.Count > 0)
        {
            parts.Add(DerWriter.Retag(CmsAttributeEntry.EncodeSet(options.UnprotectedAttributes), 0xA1));
        }

        return DerWriter.Sequence([.. parts]);
    }

    /// <summary>
    /// Decrypts the content with the key. Nothing is returned unless every check passes: a wrong key, damaged key transport (made
    /// indistinguishable from any other failure, RFC 3218 §2.3), bad padding and every other failure all raise the same
    /// <see cref="CmsParseException"/> with <see cref="CmsError.DecryptionFailed"/>. CBC does not authenticate the content: prefer
    /// <see cref="AuthEnvelopedData"/> when you control the sender.
    /// </summary>
    /// <exception cref="CmsParseException">No recipient matches the key (<see cref="CmsError.NoMatchingRecipient"/>), or decryption failed.</exception>
    public byte[] Decrypt(CmsDecryptionKey key, CmsDecryptOptions? options = null) => DecryptWithReport(key, options).Content;

    /// <summary>
    /// Decrypts like <see cref="Decrypt"/> and says what protected the content: <see cref="CmsDecryptResult.Authenticated"/> is false for CBC, which no
    /// check of its own covers. Under <see cref="Policy.CryptoPolicy.Standard"/> CBC still decrypts, because S/MIME relies on an outer signature over the same
    /// bytes; <see cref="Policy.CryptoPolicy.Strict"/> refuses it before any key is used.
    /// </summary>
    /// <exception cref="CmsParseException">No recipient matches the key (<see cref="CmsError.NoMatchingRecipient"/>), or decryption failed.</exception>
    public CmsDecryptResult DecryptWithReport(CmsDecryptionKey key, CmsDecryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        options ??= new CmsDecryptOptions { Limits = Limits };
        if (!CmsCiphers.TryGet(ContentEncryptionAlgorithm.Oid, out ContentCipher cipher) || cipher.Authenticated || (cipher.Kind == CipherKind.TripleDesCbc && !options.AllowLegacyCiphers))
        {
            throw new CmsParseException("EnvelopedData", CmsError.Unsupported, $"the content-encryption algorithm {ContentEncryptionAlgorithm.Name} is not accepted");
        }

        if (!HasEncryptedContent || EncryptedContent.Length > options.Limits.MaxContentBytes)
        {
            throw new CmsParseException("EnvelopedData", CmsError.UnexpectedStructure, "there is no encrypted content in the message, or it is too large");
        }

        CmsCiphers.ReadParameters(cipher, ContentEncryptionAlgorithm, out byte[] iv, out _);
        CmsPolicyChecks.BeforeDecrypt(options, cipher, key);
        OpenedKeys opened = RecipientOpener.Open(RecipientInfos, key, cipher.KeyBytes, cipher.KeyBytes, int.MaxValue, options);
        if (opened.Keys.Count == 0)
        {
            throw opened.Matched ? DecryptionFailed("EnvelopedData") : new CmsParseException("EnvelopedData", CmsError.NoMatchingRecipient, "no recipient info matches the key");
        }

        byte[] plaintext = [];
        bool ok = TryChooseByPadding(cipher, opened.Keys, iv, EncryptedContent.Span, out byte[] cek)
            && CmsCiphers.TryDecryptCbc(cipher, cek, iv, EncryptedContent.Span, out plaintext);
        foreach (byte[] k in opened.Keys)
        {
            CryptographicOperations.ZeroMemory(k);
        }

        if (!ok || opened.Reject)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw DecryptionFailed("EnvelopedData", opened);
        }

        return new CmsDecryptResult(plaintext, cipher.Name, cipher.Authenticated);
    }

    // One key is used as it is. Several (nothing singles out a recipient) are told apart by the padding of the last block: the one key whose padding
    // fits, or, when more than one fits, the one with strictly the longest, if it is at least 4 octets. A wrong key pads that far by chance once in
    // 2^32, so a shorter "longest" is refused rather than risk returning another key's output. The choice never depends on the RSA padding.
    private static bool TryChooseByPadding(ContentCipher cipher, List<byte[]> keys, byte[] iv, ReadOnlySpan<byte> ciphertext, out byte[] chosen)
    {
        chosen = keys[0];
        int block = cipher.BlockBytes;
        if (keys.Count == 1 || ciphertext.Length < block || ciphertext.Length % block != 0)
        {
            return true;
        }

        byte[] previous = ciphertext.Length > block ? ciphertext.Slice(ciphertext.Length - (2 * block), block).ToArray() : iv;
        int fitting = 0, longest = 0;
        bool tied = false;
        foreach (byte[] k in keys)
        {
            bool fits = CmsCiphers.TryDecryptCbc(cipher, k, previous, ciphertext[^block..], out byte[] tail);
            int padding = block - tail.Length;
            CryptographicOperations.ZeroMemory(tail);
            if (!fits || (fitting > 0 && CryptographicOperations.FixedTimeEquals(chosen, k)))
            {
                continue;
            }

            fitting++;
            tied = padding == longest || (tied && padding < longest);
            if (padding > longest)
            {
                longest = padding;
                chosen = k;
            }
        }

        return fitting == 1 || (fitting > 1 && !tied && longest >= 4);
    }

    internal static CmsParseException DecryptionFailed(string what) => new(what, CmsError.DecryptionFailed, "the message could not be decrypted");

    // What a caller can do about several RSA PKCS #1 v1.5 recipient infos.
    internal const string RecipientHelp =
        "Give the recipient's certificate with the key, or set CmsDecryptOptions.RecipientIndex (a recipient info that names the key by its subject key identifier is found without either). "
        + "CmsDecryptOptions.TryEveryPkcs1V15Recipient tries each one; use it only where no sender ever learns whether decryption worked.";

    // The hint follows from the message and the options alone, so it says nothing about any RSA block.
    internal static CmsParseException DecryptionFailed(string what, OpenedKeys opened) => opened.Several
        ? new(what, CmsError.DecryptionFailed, "the message could not be decrypted. It has several RSA PKCS #1 v1.5 recipient infos and none was singled out, which can be the reason. " + RecipientHelp)
        : DecryptionFailed(what);
}
