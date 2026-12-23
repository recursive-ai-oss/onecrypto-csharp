using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>The kinds of PKIBody (RFC 4210 §5.1.2) the client sends or reads.</summary>
public enum CmpBodyType
{
    /// <summary>Initialization request (<c>ir</c>, 0).</summary>
    InitializationRequest = 0,

    /// <summary>Initialization response (<c>ip</c>, 1).</summary>
    InitializationResponse = 1,

    /// <summary>Certification request (<c>cr</c>, 2).</summary>
    CertificationRequest = 2,

    /// <summary>Certification response (<c>cp</c>, 3).</summary>
    CertificationResponse = 3,

    /// <summary>PKCS #10 certification request (<c>p10cr</c>, 4).</summary>
    Pkcs10Request = 4,

    /// <summary>Key update request (<c>kur</c>, 7).</summary>
    KeyUpdateRequest = 7,

    /// <summary>Key update response (<c>kup</c>, 8).</summary>
    KeyUpdateResponse = 8,

    /// <summary>Revocation request (<c>rr</c>, 11).</summary>
    RevocationRequest = 11,

    /// <summary>Revocation response (<c>rp</c>, 12).</summary>
    RevocationResponse = 12,

    /// <summary>PKI confirmation (<c>pkiconf</c>, 19).</summary>
    PkiConfirmation = 19,

    /// <summary>General message (<c>genm</c>, 21).</summary>
    GeneralMessage = 21,

    /// <summary>General response (<c>genp</c>, 22).</summary>
    GeneralResponse = 22,

    /// <summary>Error message (<c>error</c>, 23).</summary>
    Error = 23,

    /// <summary>Certificate confirmation (<c>certConf</c>, 24).</summary>
    CertificateConfirmation = 24,

    /// <summary>Polling request (<c>pollReq</c>, 25).</summary>
    PollRequest = 25,

    /// <summary>Polling response (<c>pollRep</c>, 26).</summary>
    PollResponse = 26,
}

/// <summary>PKIStatus (RFC 4210 §5.2.3).</summary>
public enum CmpStatus
{
    /// <summary>The request was granted as asked.</summary>
    Accepted = 0,

    /// <summary>Granted, with some changes (the certificate may differ from the template).</summary>
    GrantedWithModifications = 1,

    /// <summary>The request was refused.</summary>
    Rejection = 2,

    /// <summary>The request is being processed; poll.</summary>
    Waiting = 3,

    /// <summary>A warning that revocation is imminent.</summary>
    RevocationWarning = 4,

    /// <summary>A notice that revocation has happened.</summary>
    RevocationNotification = 5,

    /// <summary>A warning that a key update is due.</summary>
    KeyUpdateWarning = 6,
}

/// <summary>One PKIStatusInfo (RFC 4210 §5.2.3): status, free text and the failure bits.</summary>
public sealed class CmpStatusInfo
{
    private static readonly string[] FailureNames =
    [
        "badAlg", "badMessageCheck", "badRequest", "badTime", "badCertId", "badDataFormat", "wrongAuthority", "incorrectData", "missingTimeStamp", "badPOP",
        "certRevoked", "certConfirmed", "wrongIntegrity", "badRecipientNonce", "timeNotAvailable", "unacceptedPolicy", "unacceptedExtension", "addInfoNotAvailable",
        "badSenderNonce", "badCertTemplate", "signerNotTrusted", "transactionIdInUse", "unsupportedVersion", "notAuthorized", "systemUnavail", "systemFailure", "duplicateCertReq",
    ];

    internal CmpStatusInfo(CmpStatus status, IReadOnlyList<string> text, IReadOnlyList<string> failures)
    {
        Status = status;
        StatusText = text;
        Failures = failures;
    }

    /// <summary>The status.</summary>
    public CmpStatus Status { get; }

    /// <summary>The server's explanation, as sent (untrusted text).</summary>
    public IReadOnlyList<string> StatusText { get; }

    /// <summary>The names of the PKIFailureInfo bits that are set, for example <c>badPOP</c>.</summary>
    public IReadOnlyList<string> Failures { get; }

    /// <summary>True for <see cref="CmpStatus.Accepted"/> and <see cref="CmpStatus.GrantedWithModifications"/>.</summary>
    public bool IsGranted => Status is CmpStatus.Accepted or CmpStatus.GrantedWithModifications;

    internal static CmpStatusInfo Read(Asn1Element e)
    {
        if (!e.IsSequence)
        {
            throw JsonIn.Bad("PKIStatusInfo is not a SEQUENCE");
        }

        List<Asn1Element> kids = CmpAsn.Kids(e, 3);
        int status = kids.Count == 0 ? -1 : Asn1Values.TrySmallInt(kids[0]);
        if (status is < 0 or > 6)
        {
            throw JsonIn.Bad("PKIStatusInfo has no valid status");
        }

        var text = new List<string>();
        var failures = new List<string>();
        for (int i = 1; i < kids.Count; i++)
        {
            if (kids[i].IsSequence)
            {
                foreach (Asn1Element s in CmpAsn.Kids(kids[i], 16))
                {
                    text.Add(CmpAsn.Text(s));
                }
            }
            else if (kids[i].IsUniversal(Asn1Tags.BitString) && kids[i].Content.Length >= 1)
            {
                ReadOnlySpan<byte> bits = kids[i].Content.Span[1..];
                for (int bit = 0; bit < FailureNames.Length && (bit / 8) < bits.Length; bit++)
                {
                    if ((bits[bit / 8] & (0x80 >> (bit % 8))) != 0)
                    {
                        failures.Add(FailureNames[bit]);
                    }
                }
            }
        }

        return new CmpStatusInfo((CmpStatus)status, text, failures);
    }
}

/// <summary>A parsed PKIMessage (RFC 4210 §5.1): the header fields the client checks, the body, the protection and the extra certificates. It keeps the received bytes.</summary>
public sealed class CmpMessage
{
    internal CmpMessage(byte[] encoded, int pvno, byte[] transactionId, byte[] senderNonce, byte[] recipientNonce, AlgorithmIdentifier? protectionAlgorithm, byte[] senderKeyId,
        bool implicitConfirm, byte[] protectedPart, byte[] protection, IReadOnlyList<Certificate> extraCertificates, Asn1Element body, byte[] senderName)
    {
        Encoded = encoded;
        Version = pvno;
        TransactionId = transactionId;
        SenderNonce = senderNonce;
        RecipientNonce = recipientNonce;
        ProtectionAlgorithm = protectionAlgorithm;
        SenderKeyId = senderKeyId;
        ImplicitConfirm = implicitConfirm;
        ProtectedPart = protectedPart;
        Protection = protection;
        ExtraCertificates = extraCertificates;
        BodyElement = body;
        SenderName = senderName;
    }

    /// <summary>The message as received.</summary>
    public byte[] Encoded { get; }

    /// <summary>The header's <c>pvno</c>: 2 (RFC 4210) or 3 (RFC 9810).</summary>
    public int Version { get; }

    /// <summary>The transaction identifier, empty when absent.</summary>
    public byte[] TransactionId { get; }

    /// <summary>The sender nonce.</summary>
    public byte[] SenderNonce { get; }

    /// <summary>The recipient nonce.</summary>
    public byte[] RecipientNonce { get; }

    /// <summary>The protection algorithm, or null for an unprotected message.</summary>
    public AlgorithmIdentifier? ProtectionAlgorithm { get; }

    /// <summary>The sender's key identifier (<c>senderKID</c>), empty when absent.</summary>
    public byte[] SenderKeyId { get; }

    /// <summary>The DER of the sender's directoryName, empty when the sender is not a directory name.</summary>
    public byte[] SenderName { get; }

    /// <summary>True when the header's <c>generalInfo</c> carries <c>implicitConfirm</c> (RFC 9810 §5.1.1.1).</summary>
    public bool ImplicitConfirm { get; }

    /// <summary>The certificates sent in <c>extraCerts</c>.</summary>
    public IReadOnlyList<Certificate> ExtraCertificates { get; }

    /// <summary>The body's type, from its context tag.</summary>
    public CmpBodyType BodyType => (CmpBodyType)BodyElement.TagNumber;

    internal byte[] ProtectedPart { get; }

    internal byte[] Protection { get; }

    internal Asn1Element BodyElement { get; }

    /// <summary>Reads a PKIMessage.</summary>
    /// <param name="der">The octets.</param>
    /// <exception cref="EnrollmentException">The message is malformed (<see cref="EnrollmentFailure.MalformedResponse"/>).</exception>
    public static CmpMessage Parse(ReadOnlyMemory<byte> der)
    {
        try
        {
            return ParseCore(der);
        }
        catch (Asn1ParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the PKIMessage is not valid ASN.1: " + ex.Message, ex);
        }
        catch (X509ParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "a certificate in the PKIMessage does not parse: " + ex.Message, ex);
        }
    }

    /// <summary>Reads a PKIMessage, returning false instead of throwing.</summary>
    /// <param name="der">The octets.</param>
    /// <param name="message">The message when true.</param>
    public static bool TryParse(ReadOnlyMemory<byte> der, out CmpMessage? message)
    {
        try
        {
            message = Parse(der);
            return true;
        }
        catch (EnrollmentException)
        {
            message = null;
            return false;
        }
    }

    private static CmpMessage ParseCore(ReadOnlyMemory<byte> der)
    {
        Asn1Element root = Asn1Element.Read(der, Asn1Rules.Der);
        if (!root.IsSequence)
        {
            throw JsonIn.Bad("a PKIMessage is a SEQUENCE");
        }

        List<Asn1Element> parts = CmpAsn.Kids(root, 4);
        if (parts.Count < 2 || !parts[0].IsSequence || parts[1].TagClass != (int)Asn1TagClass.ContextSpecific)
        {
            throw JsonIn.Bad("a PKIMessage has a header and a body");
        }

        Asn1Element header = parts[0];
        List<Asn1Element> h = CmpAsn.Kids(header, 16);
        if (h.Count < 3)
        {
            throw JsonIn.Bad("a PKIHeader has pvno, sender and recipient");
        }

        int pvno = Asn1Values.TrySmallInt(h[0]);
        byte[] txid = [], sn = [], rn = [], kid = [], senderName = [];
        AlgorithmIdentifier? alg = null;
        bool implicitConfirm = false;
        if (h[1].IsContext(4) && h[1].Content.Length > 0)
        {
            senderName = h[1].Content.ToArray();
        }

        for (int i = 3; i < h.Count; i++)
        {
            Asn1Element f = h[i];
            if (f.TagClass != (int)Asn1TagClass.ContextSpecific)
            {
                continue;
            }

            switch (f.TagNumber)
            {
                case 1:
                    alg = AlgorithmIdentifier.Parse(CmpAsn.Inner(f));
                    break;
                case 2:
                    kid = CmpAsn.OctetsOf(f);
                    break;
                case 4:
                    txid = CmpAsn.OctetsOf(f);
                    break;
                case 5:
                    sn = CmpAsn.OctetsOf(f);
                    break;
                case 6:
                    rn = CmpAsn.OctetsOf(f);
                    break;
                case 8:
                    foreach (Asn1Element itv in CmpAsn.Kids(f, 2).SelectMany(static s => CmpAsn.Kids(s, 64)))
                    {
                        List<Asn1Element> pair = CmpAsn.Kids(itv, 2);
                        implicitConfirm |= pair.Count > 0 && Asn1Values.TryOid(pair[0]) == CmpOids.ImplicitConfirm;
                    }

                    break;
            }
        }

        byte[] protectedPart = DerWriter.Sequence(header.Encoded.ToArray(), parts[1].Encoded.ToArray());
        byte[] protection = [];
        var extra = new List<Certificate>();
        for (int i = 2; i < parts.Count; i++)
        {
            if (parts[i].IsContext(0))
            {
                Asn1Element bits = Asn1Element.Read(parts[i].Content, Asn1Rules.Der);
                protection = bits.IsUniversal(Asn1Tags.BitString) && bits.Content.Length > 1 ? bits.Content[1..].ToArray() : [];
            }
            else if (parts[i].IsContext(1))
            {
                Asn1Element seq = Asn1Element.Read(parts[i].Content, Asn1Rules.Der);
                foreach (Asn1Element c in CmpAsn.Kids(seq, 64))
                {
                    extra.Add(Certificate.Parse(c.Encoded));
                }
            }
        }

        return new CmpMessage(der.ToArray(), pvno, txid, sn, rn, alg, kid, implicitConfirm, protectedPart, protection, extra, parts[1], senderName);
    }
}

internal static class CmpOids
{
    internal const string ImplicitConfirm = "1.3.6.1.5.5.7.4.13";
    internal const string ConfirmWaitTime = "1.3.6.1.5.5.7.4.14";
    internal const string PasswordBasedMac = "1.2.840.113533.7.66.13";
    internal const string Pbmac1 = "1.2.840.113549.1.5.14";
    internal const string Pbkdf2 = "1.2.840.113549.1.5.12";
    internal const string HmacSha1 = "1.3.6.1.5.5.8.1.2";
    internal const string HmacSha256 = "1.2.840.113549.2.9";
    internal const string HmacSha384 = "1.2.840.113549.2.10";
    internal const string HmacSha512 = "1.2.840.113549.2.11";
    internal const string OldCertId = "1.3.6.1.5.5.7.5.1.5";
    internal const string ReasonCode = "2.5.29.21";
}

internal static class CmpAsn
{
    /// <summary>The children of a constructed element, bounded; a primitive element or an over-large one is a malformed response.</summary>
    internal static List<Asn1Element> Kids(Asn1Element e, int max)
    {
        var list = new List<Asn1Element>();
        if (!Asn1Element.TryChildren(e, max, list, out string? error))
        {
            throw JsonIn.Bad("malformed ASN.1 structure: " + error);
        }

        return list;
    }

    /// <summary>The single element inside an EXPLICIT tag.</summary>
    internal static ReadOnlyMemory<byte> Inner(Asn1Element explicitTag) => Asn1Element.Read(explicitTag.Content, Asn1Rules.Der).Encoded;

    internal static byte[] OctetsOf(Asn1Element explicitTag)
    {
        Asn1Element inner = Asn1Element.Read(explicitTag.Content, Asn1Rules.Der);
        return inner.IsUniversal(Asn1Tags.OctetString) ? inner.Content.ToArray() : throw JsonIn.Bad("an OCTET STRING was expected");
    }

    internal static string Text(Asn1Element s) => EnrollmentHttp.Utf8(s.Content.ToArray(), 256);

    internal static byte[] Integer(long v) => DerWriter.SignedInteger(v);

    internal static byte[] BitString(ReadOnlySpan<byte> data) => DerWriter.Tlv(0x03, [[0x00, .. data]]);

    internal static byte[] GeneralizedTime(DateTimeOffset t) => DerWriter.GeneralizedTime(t);

    internal static byte[] DirectoryName(DistinguishedName? name) => DerWriter.Context(4, name?.Encoded.ToArray() ?? DerWriter.Sequence());

    /// <summary>The digest OID a certificate's signature algorithm names, for the certHash of a certConf (RFC 4210 §5.3.18; RFC 9810 says to use the hash of the signature algorithm).</summary>
    internal static HashAlgorithmName HashOf(Certificate cert)
    {
        string name = cert.SignatureAlgorithm.Name;
        return name.Contains("384", StringComparison.Ordinal) ? HashAlgorithmName.SHA384
            : name.Contains("512", StringComparison.Ordinal) ? HashAlgorithmName.SHA512
            : HashAlgorithmName.SHA256;
    }
}

/// <summary>How the client protects its messages (RFC 4210 §5.1.3).</summary>
public abstract class CmpProtection
{
    private protected CmpProtection()
    {
    }

    /// <summary>Protects with a shared secret by password-based MAC: <c>PasswordBasedMac</c> (RFC 4210 §5.1.3.1, the algorithm OpenSSL's CMP uses by default) with SHA-256 and HMAC-SHA-256.</summary>
    /// <param name="secret">The shared secret.</param>
    /// <param name="keyId">The reference the CA knows the secret by, sent as <c>senderKID</c> (RFC 9483 §3.1 calls it the reference value).</param>
    /// <param name="iterations">The iteration count (default 10000).</param>
    public static CmpProtection PasswordBasedMac(ReadOnlyMemory<byte> secret, ReadOnlyMemory<byte> keyId, int iterations = 10_000) => new MacProtection(secret, keyId, iterations, pbmac1: false);

    /// <summary>Protects with a shared secret by PBMAC1 (RFC 8018 §7.1; RFC 9483 §3.2 requires its support): PBKDF2 with HMAC-SHA-256 and a 32-byte key, then HMAC-SHA-256.</summary>
    /// <param name="secret">The shared secret.</param>
    /// <param name="keyId">The reference the CA knows the secret by.</param>
    /// <param name="iterations">The PBKDF2 iteration count (default 10000).</param>
    public static CmpProtection Pbmac1(ReadOnlyMemory<byte> secret, ReadOnlyMemory<byte> keyId, int iterations = 10_000) => new MacProtection(secret, keyId, iterations, pbmac1: true);

    /// <summary>Protects with a signature by a certificate's key (RFC 4210 §5.1.3.3). The certificate and <paramref name="extraCertificates"/> go in <c>extraCerts</c>.</summary>
    /// <param name="certificate">The signer's certificate (an existing one for key update and revocation, or a CMP protection certificate).</param>
    /// <param name="key">Its key, behind any key backend.</param>
    /// <param name="extraCertificates">Certificates of the chain to send as well.</param>
    public static CmpProtection Signature(Certificate certificate, Keys.ISigningKey key, IReadOnlyList<Certificate>? extraCertificates = null) => new SignatureProtection(certificate, key, extraCertificates ?? []);

    /// <summary>Fixes the algorithm identifier (with a fresh salt for a MAC), the sender and the extra certificates; <see cref="Prepared.Compute"/> then protects the final bytes with exactly those parameters.</summary>
    internal abstract Prepared Prepare();

    internal sealed record Prepared(AlgorithmIdentifier Algorithm, byte[] SenderKeyId, IReadOnlyList<Certificate> ExtraCertificates, DistinguishedName? Sender, Func<byte[], byte[]> Compute);

    internal abstract bool VerifyResponse(CmpMessage response, IReadOnlyList<Certificate> trusted, DateTimeOffset now, out string reason, out Certificate? signer);

    internal sealed class MacProtection : CmpProtection
    {
        private readonly byte[] _secret;
        private readonly byte[] _keyId;
        private readonly int _iterations;
        private readonly bool _pbmac1;

        internal MacProtection(ReadOnlyMemory<byte> secret, ReadOnlyMemory<byte> keyId, int iterations, bool pbmac1)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1);
            _secret = secret.ToArray();
            _keyId = keyId.ToArray();
            _iterations = iterations;
            _pbmac1 = pbmac1;
        }

        internal override Prepared Prepare()
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            if (_pbmac1)
            {
                // RFC 8018 §A.5 PBMAC1-params: the key derivation function (PBKDF2 with HMAC-SHA-256) and the message authentication scheme (HMAC-SHA-256).
                byte[] hmac256 = AlgorithmIdentifier.Create(CmpOids.HmacSha256, DerWriter.Null()).Encoded.ToArray();
                byte[] kdf = DerWriter.Sequence(DerWriter.Oid(CmpOids.Pbkdf2), DerWriter.Sequence(DerWriter.OctetString(salt), CmpAsn.Integer(_iterations), CmpAsn.Integer(32), hmac256));
                AlgorithmIdentifier alg1 = AlgorithmIdentifier.Create(CmpOids.Pbmac1, DerWriter.Sequence(kdf, hmac256));
                return new Prepared(alg1, _keyId, [], null, part =>
                {
                    byte[] key = Rfc2898DeriveBytes.Pbkdf2(_secret, salt, _iterations, HashAlgorithmName.SHA256, 32);
                    try
                    {
                        return HMACSHA256.HashData(key, part);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(key);
                    }
                });
            }

            // RFC 4210 §5.1.3.1: PBMParameter { salt, owf, iterationCount, mac }.
            byte[] owf = AlgorithmIdentifier.Create(KnownOids.Sha256, DerWriter.Null()).Encoded.ToArray();
            byte[] mac = AlgorithmIdentifier.Create(CmpOids.HmacSha256, DerWriter.Null()).Encoded.ToArray();
            AlgorithmIdentifier alg = AlgorithmIdentifier.Create(CmpOids.PasswordBasedMac, DerWriter.Sequence(DerWriter.OctetString(salt), owf, CmpAsn.Integer(_iterations), mac));
            return new Prepared(alg, _keyId, [], null, part =>
            {
                byte[] baseKey = PbmKey(_secret, salt, _iterations);
                try
                {
                    return HMACSHA256.HashData(baseKey, part);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(baseKey);
                }
            });
        }

        internal override bool VerifyResponse(CmpMessage response, IReadOnlyList<Certificate> trusted, DateTimeOffset now, out string reason, out Certificate? signer)
        {
            signer = null;
            reason = string.Empty;
            AlgorithmIdentifier? alg = response.ProtectionAlgorithm;
            if (alg is null || response.Protection.Length == 0)
            {
                reason = "the response is not protected";
                return false;
            }

            try
            {
                byte[] expected = alg.Oid == CmpOids.PasswordBasedMac ? PbmMac(alg, response) : alg.Oid == CmpOids.Pbmac1 ? Pbmac1Mac(alg, response) : throw new FormatException("the response is not MAC-protected (" + alg.Oid + ")");
                if (!CryptographicOperations.FixedTimeEquals(expected, response.Protection))
                {
                    reason = "the response's MAC does not verify";
                    return false;
                }

                return true;
            }
            catch (Exception ex) when (ex is FormatException or Asn1ParseException or ArgumentException or CryptographicException)
            {
                reason = ex.Message;
                return false;
            }
        }

        private byte[] PbmMac(AlgorithmIdentifier alg, CmpMessage response)
        {
            var seq = Asn1Element.Read(alg.Parameters, Asn1Rules.Der);
            List<Asn1Element> kids = CmpAsn.Kids(seq, 4);
            if (kids.Count != 4)
            {
                throw new FormatException("malformed PBMParameter");
            }

            byte[] salt = kids[0].Content.ToArray();
            int count = Asn1Values.TrySmallInt(kids[2]);
            if (count is < 1 or > 1_000_000)
            {
                throw new FormatException("PBM iteration count out of range");
            }

            string? owf = Asn1Values.TryOid(CmpAsn.Kids(kids[1], 2)[0]);
            string? mac = Asn1Values.TryOid(CmpAsn.Kids(kids[3], 2)[0]);
            HashAlgorithmName hash = owf switch
            {
                "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
                KnownOids.Sha256 => HashAlgorithmName.SHA256,
                "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
                "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512,
                _ => throw new FormatException("unsupported PBM one-way function " + owf),
            };
            byte[] key = PbmKey(_secret, salt, count, hash);
            try
            {
                return mac switch
                {
                    CmpOids.HmacSha256 => HMACSHA256.HashData(key, response.ProtectedPart),
                    CmpOids.HmacSha384 => HMACSHA384.HashData(key, response.ProtectedPart),
                    CmpOids.HmacSha512 => HMACSHA512.HashData(key, response.ProtectedPart),
                    // HMAC does not depend on the collision resistance of its hash, so HMAC-SHA-1 stays acceptable for checking a response (OpenSSL's CMP server defaults to it).
                    CmpOids.HmacSha1 => CryptographicOperations.HmacData(HashAlgorithmName.SHA1, key, response.ProtectedPart),
                    _ => throw new FormatException("unsupported PBM MAC " + mac),
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        private byte[] Pbmac1Mac(AlgorithmIdentifier alg, CmpMessage response)
        {
            // RFC 8018 §A.5: PBMAC1-params ::= { keyDerivationFunc, messageAuthScheme }; PBKDF2-params ::= { salt, iterationCount, keyLength OPTIONAL, prf }.
            List<Asn1Element> p = CmpAsn.Kids(Asn1Element.Read(alg.Parameters, Asn1Rules.Der), 2);
            List<Asn1Element> kdf = CmpAsn.Kids(p[0], 2);
            List<Asn1Element> kp = CmpAsn.Kids(kdf[1], 4);
            byte[] salt = kp[0].Content.ToArray();
            int count = Asn1Values.TrySmallInt(kp[1]);
            if (count is < 1 or > 10_000_000)
            {
                throw new FormatException("PBKDF2 iteration count out of range");
            }

            int keyLength = kp.Count > 2 && kp[2].IsUniversal(Asn1Tags.IntegerType) ? Asn1Values.TrySmallInt(kp[2]) : 32;
            string? scheme = Asn1Values.TryOid(CmpAsn.Kids(p[1], 2)[0]);
            string? prf = kp.Count > 2 ? Asn1Values.TryOid(CmpAsn.Kids(kp[^1], 2)[0]) : CmpOids.HmacSha1;
            HashAlgorithmName kdfHash = prf switch
            {
                CmpOids.HmacSha256 => HashAlgorithmName.SHA256,
                CmpOids.HmacSha384 => HashAlgorithmName.SHA384,
                CmpOids.HmacSha512 => HashAlgorithmName.SHA512,
                _ => throw new FormatException("unsupported PBKDF2 PRF " + prf),
            };
            if (keyLength is < 16 or > 128)
            {
                throw new FormatException("PBKDF2 key length out of range");
            }

            byte[] key = Rfc2898DeriveBytes.Pbkdf2(_secret, salt, count, kdfHash, keyLength);
            try
            {
                return scheme switch
                {
                    CmpOids.HmacSha256 => HMACSHA256.HashData(key, response.ProtectedPart),
                    CmpOids.HmacSha384 => HMACSHA384.HashData(key, response.ProtectedPart),
                    CmpOids.HmacSha512 => HMACSHA512.HashData(key, response.ProtectedPart),
                    _ => throw new FormatException("unsupported PBMAC1 scheme " + scheme),
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        private static byte[] PbmKey(byte[] secret, byte[] salt, int iterations, HashAlgorithmName? hash = null)
        {
            // RFC 4210 §5.1.3.1: K = H(secret || salt), then K = H(K) for the remaining iterations, iterationCount hashes in all.
            HashAlgorithmName h = hash ?? HashAlgorithmName.SHA256;
            byte[] input = [.. secret, .. salt];
            byte[] k = CryptographicOperations.HashData(h, input);
            CryptographicOperations.ZeroMemory(input);
            for (int i = 1; i < iterations; i++)
            {
                k = CryptographicOperations.HashData(h, k);
            }

            return k;
        }
    }

    internal sealed class SignatureProtection : CmpProtection
    {
        private readonly Certificate _certificate;
        private readonly Keys.ISigningKey _key;
        private readonly IReadOnlyList<Certificate> _extra;

        internal SignatureProtection(Certificate certificate, Keys.ISigningKey key, IReadOnlyList<Certificate> extra)
        {
            ArgumentNullException.ThrowIfNull(certificate);
            ArgumentNullException.ThrowIfNull(key);
            _certificate = certificate;
            _key = key;
            _extra = extra;
        }

        internal override Prepared Prepare()
        {
            X509Signer signer = X509Signer.FromKey(_key);
            return new Prepared(signer.SignatureAlgorithm, _certificate.SubjectKeyIdentifier?.KeyIdentifier.ToArray() ?? [], [_certificate, .. _extra], _certificate.Subject, part => signer.Sign(part));
        }

        internal override bool VerifyResponse(CmpMessage response, IReadOnlyList<Certificate> trusted, DateTimeOffset now, out string reason, out Certificate? signer)
        {
            signer = null;
            reason = string.Empty;
            if (response.ProtectionAlgorithm is null || response.Protection.Length == 0)
            {
                reason = "the response is not protected";
                return false;
            }

            if (response.ProtectionAlgorithm.Oid is CmpOids.PasswordBasedMac or CmpOids.Pbmac1)
            {
                reason = "the response is MAC-protected but a signature was expected";
                return false;
            }

            // RFC 4210 §5.1.3.3: the signer's certificate comes in extraCerts. A good signature is not enough: the signer must be authorised (RFC 9483 §3.5).
            foreach (Certificate c in response.ExtraCertificates.Concat(trusted))
            {
                if (response.SenderKeyId.Length > 0 && c.TryGetExtension(out SubjectKeyIdentifier? ski) && ski is not null && !ski.KeyIdentifier.Span.SequenceEqual(response.SenderKeyId))
                {
                    continue;
                }

                SignatureVerification v = c.PublicKey.VerifySignature(response.ProtectionAlgorithm, response.ProtectedPart, response.Protection);
                if (!v.IsValid)
                {
                    reason = v.Reason;
                    continue;
                }

                string? refused = Unauthorised(c, response.ExtraCertificates, trusted, now);
                if (refused is null)
                {
                    signer = c;
                    return true;
                }

                reason = "the signer " + EnrollmentAuthority.Describe(c) + " " + refused;
            }

            reason = reason.Length > 0 ? reason : "no trusted certificate, and none sent with the response, verifies the response's signature";
            return false;
        }

        /// <summary>Why <paramref name="c"/> may not answer for the server, or null when it may.</summary>
        private static string? Unauthorised(Certificate c, IReadOnlyList<Certificate> sent, IReadOnlyList<Certificate> trusted, DateTimeOffset now)
        {
            bool ca = EnrollmentAuthority.IsCa(c);
            if (!ca && !EnrollmentAuthority.KeyUsageAllows(c, KeyUsages.DigitalSignature))
            {
                return "has a key usage without digitalSignature (RFC 9483 §3.5)";
            }

            // A certificate the caller listed is trusted as the caller chose it.
            if (trusted.Any(t => EnrollmentAuthority.Same(t, c)))
            {
                return null;
            }

            if (!EnrollmentAuthority.InDate(c, now))
            {
                return "is outside its validity period";
            }

            // Only a CA certificate anchors a path: a listed server certificate vouches for nobody else. Version 1 roots cannot say what they are.
            ValidationReport path = PathValidator.Validate(c, new ValidationOptions
            {
                TrustAnchors = [.. trusted.Where(static t => t.Version < 3 || EnrollmentAuthority.IsCa(t)).Select(TrustAnchor.FromCertificate)],
                Intermediates = [.. sent, .. trusted],
                ReferenceTime = now,
                StrictStructure = false,
            });
            if (!path.IsValid)
            {
                return "has no valid path to a trusted CA (" + path.DecidingRule?.Reason + "); if it is the server's certificate, add it to CmpOptions.TrustedServerCertificates";
            }

            // RFC 9810 §4.5: a CA delegates by issuing a certificate that carries one of these usages. A CA also certifies devices and servers, which do not speak for it.
            return ca || EnrollmentAuthority.HasUsage(c, EnrollmentAuthority.CmcCa, EnrollmentAuthority.CmcRa)
                ? null
                : "has neither id-kp-cmcRA nor id-kp-cmcCA; if it is the server's certificate, add it to CmpOptions.TrustedServerCertificates";
        }
    }
}
