using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.OpenPgp;

/// <summary>One signature in the making: the header is fixed up front (so a one-pass header can be written first), the hash is fed the data, and
/// <see cref="Complete"/> signs the digest.</summary>
internal sealed class SignatureBuilder : IDisposable
{
    private readonly PgpSecretKey _key;
    private readonly PgpHashAlgorithm _hash;
    private readonly SignatureType _type;

    internal SignatureBuilder(PgpSecretKey key, SignatureType type, PgpHashAlgorithm? hash, DateTimeOffset now, CryptoPolicy policy)
    {
        _key = key;
        _type = type;
        KeyPacket kp = key.Key.Packet;
        if (policy.FipsMode && PqcSessionKeys.IsPostQuantum(kp.Algorithm))
        {
            throw PqcSessionKeys.FipsRefusal(kp.Algorithm);
        }

        _hash = hash ?? DefaultHash(kp);
        if (PgpHash.IsManaged(_hash))
        {
            // SHA-224 and RIPEMD-160 are computed here only to check old signatures (RFC 9580 §9.5 does not recommend them for new ones).
            throw new PgpException(PgpFailure.PolicyViolation, $"{_hash} is accepted when verifying old signatures but is not used for new ones.");
        }

        PolicyDecision d = policy.CheckHash(PgpAlgorithms.PolicyHashName(_hash), CryptoUse.Sign, now);
        if (d.Verdict == PolicyVerdict.Rejected)
        {
            throw new PgpException(PgpFailure.PolicyViolation, d.Reason);
        }

        // A key under the policy's size for new signatures does not sign (the platform would fail on the smallest keys in any case).
        if (kp.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaSignOnly && kp.Material.IsKnown
            && PgpAlgorithms.BitLength(kp.Material.Values[0].Span) < policy.MinRsaBitsNew)
        {
            throw new PgpException(PgpFailure.PolicyViolation, "The RSA key is smaller than the policy allows for new signatures.");
        }

        // A signature has its key's version: 6 for RFC 9580 keys, 4 for version 4 keys, and 5 only for a LibrePGP version 5 key, whose readers expect it.
        Version = kp.Version;
        if (kp.Version is not (4 or 5 or 6))
        {
            throw new PgpException(PgpFailure.Unsupported, "Only version 4, 5 and 6 keys sign.");
        }

        Salt = Version == 6 ? RandomNumberGenerator.GetBytes(SignatureEngine.SaltLength(_hash)) : [];
        var hashed = new List<SignatureSubpacket>
        {
            SignatureSubpacket.Create((byte)SubpacketType.SignatureCreationTime, false, PgpTime.FourOctets(now)),
            SignatureSubpacket.Create((byte)SubpacketType.IssuerFingerprint, false, new byte[] { kp.Version }.Concat(kp.GetFingerprint()).ToArray()),
        };
        var unhashed = new List<SignatureSubpacket>();
        if (Version is 4 or 5)
        {
            unhashed.Add(SignatureSubpacket.Create((byte)SubpacketType.IssuerKeyId, false, kp.GetKeyId()));
        }

        byte[] hashedRaw = SubpacketArea.Create(hashed).Raw.ToArray();
        _unhashedRaw = SubpacketArea.Create(unhashed).Raw.ToArray();
        var head = new List<byte> { Version, (byte)type, (byte)kp.Algorithm, (byte)_hash };
        if (Version == 6)
        {
            head.AddRange(BigEndian32(hashedRaw.Length));
        }
        else
        {
            head.AddRange(BigEndian16(hashedRaw.Length));
        }

        head.AddRange(hashedRaw);
        SignedHeader = head.ToArray();
        Hasher = new SigHasher(_hash, Salt, type == SignatureType.Text);
    }

    private readonly byte[] _unhashedRaw;

    internal byte Version { get; }

    internal byte[] Salt { get; }

    /// <summary>The literal packet fields a version 5 signature covers (draft-koch-librepgp §5.2.4): six zero octets for a detached signature unless set.</summary>
    internal byte[] LiteralMeta { get; set; } = new byte[6];

    internal byte[] SignedHeader { get; }

    internal SigHasher Hasher { get; }

    internal PgpHashAlgorithm Hash => _hash;

    internal PgpKey Key => _key.Key;

    private static byte[] BigEndian32(int v)
    {
        byte[] b = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, (uint)v);
        return b;
    }

    private static byte[] BigEndian16(int v)
    {
        byte[] b = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)v);
        return b;
    }

    // Default hashes: SHA-512 for the curve and RSA families, and the hash that matches the NIST curve's size for ECDSA.
    internal static PgpHashAlgorithm DefaultHash(KeyPacket kp)
    {
        if (kp.Algorithm == PublicKeyAlgorithm.Ecdsa && SignatureEngine.Curves.TryFind(kp.Material.CurveOid.Span, out int size))
        {
            return size switch
            {
                32 => PgpHashAlgorithm.Sha256,
                48 => PgpHashAlgorithm.Sha384,
                _ => PgpHashAlgorithm.Sha512,
            };
        }

        return PgpHashAlgorithm.Sha512;
    }

    /// <summary>Finishes the hash, signs the digest through the key's <see cref="ISigningKey"/> and returns the signature packet.</summary>
    internal Packet Complete()
    {
        // v5 document signatures also hash the literal packet fields (LibrePGP draft §5.2.4), hence the meta
        byte[] digest = Hasher.Finish(Version, SignedHeader, LiteralMeta);
        byte[] material = SignatureMaterialBuilder.Sign(_key, _hash, Version, digest);
        var body = new List<byte>(SignedHeader);
        if (Version == 6)
        {
            body.AddRange(BigEndian32(_unhashedRaw.Length));
        }
        else
        {
            body.AddRange(BigEndian16(_unhashedRaw.Length));
        }

        body.AddRange(_unhashedRaw);
        body.Add(digest[0]);
        body.Add(digest[1]);
        if (Version == 6)
        {
            body.Add((byte)Salt.Length);
            body.AddRange(Salt);
        }

        body.AddRange(material);
        return Packet.Create((byte)PacketTag.Signature, body.ToArray());
    }

    /// <summary>The one-pass signature header for this signature (RFC 9580 §5.4).</summary>
    internal Packet OnePass(bool last)
    {
        KeyPacket kp = _key.Key.Packet;
        var body = new List<byte> { Version == 6 ? (byte)6 : (byte)3, (byte)_type, (byte)_hash, (byte)kp.Algorithm };
        if (Version == 6)
        {
            body.Add((byte)Salt.Length);
            body.AddRange(Salt);
            body.AddRange(kp.GetFingerprint());
        }
        else
        {
            body.AddRange(kp.GetKeyId());
        }

        body.Add(last ? (byte)1 : (byte)0);
        return Packet.Create((byte)PacketTag.OnePassSignature, body.ToArray());
    }

    public void Dispose() => Hasher.Dispose();
}

/// <summary>Settings for writing signed and encrypted messages.</summary>
public sealed class PgpWriteOptions
{
    /// <summary>The signing time and the time recipients' keys are judged at. Required; there is no default clock.</summary>
    public required DateTimeOffset Now { get; init; }

    /// <summary>For the fix commands: the data is a finished packet stream (an inner message with its own signatures and compression); it is encrypted as it is.</summary>
    internal bool InnerIsPacketStream { get; init; }

    /// <summary>Keys that sign the message (inline, one-pass) or the data (detached and cleartext).</summary>
    public IReadOnlyList<PgpSecretKey> Signers { get; init; } = [];

    /// <summary>Certificates to encrypt to. A subkey that is valid at <see cref="Now"/> and may encrypt is chosen from each.</summary>
    public IReadOnlyList<PgpCertificate> Recipients { get; init; } = [];

    /// <summary>
    /// Certificates holding designated revokers' keys (RFC 9580 §5.2.3.23), used to check revocations on <see cref="Recipients"/>: a recipient key
    /// one of them revoked is not encrypted to. A revocation whose revoker is not here does not change the choice of key. Signers are chosen by the
    /// caller; see <see cref="PgpCertificate.FindSigningKey(DateTimeOffset, IReadOnlyList{PgpCertificate})"/>. Default none.
    /// </summary>
    public IReadOnlyList<PgpCertificate> RevokerCertificates { get; init; } = [];

    /// <summary>
    /// Recipients (matched by primary-key fingerprint) that get a classical encryption key even though they offer a post-quantum one, for a reader whose
    /// software cannot open ML-KEM messages. Default none: a post-quantum encryption key is preferred whenever the certificate has one.
    /// </summary>
    public IReadOnlyList<PgpCertificate> ClassicalOnlyRecipients { get; init; } = [];

    /// <summary>Passwords (UTF-8 octets) that can also open the message.</summary>
    public IReadOnlyList<byte[]> Passwords { get; init; } = [];

    /// <summary>True to treat the data as text: the literal packet is format 't' and signatures are text signatures (canonical line endings).</summary>
    public bool Text { get; init; }

    /// <summary>The hash for new signatures; chosen from the signing key when null.</summary>
    public PgpHashAlgorithm? SignatureHash { get; init; }

    /// <summary>The file name recorded in the literal packet (at most 255 octets). Empty by default.</summary>
    public byte[] FileName { get; init; } = [];

    /// <summary>The date recorded in the literal packet (seconds since 1970). Zero by default.</summary>
    public uint LiteralDate { get; init; }

    /// <summary>True to wrap the output in ASCII armor. Default false.</summary>
    public bool Armor { get; init; }

    /// <summary>The policy for new signatures. <see cref="CryptoPolicy.Standard"/> when null.</summary>
    public CryptoPolicy? Policy { get; init; }

    /// <summary>The compression for the literal data. Default <see cref="CompressionAlgorithm.Uncompressed"/>.</summary>
    public CompressionAlgorithm Compression { get; init; }

    /// <summary>Called with the session key and its symmetric algorithm after an encrypted message is written (for tools that report it).</summary>
    public Action<SymmetricAlgorithm, byte[]>? OnSessionKey { get; init; }

    /// <summary>True to force integrity protection with SEIPD v1 (MDC) instead of choosing from the recipients' features. Default false.</summary>
    public bool ForceSeipd1 { get; init; }

    /// <summary>
    /// True to write LibrePGP's OCB Encrypted Data packet (with version 5 SKESK packets for passwords) even when the recipients do not call for it, for
    /// example for a password-only message meant for a LibrePGP reader. Default false: the format is chosen from the recipients
    /// (see <see cref="PgpWriteResult.Format"/>). Ignored when <see cref="ForceSeipd1"/> is set.
    /// </summary>
    public bool ForceLibrePgp { get; init; }

    /// <summary>
    /// The coded iteration count (RFC 9580 §3.7.1.3) of the iterated-salted string-to-key written for password messages with SEIPD v1.
    /// 0xCA hashes about 6.8 MB per password guess; 0xFF is the maximum (65 MB). Default 0xCA. Messages
    /// with SEIPD v2 use Argon2id instead.
    /// </summary>
    public byte S2kIterationCode { get; init; } = 0xCA;

    /// <summary>
    /// True to write every public-key encrypted session key packet without naming its recipient (RFC 9580 §5.1.1: a version 3 packet with an all-zero
    /// key ID; §5.1.2: a version 6 packet with no key version or fingerprint), so the message does not reveal who it is for, for example for blind copies.
    /// Readers then have to try each of their keys; OneCrypto does, and GnuPG and Sequoia do too. Default false. Has no effect on password recipients.
    /// </summary>
    public bool HiddenRecipients { get; init; }
}

/// <summary>The container that protects the data of an encrypted message.</summary>
public enum PgpEncryptionFormat
{
    /// <summary>Not encrypted.</summary>
    None = 0,

    /// <summary>Symmetrically Encrypted Integrity Protected Data version 1: CFB with a modification detection code (RFC 9580 §5.13.1).</summary>
    Seipd1 = 1,

    /// <summary>Symmetrically Encrypted Integrity Protected Data version 2: chunked AEAD (RFC 9580 §5.13.2).</summary>
    Seipd2 = 2,

    /// <summary>LibrePGP's OCB Encrypted Data packet (draft-koch-librepgp §5.16).</summary>
    LibrePgpOcb = 3,
}

/// <summary>What <see cref="PgpMessageWriter.Write"/> decided and did.</summary>
public sealed class PgpWriteResult
{
    internal PgpWriteResult(PgpEncryptionFormat format, SymmetricAlgorithm? cipher, AeadAlgorithm? aead, string reason)
    {
        Format = format;
        Cipher = cipher;
        Aead = aead;
        Reason = reason;
    }

    /// <summary>The container used, or <see cref="PgpEncryptionFormat.None"/> for a message that was not encrypted.</summary>
    public PgpEncryptionFormat Format { get; }

    /// <summary>The cipher that encrypted the data; null when not encrypted.</summary>
    public SymmetricAlgorithm? Cipher { get; }

    /// <summary>The AEAD mode for <see cref="PgpEncryptionFormat.Seipd2"/> and <see cref="PgpEncryptionFormat.LibrePgpOcb"/>; null otherwise.</summary>
    public AeadAlgorithm? Aead { get; }

    /// <summary>A sentence saying why the format was chosen, for example that a recipient's key can read nothing newer than SEIPD v1.</summary>
    public string Reason { get; }
}

/// <summary>Writes OpenPGP messages: signed (one-pass), encrypted, or both, streaming in constant memory.</summary>
public static partial class PgpMessageWriter
{
    // GnuPG 2.4 rejects armor whose data ends without padding and without a checksum line; RFC 9580 §6.1 makes the CRC optional, so we always write it.
    private static readonly ArmorWriteOptions GnuPgCompatible = ArmorWriteOptions.Default;

    // 2^12 * 64 = 256 KiB chunks.
    private const byte ChunkOctet = 12;

    /// <summary>
    /// Writes <paramref name="plaintext"/> as a message: literal data, wrapped in one-pass signatures when <see cref="PgpWriteOptions.Signers"/> are given,
    /// and encrypted when recipients or passwords are given. With neither, only a literal packet (and signatures) is written.
    /// </summary>
    /// <returns>The container chosen for the data and why. It is RFC 9580 SEIPD v2 when every recipient can read it, LibrePGP OCB Encrypted Data when every
    /// recipient needs that (a version 5 key, or a key announcing OCB Encrypted Data and not SEIPD v2), and SEIPD v1 otherwise: the one container every
    /// recipient reads.</returns>
    /// <exception cref="PgpException">A recipient has no usable encryption key, a key cannot sign, or the policy refuses the choice.</exception>
    public static PgpWriteResult Write(Stream plaintext, Stream output, PgpWriteOptions options)
    {
        try
        {
            return WriteCore(plaintext, output, options);
        }
        catch (AlgorithmNotSupportedException e)
        {
            // The platform lacks an algorithm the message needs (for example ML-DSA or ML-KEM on an older OpenSSL): a typed OpenPGP failure, not a crash.
            throw new PgpException(PgpFailure.Unsupported, e.Message, e);
        }
    }

    private static PgpWriteResult WriteCore(Stream plaintext, Stream output, PgpWriteOptions options)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(options);
        CryptoPolicy policy = options.Policy ?? CryptoPolicy.Standard;
        RequireUsableSigners(options);
        ArmorWriteStream? armor = options.Armor ? new ArmorWriteStream(output, "PGP MESSAGE", GnuPgCompatible, leaveOpen: true) : null;
        Stream sink = armor ?? output;
        try
        {
            bool encrypt = options.Recipients.Count + options.Passwords.Count > 0;
            PgpWriteResult result;
            if (encrypt)
            {
                result = WriteEncrypted(plaintext, sink, options, policy);
            }
            else
            {
                WriteInner(plaintext, sink, options, policy);
                result = new PgpWriteResult(PgpEncryptionFormat.None, null, null, "The message is not encrypted.");
            }

            armor?.Complete();
            return result;
        }
        finally
        {
            armor?.Dispose();
        }
    }

    private static PgpWriteResult WriteEncrypted(Stream plaintext, Stream sink, PgpWriteOptions o, CryptoPolicy policy)
    {
        var keys = new List<PgpKey>();
        PgpCertificateSet given = Given(o);
        foreach (PgpCertificate c in o.Recipients)
        {
            bool classical = o.ClassicalOnlyRecipients.Any(x => x.Fingerprint.AsSpan().SequenceEqual(c.Fingerprint));
            if (!classical && policy.PostQuantum == PostQuantumMode.Off)
            {
                // PostQuantumMode.Off prefers a classical encryption key for every recipient, as the per-recipient list does for one; a
                // recipient who has only a post-quantum key still gets it, since refusing would help nobody.
                try
                {
                    keys.Add(EncryptionKey(c, o.Now, policy, given, classicalOnly: true));
                    continue;
                }
                catch (PgpException e) when (e.Failure == PgpFailure.KeyCannotPerform)
                {
                }
            }

            keys.Add(EncryptionKey(c, o.Now, policy, given, classical));
        }

        (PgpEncryptionFormat format, string reason) = ChooseFormat(keys, o);
        bool v2 = format == PgpEncryptionFormat.Seipd2;
        bool ocbed = format == PgpEncryptionFormat.LibrePgpOcb;
        SymmetricAlgorithm cipher = SymmetricAlgorithm.Aes256;
        AeadAlgorithm aead = AeadAlgorithm.Ocb;
        if (v2)
        {
            (cipher, aead) = ChooseSuite(keys, o.Now);
        }
        else if (keys.Count > 0)
        {
            // RFC 9580 §5.2.3.14: with SEIPD v1 (and LibrePGP's OCB) the cipher is one every recipient that lists preferences accepts; AES-128 is mandatory to implement.
            foreach (SymmetricAlgorithm c in new[] { SymmetricAlgorithm.Aes256, SymmetricAlgorithm.Aes192, SymmetricAlgorithm.Aes128 })
            {
                if (keys.All(k => k.PreferredSymmetric(o.Now) is { IsEmpty: true } || k.PreferredSymmetric(o.Now).Span.Contains((byte)c)))
                {
                    cipher = c;
                    break;
                }

                cipher = SymmetricAlgorithm.Aes128;
            }
        }

        // Every container written here carries its own integrity check: SEIPD v2 and OCB Encrypted Data are AEAD (RFC 9580 §5.13.2) and SEIPD v1 ends in a
        // modification detection code (§5.14). Asking the unauthenticated-content rule of them made Strict and Cnsa2 refuse every message; a bare SED is never written.

        byte[] sessionKey = RandomNumberGenerator.GetBytes(PgpAlgorithms.KeySize(cipher));
        try
        {
            o.OnSessionKey?.Invoke(cipher, (byte[])sessionKey.Clone());
            foreach (PgpKey k in keys)
            {
                // RFC 9580 §5.1: v6 PKESK for SEIPD v2. LibrePGP §5.1 knows only the version 3 packet, with the symmetric algorithm inside the encrypted value.
                SessionKeys.Encrypt(k, sessionKey, cipher, v2 ? 6 : 3, o.HiddenRecipients).WriteTo(sink);
            }

            foreach (byte[] pw in o.Passwords)
            {
                Skesk(pw, sessionKey, cipher, aead, v2, ocbed, policy, o.S2kIterationCode).WriteTo(sink);
            }

            if (v2)
            {
                byte[] salt = RandomNumberGenerator.GetBytes(32);
                AeadFraming framing = AeadFraming.ForSeipd2(cipher, aead, ChunkOctet, sessionKey, salt);
                using var body = new PacketBodyWriter(sink, PacketTag.SymmetricallyEncryptedIntegrityProtectedData);
                body.Write([2, (byte)cipher, (byte)aead, ChunkOctet]);
                body.Write(salt);
                using (var enc = new AeadChunkWriter(body, framing))
                {
                    WriteInner(plaintext, enc, o, policy);
                    // RFC 9580 §5.14: padding hides the length; the packet goes inside the encrypted layer after the message.
                    byte[] pad = RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(16, 256));
                    Packet.Create((byte)PacketTag.Padding, pad).WriteTo(enc);
                    enc.Complete();
                }

                body.Complete();
            }
            else if (ocbed)
            {
                // LibrePGP §5.16: the session key is the cipher key itself; the starting IV is 15 random octets and the chunk index is folded into it.
                aead = AeadAlgorithm.Ocb;
                byte[] iv = RandomNumberGenerator.GetBytes(PgpAlgorithms.NonceSize(aead));
                var framing = new AeadFraming(aead, ChunkOctet, (byte[])sessionKey.Clone(), iv, [0xD4, 1, (byte)cipher, (byte)aead, ChunkOctet], true);
                using var body = new PacketBodyWriter(sink, PacketTag.OcbEncryptedData);
                body.Write([1, (byte)cipher, (byte)aead, ChunkOctet]);
                body.Write(iv);
                using (var enc = new AeadChunkWriter(body, framing))
                {
                    WriteInner(plaintext, enc, o, policy);
                    enc.Complete();
                }

                body.Complete();
            }
            else
            {
                using var body = new PacketBodyWriter(sink, PacketTag.SymmetricallyEncryptedIntegrityProtectedData);
                body.Write([1]);
                using (var enc = new CfbMdcWriter(body, sessionKey))
                {
                    WriteInner(plaintext, enc, o, policy);
                    enc.Complete();
                }

                body.Complete();
            }

            return new PgpWriteResult(format, cipher, v2 || ocbed ? aead : null, reason);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    // Dialect choice. RFC 9580 §5.2.3.32 and draft-koch-librepgp §5.2.3.26 let a key announce what it reads: Features bit 0x08 is SEIPD v2, bit 0x02 is
    // OCB Encrypted Data (with version 5 SKESK), bit 0x01 is SEIPD v1. A version 6 key reads SEIPD v2 without saying so; a version 5 key is a LibrePGP key
    // and never gets SEIPD v2. With no key at all (a password message) the newest RFC format is used unless the caller asked for LibrePGP.
    private static (PgpEncryptionFormat Format, string Reason) ChooseFormat(List<PgpKey> keys, PgpWriteOptions o)
    {
        if (o.ForceSeipd1)
        {
            return (PgpEncryptionFormat.Seipd1, "SEIPD v1 was requested.");
        }

        if (o.ForceLibrePgp)
        {
            return (PgpEncryptionFormat.LibrePgpOcb, "OCB Encrypted Data was requested.");
        }

        if (keys.Count == 0)
        {
            return (PgpEncryptionFormat.Seipd2, "A password message uses SEIPD v2.");
        }

        bool allV2 = keys.All(k => k.Packet.Version != 5 && (k.Packet.Version == 6 || (k.Features(o.Now) & 0x08) != 0));
        if (allV2)
        {
            return (PgpEncryptionFormat.Seipd2, "Every recipient reads SEIPD v2.");
        }

        // A key that lists its AEAD modes and leaves OCB out (an EAX-only key from the rfc4880bis days) is not sent OCB Encrypted Data.
        // Both lists count: the legacy one (subpacket 34, a list of modes) and the ciphersuite one (subpacket 39, cipher and mode pairs).
        bool AcceptsOcb(PgpKey k)
        {
            ReadOnlySpan<byte> modes = k.PreferredAeadModes(o.Now).Span;
            ReadOnlySpan<byte> suites = k.PreferredAeadSuites(o.Now).Span;
            bool listed = !modes.IsEmpty || !suites.IsEmpty;
            bool ocb = modes.Contains((byte)AeadAlgorithm.Ocb);
            for (int i = 1; i < suites.Length; i += 2)
            {
                ocb |= suites[i] == (byte)AeadAlgorithm.Ocb;
            }

            return !listed || ocb;
        }

        bool allOcb = keys.All(k => (k.Packet.Version == 5 || (k.Features(o.Now) & 0x02) != 0) && AcceptsOcb(k));
        if (allOcb)
        {
            return (PgpEncryptionFormat.LibrePgpOcb, "Every recipient is a LibrePGP key that reads OCB Encrypted Data and not SEIPD v2.");
        }

        bool anyNewer = keys.Any(k => k.Packet.Version is 5 or 6 || (k.Features(o.Now) & 0x0A) != 0);
        return (PgpEncryptionFormat.Seipd1, anyNewer
            ? "The recipients share no newer container than SEIPD v1."
            : "No recipient announces anything newer than SEIPD v1.");
    }

    private static bool IsPostQuantum(PgpKey k) => k.Algorithm is PublicKeyAlgorithm.MlKem768X25519 or PublicKeyAlgorithm.MlKem1024X448 or PublicKeyAlgorithm.LibrePgpKyber;

    // Every certificate the call was given: a revocation in any of them counts.
    private static PgpCertificateSet Given(PgpWriteOptions o) =>
        new(o.Recipients, o.Signers.Select(static k => k.Key.Certificate), o.RevokerCertificates, o.ClassicalOnlyRecipients);

    // A signer whose key, or whose primary key, any certificate of the call shows as revoked does not sign.
    private static void RequireUsableSigners(PgpWriteOptions o)
    {
        if (o.Signers.Count == 0)
        {
            return;
        }

        PgpCertificateSet given = Given(o);
        foreach (PgpSecretKey signer in o.Signers)
        {
            RequireNotRevoked(given.Judged(signer.Key), o.Now, given);
        }
    }

    // RFC 9580 §5.2.1.11 and §5.2.1.12: a revoked primary key takes its subkeys with it. Both are asked for revocations only, so that nothing else
    // that makes a key invalid (an expiry, a missing binding) hides one.
    internal static void RequireNotRevoked(PgpKey key, DateTimeOffset at, IReadOnlyList<PgpCertificate>? certificates)
    {
        var judgement = new PgpJudgement(key.Certificate.CheckLimit);
        foreach (PgpKey k in key.IsPrimary ? [key] : new[] { key.Certificate.Primary, key })
        {
            PgpKeyState state = k.Evaluate(at, out _, certificates, judgement, revocationOnly: true);
            if (!state.IsValid && (judgement.Exhausted || state.Reason == PgpKey.RevokedReason))
            {
                throw new PgpException(PgpFailure.KeyCannotPerform, $"The key {Convert.ToHexString(key.Fingerprint)} cannot sign. {state.Reason}");
            }
        }
    }

    private static PgpKey EncryptionKey(PgpCertificate recipient, DateTimeOffset now, CryptoPolicy policy, PgpCertificateSet given,
        bool classicalOnly = false)
    {
        PgpKey? best = null;
        bool tooSmall = false;
        PublicKeyAlgorithm? fipsSkipped = null;
        PgpCertificate c = given.Judged(recipient);
        var judgement = new PgpJudgement(c.CheckLimit);
        foreach ((PgpKey k, PgpKeyState st) in c.JudgeKeys(now, given, judgement))
        {
            bool algOk = k.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaEncryptOnly or PublicKeyAlgorithm.Ecdh or PublicKeyAlgorithm.X25519 or PublicKeyAlgorithm.X448 or PublicKeyAlgorithm.MlKem768X25519 or PublicKeyAlgorithm.MlKem1024X448 or PublicKeyAlgorithm.LibrePgpKyber;
            if (classicalOnly && IsPostQuantum(k))
            {
                continue;
            }

            if (policy.FipsMode && IsPostQuantum(k))
            {
                fipsSkipped = k.Algorithm;
                continue;
            }

            // RFC 9980 §3.5: a post-quantum key in a version it is not allowed in is not a key to encrypt to.
            if (!PqcSessionKeys.KeyVersionAllowed(k.Algorithm, k.Packet.Version))
            {
                continue;
            }

            if (!st.IsValid || !algOk || (st.Usage & (PgpKeyUsage.EncryptCommunications | PgpKeyUsage.EncryptStorage)) == 0)
            {
                continue;
            }

            // RFC 9580 §12.4: an implementation MUST NOT encrypt using RSA keys under 2048 bits; the policy's size for new data (2048 or more) decides.
            if (k.Algorithm is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaEncryptOnly && k.Packet.Material.IsKnown
                && PgpAlgorithms.BitLength(k.Packet.Material.Values[0].Span) < policy.MinRsaBitsNew)
            {
                tooSmall = true;
                continue;
            }

            // A recipient that offers a post-quantum encryption key gets it, whatever the creation times: a classical subkey added later must not
            // turn a hybrid message back into a quantum-vulnerable one. The policy's mode only decides whether classical-only recipients are refused.
            if (best is null || (IsPostQuantum(k), k.Packet.CreationTime).CompareTo((IsPostQuantum(best), best.Packet.CreationTime)) > 0)
            {
                best = k;
            }
        }

        if (best is not null && policy.PostQuantum == PostQuantumMode.PostQuantumOnly && !IsPostQuantum(best))
        {
            throw new PgpException(PgpFailure.PolicyViolation, "The policy allows only post-quantum encryption keys for new data and the certificate has none.");
        }

        if (best is null && fipsSkipped is { } refused)
        {
            throw PqcSessionKeys.FipsRefusal(refused);
        }

        if (best is null && judgement.Refused)
        {
            throw new PgpException(PgpFailure.LimitExceeded, "The certificate has no encryption key that could be judged within the signature check limit.");
        }

        return best ?? throw (tooSmall
            ? new PgpException(PgpFailure.PolicyViolation, "The certificate's RSA encryption key is smaller than the policy allows for new data.")
            : new PgpException(PgpFailure.KeyCannotPerform, "The certificate has no valid key that can encrypt."));
    }

    // RFC 9580 §5.2.3.15: pick the first suite every recipient that lists preferences accepts; AES-256/OCB when nobody lists any.
    private static (SymmetricAlgorithm, AeadAlgorithm) ChooseSuite(List<PgpKey> keys, DateTimeOffset now)
    {
        (SymmetricAlgorithm, AeadAlgorithm)[] order =
        [
            (SymmetricAlgorithm.Aes256, AeadAlgorithm.Ocb), (SymmetricAlgorithm.Aes128, AeadAlgorithm.Ocb),
            (SymmetricAlgorithm.Aes256, AeadAlgorithm.Eax), (SymmetricAlgorithm.Aes128, AeadAlgorithm.Eax),
            (SymmetricAlgorithm.Aes256, AeadAlgorithm.Gcm), (SymmetricAlgorithm.Aes128, AeadAlgorithm.Gcm),
        ];
        foreach ((SymmetricAlgorithm c, AeadAlgorithm a) in order)
        {
            bool all = true;
            foreach (PgpKey k in keys)
            {
                ReadOnlyMemory<byte> prefs = k.PreferredAeadSuites(now);
                if (prefs.IsEmpty)
                {
                    // RFC 9580 §9.6: without a list, AES-128 with OCB is the only suite a recipient is known to support.
                    all &= c == SymmetricAlgorithm.Aes128 && a == AeadAlgorithm.Ocb || (c == SymmetricAlgorithm.Aes256 && a == AeadAlgorithm.Ocb && k.Packet.Version == 6);
                    continue;
                }

                bool found = false;
                for (int i = 0; i + 1 < prefs.Length; i += 2)
                {
                    found |= prefs.Span[i] == (byte)c && prefs.Span[i + 1] == (byte)a;
                }

                all &= found;
            }

            if (all)
            {
                return (c, a);
            }
        }

        return (SymmetricAlgorithm.Aes128, AeadAlgorithm.Ocb);
    }

    private static Packet Skesk(byte[] password, byte[] sessionKey, SymmetricAlgorithm cipher, AeadAlgorithm aead, bool v2, bool ocbed, CryptoPolicy policy, byte iterationCode)
    {
        int keySize = PgpAlgorithms.KeySize(cipher);
        if (ocbed)
        {
            // draft-koch-librepgp §5.3, version 5: iterated-salted S2K output is the OCB key; the additional data is the tag, version, cipher and mode.
            byte[] s2kOcb = [(byte)S2kType.IteratedSalted, (byte)PgpHashAlgorithm.Sha256, .. RandomNumberGenerator.GetBytes(8), iterationCode];
            S2kSpecifier spec = S2kSpecifier.Parse(s2kOcb, out _);
            byte[] key = PgpAlgorithms.S2k(spec, password, keySize, policy.KdfLimits);
            byte[] ad = [0xC3, 5, (byte)cipher, (byte)AeadAlgorithm.Ocb];
            byte[] nonce = RandomNumberGenerator.GetBytes(PgpAlgorithms.NonceSize(AeadAlgorithm.Ocb));
            byte[] sealedKey = new byte[sessionKey.Length];
            byte[] authTag = new byte[16];
            using (var a = new PgpAlgorithms.Aead(AeadAlgorithm.Ocb, key))
            {
                a.Encrypt(nonce, sessionKey, sealedKey, authTag, ad);
            }

            CryptographicOperations.ZeroMemory(key);
            return Packet.Create((byte)PacketTag.SymmetricKeyEncryptedSessionKey,
                (byte[])[5, (byte)cipher, (byte)AeadAlgorithm.Ocb, .. s2kOcb, .. nonce, .. sealedKey, .. authTag]);
        }

        if (v2)
        {
            // RFC 9580 §3.7.1.4: Argon2id with the second recommended parameter set (t=3, p=4, 64 MiB) keeps the cost modest on small machines.
            byte[] s2kBytes = [(byte)S2kType.Argon2, .. RandomNumberGenerator.GetBytes(16), 3, 4, 16];
            S2kSpecifier s2k = S2kSpecifier.Parse(s2kBytes, out _);
            byte[] kdf = PgpAlgorithms.S2k(s2k, password, keySize, policy.KdfLimits);
            byte[] info = [0xC3, 6, (byte)cipher, (byte)aead];
            byte[] kek = HKDF.DeriveKey(HashAlgorithmName.SHA256, kdf, keySize, [], info);
            CryptographicOperations.ZeroMemory(kdf);
            byte[] iv = RandomNumberGenerator.GetBytes(PgpAlgorithms.NonceSize(aead));
            byte[] ct = new byte[sessionKey.Length];
            byte[] tag = new byte[16];
            using (var a = new PgpAlgorithms.Aead(aead, kek))
            {
                a.Encrypt(iv, sessionKey, ct, tag, info);
            }

            CryptographicOperations.ZeroMemory(kek);
            int fields = 1 + 1 + 1 + s2kBytes.Length + iv.Length;
            return Packet.Create((byte)PacketTag.SymmetricKeyEncryptedSessionKey,
                (byte[])[6, (byte)fields, (byte)cipher, (byte)aead, (byte)s2kBytes.Length, .. s2kBytes, .. iv, .. ct, .. tag]);
        }
        else
        {
            byte[] s2kBytes = [(byte)S2kType.IteratedSalted, (byte)PgpHashAlgorithm.Sha256, .. RandomNumberGenerator.GetBytes(8), iterationCode];
            S2kSpecifier s2k = S2kSpecifier.Parse(s2kBytes, out _);
            byte[] kdf = PgpAlgorithms.S2k(s2k, password, keySize, policy.KdfLimits);
            byte[] enc = [(byte)cipher, .. sessionKey];
            PgpAlgorithms.CfbEncrypt(kdf, new byte[16], enc);
            CryptographicOperations.ZeroMemory(kdf);
            return Packet.Create((byte)PacketTag.SymmetricKeyEncryptedSessionKey, (byte[])[4, (byte)cipher, .. s2kBytes, .. enc]);
        }
    }

    /// <summary>The inner message: optional compression, optional one-pass signatures around a streamed literal packet.</summary>
    private static void WriteInner(Stream plaintext, Stream sink, PgpWriteOptions o, CryptoPolicy policy)
    {
        if (o.InnerIsPacketStream)
        {
            plaintext.CopyTo(sink);
            return;
        }

        if (o.Compression != CompressionAlgorithm.Uncompressed)
        {
            // RFC 9580 §5.6: the compressed packet holds the whole inner message, signatures included. BZip2 has no platform support here.
            using var packet = new PacketBodyWriter(sink, PacketTag.CompressedData);
            packet.Write([(byte)o.Compression]);
            Stream compressor = o.Compression switch
            {
                CompressionAlgorithm.Zip => new DeflateStream(packet, CompressionLevel.Optimal, leaveOpen: true),
                CompressionAlgorithm.Zlib => new ZLibStream(packet, CompressionLevel.Optimal, leaveOpen: true),
                _ => throw new PgpException(PgpFailure.Unsupported, $"Writing the compression algorithm {(byte)o.Compression} is not supported."),
            };
            using (compressor)
            {
                WriteLayers(plaintext, compressor, o, policy);
            }

            packet.Complete();
            return;
        }

        WriteLayers(plaintext, sink, o, policy);
    }

    private static void WriteLayers(Stream plaintext, Stream sink, PgpWriteOptions o, CryptoPolicy policy)
    {
        var builders = new List<SignatureBuilder>();
        try
        {
            SignatureType sigType = o.Text ? SignatureType.Text : SignatureType.Binary;
            foreach (PgpSecretKey k in o.Signers)
            {
                builders.Add(new SignatureBuilder(k, sigType, o.SignatureHash, o.Now, policy)
                {
                    LiteralMeta = SignatureEngine.LiteralMeta(o.Text ? (byte)'u' : (byte)'b', o.FileName, o.LiteralDate),
                });
            }

            for (int i = 0; i < builders.Count; i++)
            {
                builders[i].OnePass(last: i == builders.Count - 1).WriteTo(sink);
            }

            using (var lit = new PacketBodyWriter(sink, PacketTag.LiteralData))
            {
                lit.Write([o.Text ? (byte)'u' : (byte)'b', (byte)o.FileName.Length]);
                lit.Write(o.FileName);
                byte[] date = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(date, o.LiteralDate);
                lit.Write(date);
                byte[] buf = Scratch.Rent();
                int n;
                while ((n = plaintext.Read(buf, 0, buf.Length)) > 0)
                {
                    foreach (SignatureBuilder b in builders)
                    {
                        b.Hasher.Append(buf.AsSpan(0, n));
                    }

                    lit.Write(buf.AsSpan(0, n));
                }

                Scratch.Return(buf);

                lit.Complete();
            }

            // RFC 9580 §10.3: the signatures follow in the reverse order of their one-pass headers.
            for (int i = builders.Count - 1; i >= 0; i--)
            {
                builders[i].Complete().WriteTo(sink);
            }
        }
        finally
        {
            foreach (SignatureBuilder b in builders)
            {
                b.Dispose();
            }
        }
    }

    /// <summary>Writes a detached signature over <paramref name="data"/> by every signer in <see cref="PgpWriteOptions.Signers"/> and returns the hash each one used.</summary>
    /// <exception cref="PgpException">No signer is given, or a key cannot sign.</exception>
    public static IReadOnlyList<PgpHashAlgorithm> SignDetached(Stream data, Stream output, PgpWriteOptions options)
    {
        try
        {
            return SignDetachedCore(data, output, options);
        }
        catch (AlgorithmNotSupportedException e)
        {
            // The platform lacks an algorithm the message needs (for example ML-DSA or ML-KEM on an older OpenSSL): a typed OpenPGP failure, not a crash.
            throw new PgpException(PgpFailure.Unsupported, e.Message, e);
        }
    }

    private static List<PgpHashAlgorithm> SignDetachedCore(Stream data, Stream output, PgpWriteOptions options)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Signers.Count == 0)
        {
            throw new PgpException(PgpFailure.KeyCannotPerform, "No signing key was given.");
        }

        CryptoPolicy policy = options.Policy ?? CryptoPolicy.Standard;
        SignatureType sigType = options.Text ? SignatureType.Text : SignatureType.Binary;
        RequireUsableSigners(options);
        var builders = options.Signers.Select(k => new SignatureBuilder(k, sigType, options.SignatureHash, options.Now, policy)).ToList();
        try
        {
            byte[] buf = Scratch.Rent();
            int n;
            while ((n = data.Read(buf, 0, buf.Length)) > 0)
            {
                foreach (SignatureBuilder b in builders)
                {
                    b.Hasher.Append(buf.AsSpan(0, n));
                }
            }

            Scratch.Return(buf);

            ArmorWriteStream? armor = options.Armor ? new ArmorWriteStream(output, "PGP SIGNATURE", GnuPgCompatible, leaveOpen: true) : null;
            Stream sink = armor ?? output;
            foreach (SignatureBuilder b in builders)
            {
                b.Complete().WriteTo(sink);
            }

            armor?.Complete();
            armor?.Dispose();
            return builders.Select(b => b.Hash).ToList();
        }
        finally
        {
            foreach (SignatureBuilder b in builders)
            {
                b.Dispose();
            }
        }
    }

    /// <summary>
    /// Writes a cleartext-signed message (RFC 9580 §7): the dash-escaped text, then armored signatures by every signer. Trailing spaces and tabs on
    /// each line are not signed, and the final line ending is not part of the text. Version 4 signatures name their hash in a <c>Hash:</c> header.
    /// </summary>
    public static void SignCleartext(Stream text, Stream output, PgpWriteOptions options)
    {
        try
        {
            SignCleartextCore(text, output, options);
        }
        catch (AlgorithmNotSupportedException e)
        {
            // The platform lacks an algorithm the message needs (for example ML-DSA or ML-KEM on an older OpenSSL): a typed OpenPGP failure, not a crash.
            throw new PgpException(PgpFailure.Unsupported, e.Message, e);
        }
    }

    private static void SignCleartextCore(Stream text, Stream output, PgpWriteOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Signers.Count == 0)
        {
            throw new PgpException(PgpFailure.KeyCannotPerform, "No signing key was given.");
        }

        CryptoPolicy policy = options.Policy ?? CryptoPolicy.Standard;
        RequireUsableSigners(options);
        var builders = options.Signers.Select(k => new SignatureBuilder(k, SignatureType.Text, options.SignatureHash, options.Now, policy) { LiteralMeta = [(byte)'t', 0, 0, 0, 0, 0] }).ToList();
        try
        {
            var sb = new System.Text.StringBuilder("-----BEGIN PGP SIGNED MESSAGE-----\n");
            foreach (PgpHashAlgorithm h in builders.Where(b => b.Version != 6).Select(b => b.Hash).Distinct())
            {
                sb.Append("Hash: ").Append(HashHeaderName(h)).Append('\n');
            }

            sb.Append('\n');
            output.Write(System.Text.Encoding.ASCII.GetBytes(sb.ToString()));
            Cleartext.WriteBody(text, output, builders);
            using var armor = new ArmorWriteStream(output, "PGP SIGNATURE", GnuPgCompatible, leaveOpen: true);
            foreach (SignatureBuilder b in builders)
            {
                b.Complete().WriteTo(armor);
            }

            armor.Complete();
        }
        finally
        {
            foreach (SignatureBuilder b in builders)
            {
                b.Dispose();
            }
        }
    }

    /// <summary>The name of a hash in a cleartext <c>Hash:</c> header (RFC 9580 00a76.2.2.3), such as <c>SHA512</c>.</summary>
    public static string HashHeaderName(PgpHashAlgorithm h) => h switch
    {
        PgpHashAlgorithm.Md5 => "MD5",
        PgpHashAlgorithm.Sha1 => "SHA1",
        PgpHashAlgorithm.Ripemd160 => "RIPEMD160",
        PgpHashAlgorithm.Sha256 => "SHA256",
        PgpHashAlgorithm.Sha384 => "SHA384",
        PgpHashAlgorithm.Sha512 => "SHA512",
        PgpHashAlgorithm.Sha224 => "SHA224",
        PgpHashAlgorithm.Sha3256 => "SHA3-256",
        PgpHashAlgorithm.Sha3512 => "SHA3-512",
        _ => throw new PgpException(PgpFailure.Unsupported, "No Hash header name for this hash."),
    };
}
