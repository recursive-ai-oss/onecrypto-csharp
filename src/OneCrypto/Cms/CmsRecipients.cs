using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// A private key (or secret) that can open recipient infos. The base class is the seam for key backends: a backend overrides only the
/// operations its key supports; each returns null when the key cannot do that or the operation fails, so callers never learn why.
/// </summary>
public abstract class CmsDecryptionKey : IDisposable
{
    /// <summary>Lets derived classes be created.</summary>
    protected CmsDecryptionKey()
    {
    }

    /// <summary>The recipient's certificate, used to pick the recipient infos meant for this key. When null every matching kind is tried.</summary>
    public virtual Certificate? Certificate => null;

    /// <summary>The public key of the private key, when known; the policy judges its size. Null for key-encryption keys and passwords.</summary>
    public virtual PublicKeyInfo? PublicKey => Certificate?.PublicKey;

    /// <summary>Decrypts a key-transport <c>EncryptedKey</c> (RSA PKCS #1 v1.5 or OAEP, as the algorithm says); null on failure or when this key is not an RSA key.</summary>
    public virtual byte[]? UnwrapKeyTransport(AlgorithmIdentifier keyEncryptionAlgorithm, ReadOnlySpan<byte> encryptedKey) => null;

    // Stands in for the private key of a key that cannot be exported: the same for one process, so one message gets one answer until a restart.
    private static readonly byte[] ProcessSecret = RandomNumberGenerator.GetBytes(32);

    /// <summary>False for a key that cannot open RSA PKCS #1 v1.5 key transport whatever the message holds.</summary>
    internal virtual bool CanUnwrapPkcs1 => PublicKey is null || PublicKey.KeyAlgorithm == KeyAlgorithm.Rsa;

    /// <summary>The secret a stand-in key is derived from.</summary>
    internal virtual byte[] StandInSecret() => (byte[])ProcessSecret.Clone();

    /// <summary>
    /// RSA PKCS #1 v1.5 key transport (RFC 3218 §2.3): the unwrapped key when it comes out and has a usable length, else a
    /// stand-in that depends on the private key (or the process secret) and the encrypted key only. The caller cannot tell which it got.
    /// Null when this key cannot do the operation, or the backend reports a failure of its own that does not depend on the ciphertext.
    /// </summary>
    internal byte[]? UnwrapPkcs1(AlgorithmIdentifier algorithm, ReadOnlySpan<byte> encryptedKey, int cekLength, int standInLength, out bool cameOut)
    {
        cameOut = false;
        try
        {
            if (!CanUnwrapPkcs1)
            {
                return null;
            }

            // RFC 8017 §7.2.2 step 1: the encrypted key is exactly as long as the modulus. Some tokens and services take other lengths, so it is
            // checked here, before anything is derived from it.
            if (PublicKey is { KeyAlgorithm: KeyAlgorithm.Rsa } pub && encryptedKey.Length != (pub.KeySizeBits + 7) / 8)
            {
                return null;
            }

            // Derived before the key operation, and always, so it costs the same whether it is used or not.
            byte[] secret = StandInSecret();
            // Over the integer the block stands for, so that a key whose modulus is not known here still gets one answer for each.
            byte[] info = [.. "CMS RSA PKCS #1 v1.5 stand-in key"u8, .. encryptedKey.TrimStart((byte)0)];
            byte[] standIn = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, standInLength, info: info);
            CryptographicOperations.ZeroMemory(secret);

            byte[]? found = null;
            try
            {
                found = UnwrapKeyTransport(algorithm, encryptedKey);
            }
            catch (Exception e) when (IsCiphertextFailure(e))
            {
                // Folded into the stand-in.
            }

            // A MAC key may have any length in RFC 5652 §9; lengths outside what a sender would choose count as a failure.
            bool usable = found is not null && (cekLength > 0 ? found.Length == cekLength : found.Length is >= 16 and <= 128);
            cameOut = usable;
            return usable ? found : standIn;
        }
        catch (Exception e) when (!IsKeyFailure(e) && e is CryptographicException or ArgumentException or (NotSupportedException and not AlgorithmNotSupportedException))
        {
            return null;
        }
    }

    // IDecryptionKey: a ciphertext the key could not use is exactly CryptographicException, and the platform raises subclasses of its own for it. A
    // subclass from anywhere else is a token or service saying it could not do the work (locked, refused, unreachable): it reaches the caller as it is.
    internal static bool IsKeyFailure(Exception e) =>
        e is KeyUnavailableException
        || (e is CryptographicException c && IsUserCancelled(c))
        || (e is CryptographicException && !FromPlatform(e.GetType()) && e.GetType().Assembly != typeof(CmsDecryptionKey).Assembly);

    // The user cancelling a PIN or consent prompt, as Windows reports it: NTE_USER_CANCELLED (CNG), SCARD_W_CANCELLED_BY_USER (smart card) and
    // HRESULT_FROM_WIN32(ERROR_CANCELLED). Decided by the error code alone, which says nothing about the ciphertext.
    internal static bool IsUserCancelled(CryptographicException e) => unchecked((uint)e.HResult) is 0x80090036 or 0x8010006E or 0x800704C7;

    // CryptographicException itself and the platform's subclasses live in different assemblies.
    private static bool FromPlatform(Type type) => type.Assembly == typeof(CryptographicException).Assembly || type.Assembly == typeof(RSA).Assembly;

    private static bool IsCiphertextFailure(Exception e) => !IsKeyFailure(e) && (e is ArgumentException || (e is CryptographicException && FromPlatform(e.GetType())));

    /// <summary>Computes the key-agreement secret with the originator's ephemeral public key (ECDH, X25519 or X448); null on failure or when not applicable.</summary>
    public virtual byte[]? DeriveAgreementSecret(PublicKeyInfo originator) => null;

    /// <summary>Decapsulates a KEM ciphertext (ML-KEM); null on failure or when not applicable.</summary>
    public virtual byte[]? Decapsulate(AlgorithmIdentifier kem, ReadOnlySpan<byte> ciphertext) => null;

    /// <summary>The shared key-encryption key named by <paramref name="keyIdentifier"/>, or null when this object does not hold it.</summary>
    public virtual byte[]? GetKeyEncryptionKey(ReadOnlySpan<byte> keyIdentifier) => null;

    /// <summary>Derives a PBKDF2 key from the password, or null when this object is not a password.</summary>
    public virtual byte[]? DerivePasswordKey(ReadOnlySpan<byte> salt, int iterations, HashAlgorithmName prf, int length) => null;

    /// <summary>Releases the key material.</summary>
    protected virtual void Dispose(bool disposing)
    {
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// A private key behind the key interfaces: RSA keys through <see cref="IDecryptionKey"/> (PKCS #1 v1.5 and OAEP), EC, X25519 and X448 keys
    /// through <see cref="IAgreementKey"/>, ML-KEM keys through <see cref="IDecryptionKey"/>. Keys that live in a token or a remote service
    /// work the same way: the content-encryption key is unwrapped by the key itself.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <param name="certificate">The recipient's certificate, used to pick the recipient infos meant for the key; null tries every matching kind.</param>
    /// <param name="ownsKey">True to dispose <paramref name="key"/> with this object (default false: the caller keeps it).</param>
    public static CmsDecryptionKey FromKey(IKey key, Certificate? certificate = null, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new KeyAdapter(key, certificate, ownsKey);
    }

    /// <summary>An RSA key; the key stays owned by the caller.</summary>
    /// <remarks>
    /// A key passed as an <see cref="RSA"/> object counts as held elsewhere, one from <c>RSA.Create()</c> included: RSA PKCS #1 v1.5 decryption uses it
    /// once for each recipient info and leaves a small timing difference. A refused PIN prompt can look like a wrong key; with CBC content that gives
    /// unrelated octets about once in 256 (docs/cms.md). Loading the key's bytes with <c>Crypto.Load</c> gives a key in memory, which avoids both.
    /// </remarks>
    public static CmsDecryptionKey FromRsa(RSA key, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromRsa(key), certificate, true);

    /// <summary>An ECDH key on a NIST or Brainpool curve; the key stays owned by the caller.</summary>
    public static CmsDecryptionKey FromECDiffieHellman(ECDiffieHellman key, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromECDiffieHellman(key), certificate, true);

    /// <summary>An X25519 private key (32 octets); the octets are copied.</summary>
    public static CmsDecryptionKey FromX25519(ReadOnlySpan<byte> privateKey, Certificate? certificate = null) =>
        new KeyAdapter(PrivateKey.FromX25519(X25519PrivateKey.FromBytes(privateKey), ownsKey: true), certificate, true);

    /// <summary>An X448 private key (56 octets); the octets are copied.</summary>
    public static CmsDecryptionKey FromX448(ReadOnlySpan<byte> privateKey, Certificate? certificate = null) =>
        new KeyAdapter(PrivateKey.FromX448(X448PrivateKey.FromBytes(privateKey), ownsKey: true), certificate, true);

    /// <summary>An ML-KEM private key; the key stays owned by the caller.</summary>
    public static CmsDecryptionKey FromMLKem(MLKem key, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromMLKem(key), certificate, true);

    /// <summary>An ML-KEM decapsulation key of this library; the key stays owned by the caller.</summary>
    public static CmsDecryptionKey FromMlKemDecapsulationKey(MlKemDecapsulationKey key, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromMlKemDecapsulationKey(key), certificate, true);

    /// <summary>As <see cref="FromMlKemDecapsulationKey(MlKemDecapsulationKey, Certificate?)"/>; under FIPS mode the key is copied into the platform's ML-KEM and decapsulates there, or the call refuses with <see cref="AlgorithmNotSupportedException"/>.</summary>
    public static CmsDecryptionKey FromMlKemDecapsulationKey(MlKemDecapsulationKey key, CryptoPolicy policy, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromMlKemDecapsulationKey(key, policy), certificate, true);

    /// <summary>As <see cref="FromCompositeMlKem(CompositeMlKemPrivateKey, Certificate?)"/>; refused under FIPS mode, because the platform has no composite ML-KEM.</summary>
    public static CmsDecryptionKey FromCompositeMlKem(CompositeMlKemPrivateKey key, CryptoPolicy policy, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromCompositeMlKem(key, policy), certificate, true);

    /// <summary>A composite ML-KEM private key (ML-KEM with X25519, X448 or ECDH); the key stays owned by the caller.</summary>
    public static CmsDecryptionKey FromCompositeMlKem(CompositeMlKemPrivateKey key, Certificate? certificate = null) => new KeyAdapter(PrivateKey.FromCompositeMlKem(key), certificate, true);

    /// <summary>A symmetric key-encryption key and the identifier senders name it by.</summary>
    public static CmsDecryptionKey FromKeyEncryptionKey(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> keyIdentifier) => new KekKey(kek, keyIdentifier);

    /// <summary>A password (UTF-8) for password recipient infos.</summary>
    public static CmsDecryptionKey FromPassword(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        return new PasswordKey(System.Text.Encoding.UTF8.GetBytes(password));
    }

    /// <summary>
    /// Opens recipient infos through a key behind the key interfaces. Every failure becomes "no key" so callers cannot tell a padding error from a
    /// wrong key (RFC 3218 §2.3); the interface call itself is what a token or remote backend answers.
    /// </summary>
    private sealed class KeyAdapter : CmsDecryptionKey
    {
        private readonly IKey _key;
        private readonly Certificate? _cert;
        private readonly bool _owns;

        // DER NULL, the explicit-NULL parameters form of an AlgorithmIdentifier.
        private static ReadOnlySpan<byte> NullParameters => new byte[] { 5, 0 };

        public KeyAdapter(IKey key, Certificate? cert, bool owns)
        {
            _key = key;
            _cert = cert;
            _owns = owns;
        }

        public override Certificate? Certificate => _cert;

        public override PublicKeyInfo? PublicKey => _key.PublicKey;

        internal override bool CanUnwrapPkcs1 => _key is IDecryptionKey dk && _key.PublicKey.KeyAlgorithm == KeyAlgorithm.Rsa && dk.Supports(DecryptionSpec.RsaPkcs1());

        internal override byte[] StandInSecret() => _key is ILocalRsaKey { InMemory: true } local && local.TryGetStandInSecret(out byte[] secret) ? secret : base.StandInSecret();

        public override byte[]? UnwrapKeyTransport(AlgorithmIdentifier keyEncryptionAlgorithm, ReadOnlySpan<byte> encryptedKey)
        {
            if (_key is not IDecryptionKey dk)
            {
                return null;
            }

            try
            {
                if (keyEncryptionAlgorithm.Oid == KnownOids.RsaEncryption)
                {
                    DecryptionSpec spec = DecryptionSpec.RsaPkcs1();
                    if (!dk.Supports(spec))
                    {
                        return null;
                    }

                    if (dk is ILocalRsaKey { InMemory: true } local)
                    {
                        return local.DecryptPkcs1Uniformly(encryptedKey);
                    }

                    byte[] unwrapped = dk.Decrypt(encryptedKey, spec);
                    RaiseAndCatch();
                    return unwrapped;
                }

                if (keyEncryptionAlgorithm.Oid == KnownOids.RsaOaep && OaepPadding(keyEncryptionAlgorithm) is { } padding)
                {
                    DecryptionSpec spec = DecryptionSpec.RsaOaep(padding.OaepHashAlgorithm);
                    return dk.Supports(spec) ? dk.Decrypt(encryptedKey, spec) : null;
                }
            }
            catch (Exception e) when (!IsKeyFailure(e) && (e.GetType() == typeof(CryptographicException) || e is NotSupportedException or ArgumentException))
            {
                // Padding errors are folded into "no key" so the caller cannot tell which check failed (RFC 3218 §2.3).
            }

            return null;
        }

        // A backend that refuses a block raises an exception, which costs a few microseconds. One that returns is charged the same here; what the
        // backend itself does differently is not evened out.
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        private static void RaiseAndCatch()
        {
            try
            {
                throw new CryptographicException("The ciphertext could not be decrypted.");
            }
            catch (CryptographicException)
            {
            }
        }

        public override byte[]? DeriveAgreementSecret(PublicKeyInfo originator)
        {
            if (_key is not IAgreementKey ak)
            {
                return null;
            }

            try
            {
                PublicKeyInfo peer = originator;
                if (originator.KeyAlgorithm == KeyAlgorithm.EllipticCurve && (originator.Algorithm.Parameters.IsEmpty || originator.Algorithm.Parameters.Span.SequenceEqual(NullParameters)))
                {
                    // RFC 5753 §3.1.1 asks for the curve parameters in originatorKey, but some senders leave them out or write an explicit NULL (Windows does); the curve is then the recipient's own.
                    ReadOnlySpan<byte> point = originator.KeyBits.Span;
                    if (point.Length < 3 || point[0] != 4 || (point.Length - 1) % 2 != 0)
                    {
                        return null;
                    }

                    peer = PublicKeyInfo.Parse(DerWriter.Sequence(_key.PublicKey.Algorithm.Encoded.ToArray(), X509Signer.BitString(point)));
                }

                byte[] shared = ak.Agree(peer);
                // RFC 7748 §6.1 and RFC 8418 §3: an all-zero X25519/X448 result means the originator sent a point of small order; a key held elsewhere may not check.
                if (_key.PublicKey.KeyAlgorithm is KeyAlgorithm.X25519 or KeyAlgorithm.X448 && CryptographicOperations.FixedTimeEquals(shared, new byte[shared.Length]))
                {
                    return null;
                }

                return shared;
            }
            catch (CryptographicException e) when (e.GetType() == typeof(CryptographicException))
            {
                return null;
            }
            catch (Exception e) when (e is ArgumentException or X509ParseException or Asn1ParseException)
            {
                return null;
            }
        }

        public override byte[]? Decapsulate(AlgorithmIdentifier kem, ReadOnlySpan<byte> ciphertext)
        {
            if (_key is not IDecryptionKey dk || _key.PublicKey.KeyAlgorithm is not (KeyAlgorithm.MlKem or KeyAlgorithm.CompositeMlKem) || kem.Oid != _key.PublicKey.Algorithm.Oid)
            {
                return null;
            }

            try
            {
                DecryptionSpec spec = DecryptionSpec.MlKem();
                return dk.Supports(spec) ? dk.Decrypt(ciphertext, spec) : null;
            }
            catch (Exception e) when (e.GetType() == typeof(CryptographicException) || e is NotSupportedException or ArgumentException)
            {
                return null;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _owns)
            {
                _key.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    internal static RSAEncryptionPadding? OaepPadding(AlgorithmIdentifier alg)
    {
        string hash = KnownOids.Sha1, mgfHash = KnownOids.Sha1;
        try
        {
            if (!alg.Parameters.IsEmpty)
            {
                var r = new Asn1Reader(alg.Parameters.Span, Asn1Rules.Ber);
                Asn1Reader s = r.ReadSequence();
                if (s.HasData && s.PeekTag() == Asn1Tag.Context(0))
                {
                    Asn1Reader w = s.ReadSequence(Asn1Tag.Context(0, true));
                    hash = AlgorithmIdentifier.Parse(w.ReadEncodedValue().ToArray()).Oid;
                }

                if (s.HasData && s.PeekTag() == Asn1Tag.Context(1))
                {
                    Asn1Reader w = s.ReadSequence(Asn1Tag.Context(1, true));
                    AlgorithmIdentifier mgf = AlgorithmIdentifier.Parse(w.ReadEncodedValue().ToArray());
                    mgfHash = mgf.Oid == KnownOids.Mgf1 ? AlgorithmIdentifier.Parse(mgf.Parameters).Oid : string.Empty;
                }

                if (s.HasData && s.PeekTag() == Asn1Tag.Context(2))
                {
                    // pSourceFunc: only the empty label is available on the platform.
                    Asn1Reader w = s.ReadSequence(Asn1Tag.Context(2, true));
                    AlgorithmIdentifier src = AlgorithmIdentifier.Parse(w.ReadEncodedValue().ToArray());
                    if (src.Oid != "1.2.840.113549.1.1.9")
                    {
                        return null;
                    }

                    var label = new Asn1Reader(src.Parameters.Span, Asn1Rules.Ber);
                    if (label.ReadOctetString().Length != 0)
                    {
                        return null;
                    }
                }
            }
        }
        catch (Exception e) when (e is Asn1ParseException or X509ParseException)
        {
            return null;
        }

        // The platform pairs MGF1 with the same hash as the label hash.
        if (hash != mgfHash)
        {
            return null;
        }

        return hash switch
        {
            KnownOids.Sha1 => RSAEncryptionPadding.OaepSHA1,
            KnownOids.Sha256 => RSAEncryptionPadding.OaepSHA256,
            KnownOids.Sha384 => RSAEncryptionPadding.OaepSHA384,
            KnownOids.Sha512 => RSAEncryptionPadding.OaepSHA512,
            _ => null,
        };
    }

    private sealed class KekKey : CmsDecryptionKey
    {
        internal override bool CanUnwrapPkcs1 => false;

        private readonly PinnedSecret _kek;
        private readonly byte[] _id;

        public KekKey(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> id)
        {
            _kek = new PinnedSecret(kek);
            _id = id.ToArray();
        }

        public override byte[]? GetKeyEncryptionKey(ReadOnlySpan<byte> keyIdentifier) => keyIdentifier.SequenceEqual(_id) ? _kek.ReadOnlySpan.ToArray() : null;

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _kek.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class PasswordKey : CmsDecryptionKey
    {
        internal override bool CanUnwrapPkcs1 => false;

        private readonly PinnedSecret _password;

        public PasswordKey(byte[] password)
        {
            _password = new PinnedSecret(password);
            CryptographicOperations.ZeroMemory(password);
        }

        public override byte[]? DerivePasswordKey(ReadOnlySpan<byte> salt, int iterations, HashAlgorithmName prf, int length) =>
            Rfc2898DeriveBytes.Pbkdf2(_password.ReadOnlySpan, salt, iterations, prf, length);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _password.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}

/// <summary>How RSA key transport encrypts the content-encryption key.</summary>
public enum KeyTransportScheme
{
    /// <summary>RSAES-OAEP with SHA-256 and MGF1-SHA-256 (RFC 8017 §7.1, RFC 3560). The default.</summary>
    OaepSha256,

    /// <summary>RSAES-OAEP with SHA-1.</summary>
    OaepSha1,

    /// <summary>RSAES-OAEP with SHA-384.</summary>
    OaepSha384,

    /// <summary>RSAES-OAEP with SHA-512.</summary>
    OaepSha512,

    /// <summary>RSAES-PKCS1-v1_5 (RFC 8017 §7.2). Legacy: it can be read, but writing it needs <see cref="CmsEncryptOptions.AllowLegacy"/>.</summary>
    Pkcs1V15,
}

/// <summary>
/// One recipient of an encrypted message: the way the content-encryption key reaches them. Use the factory methods; the key-transport,
/// key-agreement, key-encryption-key, password and KEM forms are all here.
/// </summary>
public abstract class CmsRecipient
{
    private protected CmsRecipient()
    {
    }

    /// <summary>The structure's version in a RecipientInfo, which feeds the message version.</summary>
    internal abstract int Version { get; }

    internal virtual bool IsLegacy => false;

    /// <summary>The recipient's public key when the recipient is a certificate holder (the policy judges its size); null for shared secrets and passwords.</summary>
    internal virtual PublicKeyInfo? PublicKey => null;

    /// <summary>Wraps <paramref name="cek"/> for this recipient and returns the RecipientInfo element.</summary>
    internal abstract byte[] Build(ReadOnlySpan<byte> cek);

    // As Build, for the recipients whose encoding also follows the policy of the message.
    internal virtual byte[] Build(ReadOnlySpan<byte> cek, CryptoPolicy? policy) => Build(cek);

    /// <summary>RSA key transport to the certificate's key.</summary>
    public static CmsRecipient KeyTransport(Certificate certificate, KeyTransportScheme scheme = KeyTransportScheme.OaepSha256, CmsIdentifierKind identifier = CmsIdentifierKind.IssuerAndSerialNumber)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new KeyTransportRecipient(certificate, scheme, identifier);
    }

    /// <summary>Ephemeral-static key agreement with the certificate's EC (P-256, P-384, P-521), X25519 or X448 key; the key-encryption key is AES key wrap.</summary>
    public static CmsRecipient KeyAgreement(Certificate certificate, CmsIdentifierKind identifier = CmsIdentifierKind.IssuerAndSerialNumber)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new KeyAgreementRecipient(certificate, identifier);
    }

    /// <summary>A shared key-encryption key (16, 24 or 32 octets) known by <paramref name="keyIdentifier"/>; <paramref name="padded"/> wraps with RFC 5649 instead of RFC 3394.</summary>
    public static CmsRecipient KeyEncryptionKey(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> keyIdentifier, bool padded = false)
    {
        _ = CmsCiphers.WrapOid(kek.Length);
        return new KekRecipient(kek.ToArray(), keyIdentifier.ToArray(), padded);
    }

    /// <summary>A password: PBKDF2-HMAC-SHA-256 derives the key-encryption key (RFC 3211, RFC 8018).</summary>
    /// <param name="password">The password; it is encoded as UTF-8.</param>
    /// <param name="iterations">PBKDF2 iterations (default 600,000).</param>
    public static CmsRecipient Password(string password, int iterations = 600_000)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1000);
        return new PasswordRecipient(System.Text.Encoding.UTF8.GetBytes(password), iterations);
    }

    /// <summary>An ML-KEM recipient (RFC 9629, RFC 9936): the certificate carries an ML-KEM public key. KEK derivation is HKDF-SHA-256 and the key wrap AES-256.</summary>
    public static CmsRecipient Kem(Certificate certificate, CmsIdentifierKind identifier = CmsIdentifierKind.IssuerAndSerialNumber)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new KemRecipient(certificate, identifier);
    }

    /// <summary>As <see cref="Kem(Certificate, CmsIdentifierKind)"/>, with the policy deciding where ML-KEM runs: the platform in FIPS mode, the library's own code otherwise.</summary>
    public static CmsRecipient Kem(Certificate certificate, CmsIdentifierKind identifier, CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(policy);
        return new KemRecipient(certificate, identifier) { UsePlatform = policy.FipsMode, Policy = policy };
    }

    private static byte[] Octets(byte[] v) => DerWriter.OctetString(v);

    private sealed class KeyTransportRecipient : CmsRecipient
    {
        private readonly Certificate _cert;
        private readonly KeyTransportScheme _scheme;
        private readonly CmsIdentifierKind _kind;

        public KeyTransportRecipient(Certificate cert, KeyTransportScheme scheme, CmsIdentifierKind kind)
        {
            _cert = cert;
            _scheme = scheme;
            _kind = kind;
        }

        internal override PublicKeyInfo? PublicKey => _cert.PublicKey;

        internal override int Version => _kind == CmsIdentifierKind.SubjectKeyIdentifier ? 2 : 0;

        internal override bool IsLegacy => _scheme == KeyTransportScheme.Pkcs1V15;

        internal override byte[] Build(ReadOnlySpan<byte> cek)
        {
            if (_cert.PublicKey.KeyAlgorithm is not (KeyAlgorithm.Rsa or KeyAlgorithm.RsaOaep))
            {
                throw new ArgumentException("Key transport needs an RSA certificate.");
            }

            using RSA rsa = _cert.PublicKey.ToRsa();
            AlgorithmIdentifier alg;
            byte[] encrypted;
            if (_scheme == KeyTransportScheme.Pkcs1V15)
            {
                alg = AlgorithmIdentifier.WithNull(KnownOids.RsaEncryption);
                encrypted = rsa.Encrypt(cek, RSAEncryptionPadding.Pkcs1);
            }
            else
            {
                (string hashOid, RSAEncryptionPadding padding) = _scheme switch
                {
                    KeyTransportScheme.OaepSha1 => (KnownOids.Sha1, RSAEncryptionPadding.OaepSHA1),
                    KeyTransportScheme.OaepSha384 => (KnownOids.Sha384, RSAEncryptionPadding.OaepSHA384),
                    KeyTransportScheme.OaepSha512 => (KnownOids.Sha512, RSAEncryptionPadding.OaepSHA512),
                    _ => (KnownOids.Sha256, RSAEncryptionPadding.OaepSHA256),
                };
                // RFC 4055 §4.1: RSAES-OAEP-params with the hash and MGF1 on the same hash; the label is the default (empty).
                byte[] hash = AlgorithmIdentifier.WithNull(hashOid).Encoded.ToArray();
                byte[] mgf = DerWriter.Sequence(DerWriter.Oid(KnownOids.Mgf1), hash);
                alg = AlgorithmIdentifier.Create(KnownOids.RsaOaep, DerWriter.Sequence(DerWriter.Context(0, hash), DerWriter.Context(1, mgf)));
                encrypted = rsa.Encrypt(cek, padding);
            }

            return DerWriter.Sequence(DerWriter.SignedInteger(Version), CmsIdentifier.ForCertificate(_cert, _kind).Encoded.ToArray(), alg.Encoded.ToArray(), Octets(encrypted));
        }
    }

    private sealed class KeyAgreementRecipient : CmsRecipient
    {
        private readonly Certificate _cert;
        private readonly CmsIdentifierKind _kind;

        public KeyAgreementRecipient(Certificate cert, CmsIdentifierKind kind)
        {
            _cert = cert;
            _kind = kind;
        }

        internal override PublicKeyInfo? PublicKey => _cert.PublicKey;

        internal override int Version => 3;

        internal override byte[] Build(ReadOnlySpan<byte> cek)
        {
            PublicKeyInfo pub = _cert.PublicKey;
            byte[] z;
            byte[] originatorSpki;
            string scheme;
            switch (pub.KeyAlgorithm)
            {
                case KeyAlgorithm.EllipticCurve:
                    {
                        // RFC 5753 §7.1.1: the KDF hash follows the curve's strength.
                        scheme = pub.KeySizeBits <= 256 ? CmsOids.StdDhSha256Kdf : pub.KeySizeBits <= 384 ? CmsOids.StdDhSha384Kdf : CmsOids.StdDhSha512Kdf;
                        try
                        {
                            using ECDiffieHellman peer = Platform.CreateEcdh("ECDH key agreement");
                            peer.ImportSubjectPublicKeyInfo(pub.Encoded.Span, out _);
                            using ECDiffieHellman eph = ECDiffieHellman.Create(peer.ExportParameters(false).Curve);
                            z = eph.DeriveRawSecretAgreement(peer.PublicKey);
                            originatorSpki = eph.ExportSubjectPublicKeyInfo();
                        }
                        catch (PlatformNotSupportedException e)
                        {
                            throw Platform.CurveNotSupported("ECDH key agreement", e);
                        }

                        break;
                    }

                case KeyAlgorithm.X25519:
                    {
                        scheme = CmsOids.StdDhHkdfSha256;
                        byte[] priv = RandomNumberGenerator.GetBytes(32);
                        byte[] ours = new byte[32];
                        X25519.DerivePublicKey(priv, ours);
                        z = new byte[32];
                        if (!X25519.TryDeriveSharedSecret(priv, pub.KeyBits.Span, z))
                        {
                            throw new CryptographicException("The recipient's X25519 key is a low-order point.");
                        }

                        CryptographicOperations.ZeroMemory(priv);
                        originatorSpki = DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(KnownOids.X25519)), X509Signer.BitString(ours));
                        break;
                    }

                case KeyAlgorithm.X448:
                    {
                        scheme = CmsOids.StdDhHkdfSha512;
                        byte[] priv = RandomNumberGenerator.GetBytes(56);
                        byte[] ours = new byte[56];
                        X448.DerivePublicKey(priv, ours);
                        z = new byte[56];
                        if (!X448.TryDeriveSharedSecret(priv, pub.KeyBits.Span, z))
                        {
                            throw new CryptographicException("The recipient's X448 key is a low-order point.");
                        }

                        CryptographicOperations.ZeroMemory(priv);
                        originatorSpki = DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(KnownOids.X448)), X509Signer.BitString(ours));
                        break;
                    }

                default:
                    throw new ArgumentException("Key agreement needs an EC, X25519 or X448 certificate.");
            }

            // RFC 3565 §2.3.2 leaves the key-wrap parameters absent, but Windows (and so Outlook) opens an EC key-agreement message only when they are an
            // explicit NULL, and it derives the RFC 5753 §7.2 SharedInfo keyInfo from the message's own bytes. So for EC the same NULL encoding is written in
            // the message and fed to the KDF. X25519/X448 (RFC 8418) keep the parameters absent.
            string wrapOid = CmsCiphers.WrapOid(cek.Length);
            AlgorithmIdentifier wrap = pub.KeyAlgorithm == KeyAlgorithm.EllipticCurve ? AlgorithmIdentifier.WithNull(wrapOid) : AlgorithmIdentifier.Create(wrapOid);
            byte[] kek = CmsCiphers.AgreementKek(scheme, z, wrap, default, cek.Length);
            byte[] wrapped = CmsCiphers.AesWrap(kek, cek);
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(z);

            byte[] rid = _kind == CmsIdentifierKind.SubjectKeyIdentifier
                ? DerWriter.Context(0, Octets(_cert.SubjectKeyIdentifier!.KeyIdentifier.ToArray()))
                : CmsIdentifier.ForCertificate(_cert).Encoded.ToArray();
            byte[] schemeAlg = AlgorithmIdentifier.Create(scheme, wrap.Encoded).Encoded.ToArray();
            return DerWriter.Context(1, DerWriter.SignedInteger(3), DerWriter.Context(0, DerWriter.Retag(originatorSpki, 0xA1)), schemeAlg, DerWriter.Sequence(DerWriter.Sequence(rid, Octets(wrapped))));
        }
    }

    private sealed class KekRecipient : CmsRecipient
    {
        private readonly byte[] _kek;
        private readonly byte[] _id;

        private readonly bool _padded;

        public KekRecipient(byte[] kek, byte[] id, bool padded)
        {
            _kek = kek;
            _id = id;
            _padded = padded;
        }

        internal override int Version => 4;

        internal override byte[] Build(ReadOnlySpan<byte> cek) => DerWriter.Context(2,
            DerWriter.SignedInteger(4),
            DerWriter.Sequence(Octets(_id)),
            DerWriter.Sequence(DerWriter.Oid(_padded ? CmsCiphers.WrapPadOid(_kek.Length) : CmsCiphers.WrapOid(_kek.Length))),
            Octets(_padded ? CmsCiphers.AesWrapPadded(_kek, cek) : CmsCiphers.AesWrap(_kek, cek)));
    }

    private sealed class PasswordRecipient : CmsRecipient
    {
        private readonly byte[] _password;
        private readonly int _iterations;

        public PasswordRecipient(byte[] password, int iterations)
        {
            _password = password;
            _iterations = iterations;
        }

        internal override int Version => 0;

        internal override byte[] Build(ReadOnlySpan<byte> cek)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] kek = Rfc2898DeriveBytes.Pbkdf2(_password, salt, _iterations, HashAlgorithmName.SHA256, 32);
            byte[] wrapped = CmsCiphers.Rfc3211Wrap(kek, iv, cek);
            CryptographicOperations.ZeroMemory(kek);
            byte[] pbkdf2 = DerWriter.Sequence(Octets(salt), DerWriter.SignedInteger(_iterations), AlgorithmIdentifier.WithNull(CmsOids.HmacSha256).Encoded.ToArray());
            byte[] kdf = DerWriter.Sequence(DerWriter.Oid(CmsOids.Pbkdf2), pbkdf2);
            byte[] cbc = AlgorithmIdentifier.Create(CmsOids.Aes256Cbc, Octets(iv)).Encoded.ToArray();
            byte[] kea = DerWriter.Sequence(DerWriter.Oid(CmsOids.PwriKek), cbc);
            return DerWriter.Context(3, DerWriter.SignedInteger(0), DerWriter.Retag(kdf, 0xA0), kea, Octets(wrapped));
        }
    }

    private sealed class KemRecipient : CmsRecipient
    {
        private readonly Certificate _cert;
        private readonly CmsIdentifierKind _kind;

        public KemRecipient(Certificate cert, CmsIdentifierKind kind)
        {
            _cert = cert;
            _kind = kind;
        }

        internal bool UsePlatform { get; init; }

        internal CryptoPolicy? Policy { get; init; }

        internal override PublicKeyInfo? PublicKey => _cert.PublicKey;

        internal override int Version => 0;

        internal override byte[] Build(ReadOnlySpan<byte> cek) => Build(cek, null);

        internal override byte[] Build(ReadOnlySpan<byte> cek, CryptoPolicy? policy)
        {
            if (_cert.PublicKey.KeyAlgorithm is not (KeyAlgorithm.MlKem or KeyAlgorithm.CompositeMlKem))
            {
                throw new ArgumentException("The certificate does not carry an ML-KEM key.");
            }

            byte[] ciphertext;
            byte[] secret;
            if (_cert.PublicKey.KeyAlgorithm == KeyAlgorithm.CompositeMlKem)
            {
                // FIPS mode never falls back to the library's own ML-KEM, and the platform has no composite: refuse rather than switch silently.
                Platform.Require("Composite ML-KEM", !UsePlatform, "FIPS mode sends ML-KEM to the platform, which has no composite ML-KEM");

                // draft-ietf-lamps-pq-composite-kem §3.2: the composite is a drop-in KEM whose shared secret is already 256 bits.
                _ = CompositeMlKem.TryFromOid(_cert.PublicKey.Algorithm.Oid, out CompositeMlKemSet cset);
                secret = CompositeMlKemPublicKey.FromBytes(cset, _cert.PublicKey.KeyBits.Span).Encapsulate(out ciphertext);
            }
            else if (UsePlatform)
            {
                PlatformPostQuantum.MlKemEncapsulate(_cert.PublicKey.Encoded.Span, out ciphertext, out secret);
            }
            else
            {
                PostQuantum.CountOwnCall();
                MlKemSet set = _cert.PublicKey.Algorithm.Oid switch { KnownOids.MlKem512 => MlKemSet.MlKem512, KnownOids.MlKem768 => MlKemSet.MlKem768, _ => MlKemSet.MlKem1024 };
                MlKemEncapsulationKey ek = MlKemEncapsulationKey.FromBytes(set, _cert.PublicKey.KeyBits.Span);
                ciphertext = new byte[MlKemFips203.CiphertextSize(set)];
                secret = new byte[MlKemFips203.SharedSecretSize];
                if (!ek.TryEncapsulate(ciphertext, secret))
                {
                    throw new CryptographicException("ML-KEM encapsulation failed.");
                }
            }

            AlgorithmIdentifier wrap = AlgorithmIdentifier.Create(CmsOids.Aes256Wrap);
            // CNSA 2.0 hashes with SHA-384 or SHA-512, so under such a policy the key-encryption key is derived with HKDF-SHA-384 (RFC 9936 allows it; SHA-256
            // is what every recipient has to support, so it is used otherwise).
            string kdf = policy?.PostQuantum == PostQuantumMode.PostQuantumOnly || Policy?.PostQuantum == PostQuantumMode.PostQuantumOnly
                ? CmsOids.HkdfSha384
                : CmsOids.HkdfSha256;
            byte[] kek = CmsCiphers.KemKek(kdf, secret, wrap, 32, default);
            byte[] wrapped = CmsCiphers.AesWrap(kek, cek);
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(secret);
            byte[] body = DerWriter.Sequence(
                DerWriter.SignedInteger(0),
                CmsIdentifier.ForCertificate(_cert, _kind).Encoded.ToArray(),
                AlgorithmIdentifier.Create(_cert.PublicKey.Algorithm.Oid).Encoded.ToArray(),
                Octets(ciphertext),
                AlgorithmIdentifier.Create(kdf).Encoded.ToArray(),
                DerWriter.SignedInteger(32),
                wrap.Encoded.ToArray(),
                Octets(wrapped));
            return DerWriter.Context(4, DerWriter.Oid(CmsOids.OriKem), body);
        }
    }
}
