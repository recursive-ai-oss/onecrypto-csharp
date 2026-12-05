using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>
/// The X-Wing KEM (draft-connolly-cfrg-xwing-kem §5), which draft-ietf-hpke-pq names MLKEM768-X25519: ML-KEM-768 and X25519 combined
/// with SHA3-256. The 32-byte decapsulation key is the only secret that is stored.
/// </summary>
internal static class XWing
{
    public const int DecapsulationKeySize = 32;
    public const int EncapsulationKeySize = 1184 + 32;
    public const int CiphertextSize = 1088 + 32;

    // §5.3: XWingLabel is the six ASCII bytes "\.//^\".
    private static readonly byte[] Label = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

    /// <summary>§5.2 expandDecapsulationKey: SHAKE256(sk, 96) gives the ML-KEM seed (d, z) and the X25519 secret.</summary>
    public static void Expand(ReadOnlySpan<byte> sk, out MlKemDecapsulationKey mlkem, out byte[] skX, out byte[] pkX)
    {
        byte[] expanded = new byte[96];
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, expanded, sk);
        mlkem = MlKemDecapsulationKey.FromSeed(MlKemSet.MlKem768, expanded.AsSpan(0, 64));
        skX = expanded.AsSpan(64, 32).ToArray();
        pkX = new byte[32];
        X25519.DerivePublicKey(skX, pkX);
        CryptographicOperations.ZeroMemory(expanded);
    }

    public static byte[] EncapsulationKey(ReadOnlySpan<byte> sk)
    {
        Expand(sk, out MlKemDecapsulationKey m, out byte[] skX, out byte[] pkX);
        using (m)
        {
            byte[] pk = new byte[EncapsulationKeySize];
            m.EncapsulationKey.Export(pk.AsSpan(0, 1184));
            pkX.CopyTo(pk, 1184);
            CryptographicOperations.ZeroMemory(skX);
            return pk;
        }
    }

    private static void Combine(ReadOnlySpan<byte> ssM, ReadOnlySpan<byte> ssX, ReadOnlySpan<byte> ctX, ReadOnlySpan<byte> pkX, Span<byte> ss)
    {
        byte[] input = new byte[32 + 32 + 32 + 32 + 6];
        ssM.CopyTo(input);
        ssX.CopyTo(input.AsSpan(32));
        ctX.CopyTo(input.AsSpan(64));
        pkX.CopyTo(input.AsSpan(96));
        Label.CopyTo(input.AsSpan(128));
        Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, ss, input);
        CryptographicOperations.ZeroMemory(input);
    }

    /// <summary>§5.4 Encapsulate. False when the encapsulation key fails the ML-KEM check or the X25519 key is a low-order point.</summary>
    public static bool TryEncapsulate(ReadOnlySpan<byte> pk, Span<byte> ct, Span<byte> ss)
    {
        if (pk.Length != EncapsulationKeySize || !MlKemEncapsulationKey.TryFromBytes(MlKemSet.MlKem768, pk[..1184], out MlKemEncapsulationKey? mk) || mk is null)
        {
            return false;
        }

        ReadOnlySpan<byte> pkX = pk[1184..];
        using X25519PrivateKey ek = X25519PrivateKey.Generate();
        byte[] ssX = new byte[32];
        byte[] ssM = new byte[32];
        try
        {
            if (!ek.TryDeriveSharedSecret(X25519PublicKey.FromBytes(pkX), ssX))
            {
                return false;
            }

            if (!mk.TryEncapsulate(ct[..1088], ssM))
            {
                return false;
            }

            ek.PublicKey.Export(ct.Slice(1088, 32));
            Combine(ssM, ssX, ct.Slice(1088, 32), pkX, ss);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ssX);
            CryptographicOperations.ZeroMemory(ssM);
        }
    }

    /// <summary>§5.5 Decapsulate. False for a wrong-sized ciphertext or when the X25519 shared secret is all zeros (a low-order point).</summary>
    public static bool TryDecapsulate(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> ct, Span<byte> ss)
    {
        if (ct.Length != CiphertextSize)
        {
            return false;
        }

        Expand(sk, out MlKemDecapsulationKey m, out byte[] skX, out byte[] pkX);
        try
        {
            using (m)
            {
                return TryDecapsulateExpanded(m, skX, pkX, ct, ss);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(skX);
        }
    }

    /// <summary>§5.5 with the key already expanded: ML-KEM decapsulation (implicit rejection), X25519, then the combiner.</summary>
    internal static bool TryDecapsulateExpanded(MlKemDecapsulationKey m, ReadOnlySpan<byte> skX, ReadOnlySpan<byte> pkX, ReadOnlySpan<byte> ct, Span<byte> ss)
    {
        byte[] ssM = new byte[32];
        byte[] ssX = new byte[32];
        try
        {
            if (!m.TryDecapsulate(ct[..1088], ssM))
            {
                return false;
            }

            if (!X25519.TryDeriveSharedSecret(skX, ct[1088..], ssX))
            {
                return false;
            }

            Combine(ssM, ssX, ct[1088..], pkX, ss);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ssM);
            CryptographicOperations.ZeroMemory(ssX);
        }
    }
}

/// <summary>
/// HPKE (RFC 9180) base mode with the one suite age's post-quantum recipient uses: KEM MLKEM768-X25519 (0x647a), HKDF-SHA256 (0x0001),
/// ChaCha20-Poly1305 (0x0003), single message, sequence number zero.
/// </summary>
internal static class AgeHpke
{
    // RFC 9180 §4: suite_id = "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2).
    private static readonly byte[] SuiteId = [(byte)'H', (byte)'P', (byte)'K', (byte)'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03];

    private static byte[] LabeledExtract(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> ikm)
    {
        byte[] labeled = [.. "HPKE-v1"u8, .. SuiteId, .. label, .. ikm];
        byte[] prk = new byte[32];
        HKDF.Extract(HashAlgorithmName.SHA256, labeled, salt, prk);
        return prk;
    }

    private static byte[] LabeledExpand(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> label, ReadOnlySpan<byte> info, int length)
    {
        byte[] labeledInfo = [(byte)(length >> 8), (byte)length, .. "HPKE-v1"u8, .. SuiteId, .. label, .. info];
        byte[] okm = new byte[length];
        HKDF.Expand(HashAlgorithmName.SHA256, prk, okm, labeledInfo);
        return okm;
    }

    /// <summary>RFC 9180 §5.1 KeySchedule for mode_base (no PSK): returns the AEAD key and base nonce.</summary>
    private static void KeySchedule(ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> info, out byte[] key, out byte[] baseNonce)
    {
        byte[] pskIdHash = LabeledExtract([], "psk_id_hash"u8, []);
        byte[] infoHash = LabeledExtract([], "info_hash"u8, info);
        byte[] context = [0x00, .. pskIdHash, .. infoHash];
        byte[] secret = LabeledExtract(sharedSecret, "secret"u8, []);
        key = LabeledExpand(secret, "key"u8, context, 32);
        baseNonce = LabeledExpand(secret, "base_nonce"u8, context, 12);
        CryptographicOperations.ZeroMemory(secret);
    }

    /// <summary>SealBase with empty aad: returns the encapsulated key and the ciphertext (message plus tag).</summary>
    public static bool TrySeal(ReadOnlySpan<byte> recipientPublicKey, ReadOnlySpan<byte> info, ReadOnlySpan<byte> message, out byte[] enc, out byte[] ciphertext)
    {
        enc = new byte[XWing.CiphertextSize];
        ciphertext = [];
        byte[] ss = new byte[32];
        if (!XWing.TryEncapsulate(recipientPublicKey, enc, ss))
        {
            return false;
        }

        KeySchedule(ss, info, out byte[] key, out byte[] nonce);
        ciphertext = new byte[message.Length + 16];
        PlatformAead.ChaCha20Poly1305Encrypt(key, nonce, message, ciphertext.AsSpan(0, message.Length), ciphertext.AsSpan(message.Length), default);
        CryptographicOperations.ZeroMemory(ss);
        CryptographicOperations.ZeroMemory(key);
        return true;
    }

    /// <summary>OpenBase with empty aad. Null when the encapsulation is invalid or authentication fails.</summary>
    public static byte[]? Open(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> info, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> ciphertext, out bool lowOrder)
    {
        lowOrder = false;
        byte[] ss = new byte[32];
        if (!XWing.TryDecapsulate(secretKey, enc, ss))
        {
            lowOrder = true;
            return null;
        }

        KeySchedule(ss, info, out byte[] key, out byte[] nonce);
        CryptographicOperations.ZeroMemory(ss);
        int n = ciphertext.Length - 16;
        byte[] pt = new byte[n];
        bool ok = PlatformAead.ChaCha20Poly1305TryDecrypt(key, nonce, ciphertext[..n], ciphertext[n..], pt, default);
        CryptographicOperations.ZeroMemory(key);
        return ok ? pt : null;
    }
}

/// <summary>
/// The post-quantum hybrid recipient (<c>age1pq1…</c>): ML-KEM-768 with X25519 as HPKE KEM MLKEM768-X25519, as C2SP age specifies.
/// Files made for it are read by age releases that implement that recipient type.
/// </summary>
public sealed class AgeHybridRecipient : AgeRecipient
{
    /// <summary>The size of the recipient's public key in bytes: an ML-KEM-768 encapsulation key and an X25519 key.</summary>
    public const int PublicKeySize = XWing.EncapsulationKeySize;

    private readonly byte[] _public;

    /// <summary>Creates a recipient from a 1216-byte public key.</summary>
    /// <exception cref="ArgumentException">The key has the wrong size or its ML-KEM part fails the encapsulation key check.</exception>
    public AgeHybridRecipient(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySize || !MlKemFips203.CheckEncapsulationKey(MlKemSet.MlKem768, publicKey[..1184]))
        {
            throw new ArgumentException("Not a valid MLKEM768-X25519 public key.", nameof(publicKey));
        }

        _public = publicKey.ToArray();
    }

    /// <summary>The public key.</summary>
    public ReadOnlyMemory<byte> PublicKey => _public;

    /// <inheritdoc/>
    public override bool IsQuantumVulnerable => false;

    /// <inheritdoc/>
    public override IReadOnlyList<AgeStanza> Wrap(ReadOnlySpan<byte> fileKey)
    {
        if (!AgeHpke.TrySeal(_public, "age-encryption.org/mlkem768x25519"u8, fileKey, out byte[] enc, out byte[] body))
        {
            throw new AgeException(AgeError.KeyMalformed, "the recipient's public key cannot be used for encapsulation");
        }

        return [new AgeStanza(["mlkem768x25519", AgeBase64.Encode(enc)], body)];
    }

    /// <summary>The Bech32 form, <c>age1pq1…</c>.</summary>
    public override string ToString() => AgeBech32.Encode("age1pq", _public);
}

/// <summary>The identity for <see cref="AgeHybridRecipient"/> (<c>AGE-SECRET-KEY-PQ-1…</c>): a 32-byte X-Wing decapsulation key.</summary>
public sealed class AgeHybridIdentity : AgeIdentity
{
    private readonly PinnedSecret _secret;

    /// <summary>Creates an identity from its 32-byte secret.</summary>
    public AgeHybridIdentity(ReadOnlySpan<byte> secret)
    {
        if (secret.Length != XWing.DecapsulationKeySize)
        {
            throw new ArgumentException("A hybrid identity is 32 bytes.", nameof(secret));
        }

        _secret = new PinnedSecret(secret);
    }

    /// <summary>Generates a new identity from the system's random source.</summary>
    public static AgeHybridIdentity Generate()
    {
        byte[] s = RandomNumberGenerator.GetBytes(32);
        try
        {
            return new AgeHybridIdentity(s);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(s);
        }
    }

    /// <summary>The matching recipient.</summary>
    public AgeHybridRecipient Recipient => new(XWing.EncapsulationKey(_secret.ReadOnlySpan));

    /// <inheritdoc/>
    public override byte[]? Unwrap(IReadOnlyList<AgeStanza> stanzas)
    {
        foreach (AgeStanza s in stanzas)
        {
            if (s.Type != "mlkem768x25519")
            {
                continue;
            }

            // C2SP age: two arguments, a canonical 1120-byte encapsulated key, and a 32-byte body.
            if (s.Arguments.Count != 2 || !AgeBase64.TryDecode(s.Arguments[1], out byte[] enc) || enc.Length != XWing.CiphertextSize)
            {
                throw new AgeException(AgeError.HeaderMalformed, "a mlkem768x25519 stanza is malformed");
            }

            if (s.Body.Length != 32)
            {
                throw new AgeException(AgeError.HeaderMalformed, "a mlkem768x25519 stanza body is not 32 bytes");
            }

            byte[]? fileKey = AgeHpke.Open(_secret.ReadOnlySpan, "age-encryption.org/mlkem768x25519"u8, enc, s.Body.Span, out bool lowOrder);
            if (lowOrder)
            {
                throw new AgeException(AgeError.HeaderMalformed, "the X25519 part of the encapsulated key is a low-order point");
            }

            if (fileKey is not null)
            {
                return fileKey;
            }
        }

        return null;
    }

    /// <summary>The Bech32 form, <c>AGE-SECRET-KEY-PQ-1…</c>.</summary>
    public override string ToString() => AgeBech32.Encode("AGE-SECRET-KEY-PQ-", _secret.ReadOnlySpan).ToUpperInvariant();

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _secret.Dispose();
        }

        base.Dispose(disposing);
    }
}
