using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.Keys;

/// <summary>
/// Wraps private keys that live in memory or in the operating system behind the key interfaces. BCL keys stay inside their BCL handles: nothing here
/// exports key material. The library's own Ed25519, Ed448, X25519 and X448 keys sit in pinned buffers that are zeroed on dispose. A garbage-collected
/// runtime cannot promise that no other copy of a secret was ever made; this narrows the exposure and does not close it.
/// </summary>
/// <remarks>
/// <para>Ownership: every factory takes <c>ownsKey</c>. When true, disposing the returned key disposes the wrapped key; when false (the default for
/// keys the caller made) the caller still owns it and must keep it alive while the wrapper is in use. Keys obtained from the operating system are always owned.</para>
/// </remarks>
public static class PrivateKey
{
    /// <summary>Wraps an RSA private key: PKCS #1 v1.5 and PSS signatures (SHA-1, SHA-256, SHA-384, SHA-512), PKCS #1 v1.5 and OAEP decryption.</summary>
    /// <remarks>
    /// The key counts as held elsewhere (operating system, token or provider), whatever it is, one from <c>RSA.Create()</c> included: the object does
    /// not say. CMS RSA PKCS #1 v1.5 decryption uses it once for each recipient info, does not export it, and leaves a small timing difference between a
    /// well-formed and a badly formed block. A key the library loads from its bytes (<see cref="Crypto.Load(ReadOnlySpan{byte}, Func{string, string?}?)"/>)
    /// or generates is in memory and avoids it (docs/cms.md).
    /// </remarks>
    public static IRsaKey FromRsa(RSA key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new RsaBackend(key, ownsKey, inMemory: false);
    }

    // For an RSA object this library built itself, from key bytes or by generating it: the private key is in this process's memory.
    internal static IRsaKey FromOwnRsa(RSA key, bool ownsKey = true) => new RsaBackend(key, ownsKey, inMemory: true);

    /// <summary>
    /// Builds an RSA private key from its integer components, big-endian magnitudes (leading zeros allowed), and wraps it. The CRT exponents
    /// d mod (p-1) and d mod (q-1) are derived without branching on the secret, so a format that stores only d, p, q and the inverse (such as
    /// GnuPG's key files) can be loaded. The integers are not validated beyond what the platform checks on import.
    /// </summary>
    /// <param name="modulus">The modulus n.</param>
    /// <param name="exponent">The public exponent e.</param>
    /// <param name="d">The private exponent.</param>
    /// <param name="p">The prime P in the platform's convention.</param>
    /// <param name="q">The prime Q.</param>
    /// <param name="inverseQ">Q^-1 mod P.</param>
    /// <returns>A key that owns its platform RSA object.</returns>
    /// <exception cref="ArgumentException">A prime is zero or even.</exception>
    /// <exception cref="CryptographicException">The components are inconsistent or longer than the modulus.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The platform has no RSA.</exception>
    public static IRsaKey FromRsaComponents(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent, ReadOnlySpan<byte> d, ReadOnlySpan<byte> p, ReadOnlySpan<byte> q, ReadOnlySpan<byte> inverseQ)
    {
        while (modulus.Length > 0 && modulus[0] == 0)
        {
            modulus = modulus[1..];
        }

        int half = (modulus.Length + 1) / 2;
        byte[] pm1 = p.ToArray();
        byte[] qm1 = q.ToArray();
        if (pm1.Length == 0 || qm1.Length == 0 || (pm1[^1] & 1) == 0 || (qm1[^1] & 1) == 0)
        {
            throw new ArgumentException("RSA primes must be odd.");
        }

        pm1[^1] &= 0xFE; // the primes are odd, so prime - 1 only clears the lowest bit
        qm1[^1] &= 0xFE;
        byte[] dp = new byte[pm1.Length];
        byte[] dq = new byte[qm1.Length];
        var prm = new RSAParameters
        {
            Modulus = modulus.ToArray(),
            Exponent = exponent.ToArray(),
            D = SecretMod.Fixed(d, modulus.Length),
            P = SecretMod.Fixed(p, half),
            Q = SecretMod.Fixed(q, half),
            InverseQ = SecretMod.Fixed(inverseQ, half),
        };
        try
        {
            SecretMod.Reduce(d, pm1, dp);
            SecretMod.Reduce(d, qm1, dq);
            prm.DP = SecretMod.Fixed(dp, half);
            prm.DQ = SecretMod.Fixed(dq, half);
            RSA rsa = Platform.CreateRsa("RSA private key");
            try
            {
                rsa.ImportParameters(prm);
            }
            catch
            {
                rsa.Dispose();
                throw;
            }

            return new RsaBackend(rsa, true, inMemory: true);
        }
        finally
        {
            foreach (byte[]? x in new[] { pm1, qm1, dp, dq, prm.D, prm.P, prm.Q, prm.InverseQ, prm.DP, prm.DQ })
            {
                if (x is not null)
                {
                    CryptographicOperations.ZeroMemory(x);
                }
            }
        }
    }

    /// <summary>Wraps an ECDSA private key (DER or P1363, SHA-1, SHA-256, SHA-384, SHA-512).</summary>
    public static ISigningKey FromECDsa(ECDsa key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new EcdsaBackend(key, ownsKey);
    }

    /// <summary>Wraps an ECDH private key: the raw shared secret is the x-coordinate (SEC 1 §3.3.1).</summary>
    public static IAgreementKey FromECDiffieHellman(ECDiffieHellman key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new EcdhBackend(key, ownsKey);
    }

    /// <summary>Wraps one of the library's ML-DSA private keys (FIPS 204). This is the default route on every platform; the key also signs a message representative (external mu) for two-phase signing.</summary>
    public static IMuSigningKey FromMlDsaPrivateKey(MlDsaPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new OwnMlDsaBackend(key, ownsKey);
    }

    /// <summary>Wraps a platform ML-DSA private key (FIPS 204): for keys the operating system, a TPM or an HSM holds, and for FIPS mode. Needs a platform with ML-DSA.</summary>
    public static ISigningKey FromMLDsa(MLDsa key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new MlDsaBackend(key, ownsKey);
    }

    /// <summary>Wraps a composite ML-DSA private key (draft-ietf-lamps-pq-composite-sigs): ML-DSA with Ed25519, Ed448, ECDSA or RSA, signed together over one message representative.</summary>
    public static ISigningKey FromCompositeMlDsa(CompositeMlDsaPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new CompositeMlDsaBackend(key, ownsKey);
    }

    /// <summary>Wraps one of the library's SLH-DSA private keys (FIPS 205). This is the default route on every platform.</summary>
    public static ISigningKey FromSlhDsa(SlhDsaPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new SlhDsaBackend(key, ownsKey);
    }

    /// <summary>
    /// Wraps an HSS/LMS private key (RFC 8554). Every signature uses up a one-time leaf, recorded in the key's state store before the signature is released
    /// (NIST SP 800-208 §8.2.2), so a signing key must never be copied or restored from a backup.
    /// </summary>
    public static ISigningKey FromHss(HssPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new HashBasedBackend<HssPrivateKey>(key, ownsKey, KnownOids.HssLmsHashSig, key.PublicKey.ToArray(), static (k, m) => k.Sign(m));
    }

    /// <summary>Wraps an XMSS private key (RFC 8391); see <see cref="FromHss(HssPrivateKey, bool)"/> for the state rule.</summary>
    public static ISigningKey FromXmss(XmssPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new HashBasedBackend<XmssPrivateKey>(key, ownsKey, KnownOids.XmssHashSig, key.PublicKey.ToArray(), static (k, m) => k.Sign(m));
    }

    /// <summary>Wraps an XMSS^MT private key (RFC 8391); see <see cref="FromHss(HssPrivateKey, bool)"/> for the state rule.</summary>
    public static ISigningKey FromXmssMt(XmssMtPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new HashBasedBackend<XmssMtPrivateKey>(key, ownsKey, KnownOids.XmssMtHashSig, key.PublicKey.ToArray(), static (k, m) => k.Sign(m));
    }

    /// <summary>Wraps a composite ML-KEM private key (ML-KEM with X25519, X448 or ECDH). Decapsulation is asked for with <see cref="DecryptionSpec.MlKem"/>.</summary>
    public static IDecryptionKey FromCompositeMlKem(CompositeMlKemPrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new CompositeMlKemBackend(key, ownsKey);
    }

    /// <summary>
    /// Wraps one of the library's ML-KEM decapsulation keys (FIPS 203). This is the default route on every platform.
    /// </summary>
    public static IDecryptionKey FromMlKemDecapsulationKey(MlKemDecapsulationKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new OwnMlKemBackend(key, ownsKey);
    }

    /// <summary>
    /// Wraps a platform ML-KEM private key for decapsulation (FIPS 203): for keys the operating system, a TPM or an HSM holds, and for FIPS mode.
    /// Needs a platform with ML-KEM.
    /// </summary>
    public static IDecryptionKey FromMLKem(MLKem key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new MlKemBackend(key, ownsKey);
    }

    /// <summary>Wraps one of the library's Ed25519 keys.</summary>
    public static ISigningKey FromEd25519(Ed25519PrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new Ed25519Backend(key, ownsKey);
    }

    /// <summary>Wraps one of the library's Ed448 keys.</summary>
    public static ISigningKey FromEd448(Ed448PrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new Ed448Backend(key, ownsKey);
    }

    /// <summary>Wraps one of the library's X25519 keys.</summary>
    public static IAgreementKey FromX25519(X25519PrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new X25519Backend(key, ownsKey);
    }

    /// <summary>Wraps one of the library's X448 keys.</summary>
    public static IAgreementKey FromX448(X448PrivateKey key, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new X448Backend(key, ownsKey);
    }

    /// <summary>
    /// The private key of a certificate the platform holds (a PFX loaded with its key, or an entry in the user's store or keychain). The key stays in the
    /// platform's handle, and the platform's own PIN or consent prompts, if any, are passed through to the user. The returned key owns its handle.
    /// </summary>
    /// <remarks>
    /// An RSA key from here counts as held elsewhere: CMS RSA PKCS #1 v1.5 decryption uses it once for each recipient info and leaves a small timing
    /// difference. A refused PIN prompt can look like a wrong key; with CBC content that gives unrelated octets about once in 256 (docs/cms.md). Loading
    /// the key's bytes with <see cref="Crypto.Load(ReadOnlySpan{byte}, Func{string, string?}?)"/> instead avoids both.
    /// </remarks>
    /// <returns>An <see cref="IRsaKey"/> for RSA, an <see cref="ISigningKey"/> for ECDSA certificates.</returns>
    /// <exception cref="ArgumentException">The certificate has no private key, or its key type is not RSA or ECDSA.</exception>
    /// <exception cref="CryptographicException">The platform refused access to the key.</exception>
    public static IKey FromCertificate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey)
        {
            throw new ArgumentException("The certificate has no private key.", nameof(certificate));
        }

        switch (Certificate.FromX509Certificate2(certificate).PublicKey.KeyAlgorithm)
        {
            case KeyAlgorithm.Rsa or KeyAlgorithm.RsaPss:
                return new RsaBackend(certificate.GetRSAPrivateKey() ?? throw NoKey(), true, inMemory: false);
            case KeyAlgorithm.EllipticCurve:
                return new EcdsaBackend(certificate.GetECDsaPrivateKey() ?? throw NoKey(), true);
            default:
                throw new ArgumentException("The certificate's key type has no operating-system backend here.", nameof(certificate));
        }
    }

    /// <summary>
    /// The signing key of a certificate the platform holds, typed so it can be assigned to <see cref="CmsSignerSpec.Key"/> or passed to a signing call without a cast.
    /// Everything <see cref="FromCertificate"/> says about the key holds here too: it stays in the platform's handle and the returned key owns it.
    /// </summary>
    /// <returns>An <see cref="IRsaKey"/> (also an <see cref="ISigningKey"/>) for RSA, an <see cref="ISigningKey"/> for ECDSA certificates.</returns>
    /// <exception cref="ArgumentException">The certificate has no private key, or its key type is not RSA or ECDSA.</exception>
    /// <exception cref="CryptographicException">The platform refused access to the key.</exception>
    public static ISigningKey SigningKeyFromCertificate(X509Certificate2 certificate) => (ISigningKey)FromCertificate(certificate);

    /// <summary>
    /// Like <see cref="TryFromStore"/>, typed as <see cref="ISigningKey"/>. Returns false when the store has no such certificate with a key.
    /// </summary>
    public static bool TrySigningKeyFromStore(Certificate certificate, out ISigningKey? key, StoreName storeName = StoreName.My, StoreLocation location = StoreLocation.CurrentUser)
    {
        bool found = TryFromStore(certificate, out IKey? any, storeName, location);
        key = (ISigningKey?)any;
        return found;
    }

    /// <summary>
    /// Finds the certificate in an operating-system store (by comparing its encoding) and returns its private key as <see cref="FromCertificate"/> does.
    /// Returns false when the store has no such certificate with a key. Reads only; never changes the store.
    /// </summary>
    public static bool TryFromStore(Certificate certificate, out IKey? key, StoreName storeName = StoreName.My, StoreLocation location = StoreLocation.CurrentUser)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        key = null;
        using var store = new X509Store(storeName, location);
        try
        {
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        }
        catch (CryptographicException)
        {
            return false; // the store does not exist
        }

        foreach (X509Certificate2 c in store.Certificates)
        {
            if (c.HasPrivateKey && c.RawDataMemory.Span.SequenceEqual(certificate.Encoded.Span))
            {
                try
                {
                    key = FromCertificate(c);
                    return true;
                }
                finally
                {
                    c.Dispose();
                }
            }

            c.Dispose();
        }

        return false;
    }

    private static CryptographicException NoKey() => new("The platform did not give out the certificate's private key.");

    private static PublicKeyInfo Ed(string oid, ReadOnlySpan<byte> pub) =>
        PublicKeyInfo.Parse(DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(oid)), DerWriter.Tlv(0x03, [0, .. pub])));

    // RFC 9881 section 4 and RFC 9935 section 4: the SPKI of an ML-DSA or ML-KEM key is the algorithm identifier with no parameters and the raw public key.
    private static PublicKeyInfo MlPublic(string name, ReadOnlySpan<byte> pub) => Ed(name switch
    {
        "ML-DSA-44" => KnownOids.MlDsa44,
        "ML-DSA-65" => KnownOids.MlDsa65,
        "ML-DSA-87" => KnownOids.MlDsa87,
        "ML-KEM-512" => KnownOids.MlKem512,
        "ML-KEM-768" => KnownOids.MlKem768,
        _ => KnownOids.MlKem1024,
    }, pub);

    // ---- FIPS mode ----
    // Under CryptoPolicy.FipsMode a post-quantum key the library holds is handed to the platform and every operation runs there; where the platform lacks
    // the algorithm, or has no such algorithm at all (the composites and the hash-based schemes), the call refuses with AlgorithmNotSupported. It never
    // runs the library's own code. Without the switch these overloads are the ones above.

    private static AlgorithmNotSupportedException FipsRefusal(string algorithm) =>
        Platform.NotSupported(algorithm, "FIPS mode sends post-quantum operations to the platform, which has no " + algorithm);

    /// <summary>As <see cref="FromMlDsaPrivateKey(MlDsaPrivateKey, bool)"/>, but under FIPS mode the key is copied into the platform's ML-DSA and signs there (the copy is owned by the result; with <paramref name="ownsKey"/> the library's key is disposed).</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on and the platform has no ML-DSA.</exception>
    public static ISigningKey FromMlDsaPrivateKey(MlDsaPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(policy);
        if (!policy.FipsMode)
        {
            return FromMlDsaPrivateKey(key, ownsKey);
        }

        MLDsa platform = PlatformPostQuantum.HandOver(key);
        if (ownsKey)
        {
            key.Dispose();
        }

        return FromMLDsa(platform, ownsKey: true);
    }

    /// <summary>As <see cref="FromSlhDsa(SlhDsaPrivateKey, bool)"/>, but under FIPS mode the key is copied into the platform's SLH-DSA and signs there.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on and the platform has no SLH-DSA.</exception>
    public static ISigningKey FromSlhDsa(SlhDsaPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(policy);
        if (!policy.FipsMode)
        {
            return FromSlhDsa(key, ownsKey);
        }

        PlatformPostQuantum.SlhDsaHandle platform = PlatformPostQuantum.HandOver(key);
        if (ownsKey)
        {
            key.Dispose();
        }

        return new PlatformSlhDsaBackend(platform);
    }

    /// <summary>As <see cref="FromMlKemDecapsulationKey(MlKemDecapsulationKey, bool)"/>, but under FIPS mode the key is copied into the platform's ML-KEM and decapsulates there.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on and the platform has no ML-KEM.</exception>
    public static IDecryptionKey FromMlKemDecapsulationKey(MlKemDecapsulationKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(policy);
        if (!policy.FipsMode)
        {
            return FromMlKemDecapsulationKey(key, ownsKey);
        }

        MLKem platform = PlatformPostQuantum.HandOver(key);
        if (ownsKey)
        {
            key.Dispose();
        }

        return FromMLKem(platform, ownsKey: true);
    }

    /// <summary>As <see cref="FromCompositeMlDsa(CompositeMlDsaPrivateKey, bool)"/>; refused under FIPS mode, because the platform has no composite ML-DSA.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on.</exception>
    public static ISigningKey FromCompositeMlDsa(CompositeMlDsaPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode ? throw FipsRefusal("composite ML-DSA") : FromCompositeMlDsa(key, ownsKey);
    }

    /// <summary>As <see cref="FromCompositeMlKem(CompositeMlKemPrivateKey, bool)"/>; refused under FIPS mode, because the platform has no composite ML-KEM.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on.</exception>
    public static IDecryptionKey FromCompositeMlKem(CompositeMlKemPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode ? throw FipsRefusal("composite ML-KEM") : FromCompositeMlKem(key, ownsKey);
    }

    /// <summary>As <see cref="FromHss(HssPrivateKey, bool)"/>; refused under FIPS mode, because the platform has no LMS/HSS.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on.</exception>
    public static ISigningKey FromHss(HssPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode ? throw FipsRefusal("LMS/HSS") : FromHss(key, ownsKey);
    }

    /// <summary>As <see cref="FromXmss(XmssPrivateKey, bool)"/>; refused under FIPS mode, because the platform has no XMSS.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on.</exception>
    public static ISigningKey FromXmss(XmssPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode ? throw FipsRefusal("XMSS") : FromXmss(key, ownsKey);
    }

    /// <summary>As <see cref="FromXmssMt(XmssMtPrivateKey, bool)"/>; refused under FIPS mode, because the platform has no XMSS^MT.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on.</exception>
    public static ISigningKey FromXmssMt(XmssMtPrivateKey key, Policy.CryptoPolicy policy, bool ownsKey = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode ? throw FipsRefusal("XMSS^MT") : FromXmssMt(key, ownsKey);
    }

    /// <summary>Generates an ML-DSA key: the library's own, or under FIPS mode the platform's. The caller disposes the key.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on and the platform has no ML-DSA.</exception>
    public static ISigningKey GenerateMlDsa(MlDsaParameterSet set, Policy.CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode
            ? FromMLDsa(PlatformPostQuantum.GenerateMlDsa(set), ownsKey: true)
            : FromMlDsaPrivateKey(MlDsaPrivateKey.Generate(set), ownsKey: true);
    }

    /// <summary>Generates an SLH-DSA key: the library's own, or under FIPS mode the platform's. The caller disposes the key.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on and the platform has no SLH-DSA.</exception>
    public static ISigningKey GenerateSlhDsa(SlhDsaVariant set, Policy.CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode
            ? new PlatformSlhDsaBackend(PlatformPostQuantum.GenerateSlhDsa(set))
            : FromSlhDsa(SlhDsaPrivateKey.Generate(set), ownsKey: true);
    }

    /// <summary>Generates an ML-KEM key: the library's own, or under FIPS mode the platform's. The caller disposes the key.</summary>
    /// <exception cref="AlgorithmNotSupportedException">FIPS mode is on and the platform has no ML-KEM.</exception>
    public static IDecryptionKey GenerateMlKem(MlKemSet set, Policy.CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.FipsMode
            ? FromMLKem(PlatformPostQuantum.GenerateMlKem(set), ownsKey: true)
            : FromMlKemDecapsulationKey(MlKemDecapsulationKey.Generate(set), ownsKey: true);
    }

    private abstract class Backend<T> : IKey
        where T : class
    {
        private readonly bool _owns;
        private int _disposed;

        protected Backend(T key, bool owns, PublicKeyInfo pub, KeyCapabilities caps)
        {
            Key = key;
            _owns = owns;
            PublicKey = pub;
            Capabilities = caps;
        }

        protected T Key { get; }

        public PublicKeyInfo PublicKey { get; }

        public KeyCapabilities Capabilities { get; }

        protected void Live() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0 && _owns && Key is IDisposable d)
            {
                d.Dispose();
            }
        }
    }

    private static NotSupportedException NotThis(SignatureSpec spec, string key) => new($"A {key} key cannot sign with {spec}.");

    private static bool Sha(HashAlgorithmName h) => h == HashAlgorithmName.SHA1 || h == HashAlgorithmName.SHA256 || h == HashAlgorithmName.SHA384 || h == HashAlgorithmName.SHA512;

    private sealed class RsaBackend : Backend<RSA>, IRsaKey, ILocalRsaKey
    {
        public RsaBackend(RSA key, bool owns, bool inMemory)
            : base(key, owns, PublicKeyInfo.FromAsymmetricAlgorithm(key), KeyCapabilities.Sign | KeyCapabilities.Decrypt)
        {
            InMemory = inMemory;
        }

        public bool InMemory { get; }

        public SignatureSpec DefaultSpec => SignatureSpec.DefaultFor(PublicKey);

        public bool Supports(SignatureSpec spec) =>
            spec.Kind is SignatureKind.RsaPkcs1 or SignatureKind.RsaPss && Sha(spec.Hash)
            && (PublicKey.KeyAlgorithm != KeyAlgorithm.RsaPss || spec.Kind == SignatureKind.RsaPss);

        public bool Supports(DecryptionSpec spec) =>
            spec.Kind == DecryptionKind.RsaPkcs1 || (spec.Kind == DecryptionKind.RsaOaep && Sha(spec.Hash));

        private static RSASignaturePadding Pad(SignatureSpec s) => s.Kind == SignatureKind.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            return Supports(spec) ? Key.SignData(data, spec.Hash, Pad(spec)) : throw NotThis(spec, "RSA");
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "RSA");
            }

            return digest.Length == SignatureSpec.DigestSize(spec.Hash) ? Key.SignHash(digest.ToArray(), spec.Hash, Pad(spec)) : throw new ArgumentException("The digest length does not match the hash.", nameof(digest));
        }

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw new NotSupportedException($"An RSA key cannot decrypt with {spec}.");
            }

            try
            {
                return Key.Decrypt(ciphertext, spec.Kind == DecryptionKind.RsaPkcs1 ? RSAEncryptionPadding.Pkcs1 : RSAEncryptionPadding.CreateOaep(spec.Hash));
            }
            catch (CryptographicException e) when (!CmsDecryptionKey.IsUserCancelled(e))
            {
                // IDecryptionKey: a failed decryption is a CryptographicException that does not say why (RFC 8017 §7.2.2).
                throw new CryptographicException("The ciphertext could not be decrypted.");
            }
        }

        public byte[]? DecryptPkcs1Uniformly(ReadOnlySpan<byte> ciphertext)
        {
            Live();
            // Both blocks are made first, whichever is used.
            byte[] opens = Key.Encrypt(RandomNumberGenerator.GetBytes(32), RSAEncryptionPadding.Pkcs1);
            byte[] fails = RandomNumberGenerator.GetBytes(opens.Length);
            fails[0] = 0;
            byte[]? plain = TryDecryptPkcs1(ciphertext);
            byte[]? other = TryDecryptPkcs1(plain is null ? opens : fails);
            // Those two are one success and one failure in an order that follows the block. A failure and a success in a fixed order come after them,
            // so that what runs next does not start from a state that order left behind.
            byte[]? refused = TryDecryptPkcs1(fails);
            byte[]? control = TryDecryptPkcs1(opens);
            // A key that cannot open a block made for it a moment ago is not usable (access refused, provider gone): that says nothing about the ciphertext.
            if (plain is null && (other is null || control is null))
            {
                throw new KeyUnavailableException();
            }

            CryptographicOperations.ZeroMemory(other);
            CryptographicOperations.ZeroMemory(refused);
            CryptographicOperations.ZeroMemory(control);
            return plain;
        }

        private byte[]? TryDecryptPkcs1(ReadOnlySpan<byte> ciphertext)
        {
            try
            {
                return Key.Decrypt(ciphertext, RSAEncryptionPadding.Pkcs1);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        public bool TryGetStandInSecret(out byte[] secret)
        {
            secret = [];
            Live();
            try
            {
                RSAParameters p = Key.ExportParameters(includePrivateParameters: true);
                secret = SHA256.HashData(p.D!);
                foreach (byte[]? part in new[] { p.D, p.P, p.Q, p.DP, p.DQ, p.InverseQ })
                {
                    CryptographicOperations.ZeroMemory(part);
                }

                return true;
            }
            catch (Exception e) when (e is CryptographicException or NotSupportedException)
            {
                return false;
            }
        }
    }

    private sealed class EcdsaBackend : Backend<ECDsa>, ISigningKey
    {
        public EcdsaBackend(ECDsa key, bool owns)
            : base(key, owns, PublicKeyInfo.FromAsymmetricAlgorithm(key), KeyCapabilities.Sign)
        {
        }

        public SignatureSpec DefaultSpec => SignatureSpec.DefaultFor(PublicKey);

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.Ecdsa && Sha(spec.Hash);

        private static DSASignatureFormat Fmt(SignatureSpec s) => s.Format == EcdsaSignatureFormat.Der ? DSASignatureFormat.Rfc3279DerSequence : DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            return Supports(spec) ? Key.SignData(data, spec.Hash, Fmt(spec)) : throw NotThis(spec, "ECDSA");
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec)
        {
            Live();
            return Supports(spec) ? Key.SignHash(digest, Fmt(spec)) : throw NotThis(spec, "ECDSA");
        }
    }

    private sealed class EcdhBackend : Backend<ECDiffieHellman>, IAgreementKey
    {
        public EcdhBackend(ECDiffieHellman key, bool owns)
            : base(key, owns, PublicKeyInfo.FromAsymmetricAlgorithm(key), KeyCapabilities.Agree)
        {
        }

        public byte[] Agree(PublicKeyInfo peer)
        {
            Live();
            ArgumentNullException.ThrowIfNull(peer);
            if (peer.KeyAlgorithm != KeyAlgorithm.EllipticCurve || peer.CurveOid != PublicKey.CurveOid)
            {
                throw new ArgumentException("The peer's key is not an EC key on the same curve.", nameof(peer));
            }

            try
            {
                using ECDiffieHellman other = Platform.CreateEcdh("ECDH key agreement");
                other.ImportSubjectPublicKeyInfo(peer.Encoded.Span, out _);
                using ECDiffieHellmanPublicKey pub = other.PublicKey;
                return Key.DeriveRawSecretAgreement(pub);
            }
            catch (PlatformNotSupportedException e)
            {
                throw Internal.Platform.CurveNotSupported("ECDH key agreement", e);
            }
        }
    }

    private sealed class OwnMlDsaBackend : Backend<MlDsaPrivateKey>, IMuSigningKey
    {
        public OwnMlDsaBackend(MlDsaPrivateKey key, bool owns)
            : base(key, owns, Ed(Pkcs.PrivateKeyInfo.MlDsaOid(key.Parameters), key.PublicKey.ToArray()), KeyCapabilities.Sign)
        {
        }

        public SignatureSpec DefaultSpec => SignatureSpec.MlDsa();

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.MlDsa;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "ML-DSA");
            }

            // FIPS 204 Algorithm 2: the hedged variant draws 32 fresh random bytes for every signature.
            var sig = new byte[MlDsaScheme.GetSignatureSize(Key.Parameters)];
            Span<byte> rnd = stackalloc byte[MlDsaScheme.RandomnessSize]; // fixed size, 32 bytes
            RandomNumberGenerator.Fill(rnd);
            bool signed = Key.TrySign(data, spec.Context, rnd, sig, out int written);
            CryptographicOperations.ZeroMemory(rnd);
            if (!signed || written != sig.Length)
            {
                throw new CryptographicException("ML-DSA signing failed.");
            }

            return sig;
        }

        public byte[] SignMu(ReadOnlySpan<byte> mu, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "ML-DSA");
            }

            // FIPS 204 Algorithm 7 with an externally computed mu (the message representative): the signer never sees the message.
            var sig = new byte[MlDsaScheme.GetSignatureSize(Key.Parameters)];
            Span<byte> rnd = stackalloc byte[MlDsaScheme.RandomnessSize]; // fixed size, 32 bytes
            RandomNumberGenerator.Fill(rnd);
            bool signed = Key.TrySignMu(mu, rnd, sig, out int written);
            CryptographicOperations.ZeroMemory(rnd);
            if (!signed || written != sig.Length)
            {
                throw new CryptographicException("ML-DSA signing failed.");
            }

            return sig;
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("ML-DSA signs the message, not a digest.");
    }

    private sealed class MlDsaBackend : Backend<MLDsa>, ISigningKey
    {
        public MlDsaBackend(MLDsa key, bool owns)
            : base(key, owns, MlPublic(key.Algorithm.Name, key.ExportMLDsaPublicKey()), KeyCapabilities.Sign)
        {
        }

        public SignatureSpec DefaultSpec => SignatureSpec.MlDsa();

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.MlDsa;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "ML-DSA");
            }

            var sig = new byte[Key.Algorithm.SignatureSizeInBytes];
            Key.SignData(data, sig, spec.Context);
            return sig;
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("ML-DSA signs the message, not a digest.");
    }

    private delegate byte[] HashSign<T>(T key, ReadOnlySpan<byte> message);

    private sealed class HashBasedBackend<T> : Backend<T>, ISigningKey
        where T : class, IDisposable
    {
        private readonly HashSign<T> _sign;

        public HashBasedBackend(T key, bool owns, string oid, byte[] publicKey, HashSign<T> sign)
            : base(key, owns, Ed(oid, publicKey), KeyCapabilities.Sign)
        {
            _sign = sign;
        }

        public SignatureSpec DefaultSpec => SignatureSpec.HashBased();

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.HashBased;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "hash-based signature");
            }

            // The key reserves the leaf in its state store before it returns a signature; a store that cannot reserve one throws and nothing is released.
            return _sign(Key, data);
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("Hash-based signatures sign the message, not a digest.");
    }

    private sealed class CompositeMlDsaBackend : Backend<CompositeMlDsaPrivateKey>, ISigningKey
    {
        public CompositeMlDsaBackend(CompositeMlDsaPrivateKey key, bool owns)
            : base(key, owns, Ed(CompositeMlDsa.GetOid(key.Set), key.PublicKey.ToArray()), KeyCapabilities.Sign)
        {
        }

        public SignatureSpec DefaultSpec => SignatureSpec.CompositeMlDsa();

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.CompositeMlDsa;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "composite ML-DSA");
            }

            return Key.Sign(data, spec.Context);
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("Composite ML-DSA signs the message, not a digest.");
    }

    private sealed class SlhDsaBackend : Backend<SlhDsaPrivateKey>, ISigningKey
    {
        public SlhDsaBackend(SlhDsaPrivateKey key, bool owns)
            : base(key, owns, Ed(PostQuantum.SlhDsaOid(key.ParameterSet), key.PublicKey.ToArray()), KeyCapabilities.Sign)
        {
        }

        public SignatureSpec DefaultSpec => SignatureSpec.SlhDsa();

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.SlhDsa;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "SLH-DSA");
            }

            // FIPS 205 §10.2.1: the hedged variant draws fresh randomness for every signature.
            var sig = new byte[SlhDsaScheme.GetSignatureSize(Key.ParameterSet)];
            if (!Key.TrySign(data, sig, out int written, spec.Context) || written != sig.Length)
            {
                throw new CryptographicException("SLH-DSA signing failed.");
            }

            return sig;
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("SLH-DSA signs the message, not a digest.");
    }

    private sealed class PlatformSlhDsaBackend : Backend<PlatformPostQuantum.SlhDsaHandle>, ISigningKey
    {
        public PlatformSlhDsaBackend(PlatformPostQuantum.SlhDsaHandle key)
            : base(key, true, Ed(PostQuantum.SlhDsaOid(key.Variant), key.PublicKey), KeyCapabilities.Sign)
        {
        }

        public SignatureSpec DefaultSpec => SignatureSpec.SlhDsa();

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.SlhDsa;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "SLH-DSA");
            }

            return Key.Sign(data, spec.Context);
        }

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("SLH-DSA signs the message, not a digest.");
    }

    private sealed class CompositeMlKemBackend : Backend<CompositeMlKemPrivateKey>, IDecryptionKey
    {
        public CompositeMlKemBackend(CompositeMlKemPrivateKey key, bool owns)
            : base(key, owns, Ed(CompositeMlKem.GetOid(key.Set), key.PublicKey.ToArray()), KeyCapabilities.Decrypt)
        {
        }

        public bool Supports(DecryptionSpec spec) => spec.Kind == DecryptionKind.MlKem;

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw new NotSupportedException($"A composite ML-KEM key cannot decrypt with {spec}.");
            }

            return Key.Decapsulate(ciphertext);
        }
    }

    private sealed class OwnMlKemBackend : Backend<MlKemDecapsulationKey>, IDecryptionKey
    {
        public OwnMlKemBackend(MlKemDecapsulationKey key, bool owns)
            : base(key, owns, MlPublic(MlKemName(key.Set), key.EncapsulationKey.ToArray()), KeyCapabilities.Decrypt)
        {
        }

        private static string MlKemName(MlKemSet set) => set switch { MlKemSet.MlKem512 => "ML-KEM-512", MlKemSet.MlKem768 => "ML-KEM-768", _ => "ML-KEM-1024" };

        public bool Supports(DecryptionSpec spec) => spec.Kind == DecryptionKind.MlKem;

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw new NotSupportedException($"An ML-KEM key cannot decrypt with {spec}.");
            }

            // FIPS 203 §6.3: decapsulation never fails on a well-sized ciphertext (implicit rejection); a wrong size is the caller's error.
            var secret = new byte[MlKemFips203.SharedSecretSize];
            if (!Key.TryDecapsulate(ciphertext, secret))
            {
                CryptographicOperations.ZeroMemory(secret);
                throw new CryptographicException("The ML-KEM ciphertext has the wrong length for this key.");
            }

            return secret;
        }
    }

    private sealed class MlKemBackend : Backend<MLKem>, IDecryptionKey
    {
        public MlKemBackend(MLKem key, bool owns)
            : base(key, owns, MlPublic(key.Algorithm.Name, key.ExportEncapsulationKey()), KeyCapabilities.Decrypt)
        {
        }

        public bool Supports(DecryptionSpec spec) => spec.Kind == DecryptionKind.MlKem;

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw new NotSupportedException($"An ML-KEM key cannot decrypt with {spec}.");
            }

            var secret = new byte[Key.Algorithm.SharedSecretSizeInBytes];
            Key.Decapsulate(ciphertext, secret);
            return secret;
        }
    }

    private abstract class EdBackend<T> : Backend<T>, ISigningKey
        where T : class
    {
        private readonly SignatureKind _kind;

        protected EdBackend(T key, bool owns, PublicKeyInfo pub, SignatureKind kind)
            : base(key, owns, pub, KeyCapabilities.Sign)
        {
            _kind = kind;
        }

        public SignatureSpec DefaultSpec => _kind == SignatureKind.Ed25519 ? SignatureSpec.Ed25519() : SignatureSpec.Ed448();

        public bool Supports(SignatureSpec spec) => spec.Kind == _kind;

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => throw new NotSupportedException("EdDSA signs the message, not a digest.");

        public abstract byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec);
    }

    private sealed class Ed25519Backend : EdBackend<Ed25519PrivateKey>
    {
        public Ed25519Backend(Ed25519PrivateKey key, bool owns)
            : base(key, owns, Ed(KnownOids.Ed25519, key.PublicKey.ToArray()), SignatureKind.Ed25519)
        {
        }

        public override byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "Ed25519");
            }

            var sig = new byte[Ed25519.SignatureSize];
            return Key.TrySign(data, sig, out _) ? sig : throw new CryptographicException("Ed25519 signing failed.");
        }
    }

    private sealed class Ed448Backend : EdBackend<Ed448PrivateKey>
    {
        public Ed448Backend(Ed448PrivateKey key, bool owns)
            : base(key, owns, Ed(KnownOids.Ed448, key.PublicKey.ToArray()), SignatureKind.Ed448)
        {
        }

        public override byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec)
        {
            Live();
            if (!Supports(spec))
            {
                throw NotThis(spec, "Ed448");
            }

            var sig = new byte[Ed448.SignatureSize];
            return Key.TrySign(data, spec.Context, sig, out _) ? sig : throw new CryptographicException("Ed448 signing failed.");
        }
    }

    private sealed class X25519Backend : Backend<X25519PrivateKey>, IAgreementKey
    {
        public X25519Backend(X25519PrivateKey key, bool owns)
            : base(key, owns, Ed(KnownOids.X25519, key.PublicKey.ToArray()), KeyCapabilities.Agree)
        {
        }

        public byte[] Agree(PublicKeyInfo peer)
        {
            Live();
            ArgumentNullException.ThrowIfNull(peer);
            if (peer.KeyAlgorithm != KeyAlgorithm.X25519 || peer.KeyBits.Length != X25519.KeySize)
            {
                throw new ArgumentException("The peer's key is not an X25519 key.", nameof(peer));
            }

            var secret = new byte[X25519.KeySize];
            return Key.TryDeriveSharedSecret(X25519PublicKey.FromBytes(peer.KeyBits.Span), secret) ? secret : throw new CryptographicException("The X25519 shared secret is all zero (RFC 7748 §6.1).");
        }
    }

    private sealed class X448Backend : Backend<X448PrivateKey>, IAgreementKey
    {
        public X448Backend(X448PrivateKey key, bool owns)
            : base(key, owns, Ed(KnownOids.X448, key.PublicKey.ToArray()), KeyCapabilities.Agree)
        {
        }

        public byte[] Agree(PublicKeyInfo peer)
        {
            Live();
            ArgumentNullException.ThrowIfNull(peer);
            if (peer.KeyAlgorithm != KeyAlgorithm.X448 || peer.KeyBits.Length != X448.KeySize)
            {
                throw new ArgumentException("The peer's key is not an X448 key.", nameof(peer));
            }

            var secret = new byte[X448.KeySize];
            return Key.TryDeriveSharedSecret(X448PublicKey.FromBytes(peer.KeyBits.Span), secret) ? secret : throw new CryptographicException("The X448 shared secret is all zero (RFC 7748 §6.1).");
        }
    }
}

/// <summary>The platform holds the key but will not or cannot use it.</summary>
internal sealed class KeyUnavailableException : CryptographicException
{
    public KeyUnavailableException()
        : base("The RSA key could not be used for decryption.")
    {
    }
}

/// <summary>A platform RSA key, which offers what PKCS #1 v1.5 handling needs beyond <see cref="IDecryptionKey"/> when it is in memory.</summary>
internal interface ILocalRsaKey
{
    /// <summary>True when the library built the key itself. Only then may the two members below be used: they use the key more than once, or export it.</summary>
    bool InMemory { get; }

    /// <summary>RSA PKCS #1 v1.5 decryption costing two successful and two failed private-key operations either way; null when the padding is wrong.</summary>
    byte[]? DecryptPkcs1Uniformly(ReadOnlySpan<byte> ciphertext);

    /// <summary>A secret derived from the private key; false when the key cannot be exported.</summary>
    bool TryGetStandInSecret(out byte[] secret);
}
