using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>
/// Names for the object identifiers the inventory meets in certificates, CMS messages and PKCS containers, and the helpers that turn them
/// into classified <see cref="AlgorithmUse"/> entries. Static tables only; unknown identifiers are reported by their dotted form.
/// </summary>
public static class AlgorithmCatalog
{
    private static readonly Dictionary<string, (string Key, string? Hash)> s_signatures = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.2"] = ("RSA", "MD2"),
        [KnownOids.Md5WithRsa] = ("RSA", "MD5"),
        [KnownOids.Sha1WithRsa] = ("RSA", "SHA-1"),
        [KnownOids.Sha224WithRsa] = ("RSA", "SHA-224"),
        [KnownOids.Sha256WithRsa] = ("RSA", "SHA-256"),
        [KnownOids.Sha384WithRsa] = ("RSA", "SHA-384"),
        [KnownOids.Sha512WithRsa] = ("RSA", "SHA-512"),
        [KnownOids.RsaSha3256] = ("RSA", "SHA3-256"),
        [KnownOids.RsaSha3384] = ("RSA", "SHA3-384"),
        [KnownOids.RsaSha3512] = ("RSA", "SHA3-512"),
        [KnownOids.EcdsaSha1] = ("ECDSA", "SHA-1"),
        [KnownOids.EcdsaSha224] = ("ECDSA", "SHA-224"),
        [KnownOids.EcdsaSha256] = ("ECDSA", "SHA-256"),
        [KnownOids.EcdsaSha384] = ("ECDSA", "SHA-384"),
        [KnownOids.EcdsaSha512] = ("ECDSA", "SHA-512"),
        [KnownOids.EcdsaSha3256] = ("ECDSA", "SHA3-256"),
        [KnownOids.EcdsaSha3384] = ("ECDSA", "SHA3-384"),
        [KnownOids.EcdsaSha3512] = ("ECDSA", "SHA3-512"),
        ["1.2.840.10040.4.3"] = ("DSA", "SHA-1"),
        ["2.16.840.1.101.3.4.3.1"] = ("DSA", "SHA-224"),
        ["2.16.840.1.101.3.4.3.2"] = ("DSA", "SHA-256"),
        [KnownOids.Ed25519] = ("Ed25519", null),
        [KnownOids.Ed448] = ("Ed448", null),
        [KnownOids.MlDsa44] = ("ML-DSA-44", null),
        [KnownOids.MlDsa65] = ("ML-DSA-65", null),
        [KnownOids.MlDsa87] = ("ML-DSA-87", null),
        ["1.2.840.113549.1.9.16.3.17"] = ("HSS-LMS", null),
        ["1.3.6.1.5.5.7.6.34"] = ("XMSS", null),
        ["1.3.6.1.5.5.7.6.35"] = ("XMSSMT", null),
    };

    private static readonly Dictionary<string, string> s_hashes = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.2.2"] = "MD2",
        ["1.2.840.113549.2.5"] = "MD5",
        [KnownOids.Sha1] = "SHA-1",
        [KnownOids.Sha224] = "SHA-224",
        [KnownOids.Sha256] = "SHA-256",
        [KnownOids.Sha384] = "SHA-384",
        [KnownOids.Sha512] = "SHA-512",
        [KnownOids.Sha3256] = "SHA3-256",
        [KnownOids.Sha3384] = "SHA3-384",
        [KnownOids.Sha3512] = "SHA3-512",
        ["2.16.840.1.101.3.4.2.11"] = "SHAKE128",
        ["2.16.840.1.101.3.4.2.12"] = "SHAKE256",
    };

    private static readonly Dictionary<string, string> s_ciphers = new(StringComparer.Ordinal)
    {
        ["2.16.840.1.101.3.4.1.2"] = "AES-128-CBC",
        ["2.16.840.1.101.3.4.1.22"] = "AES-192-CBC",
        ["2.16.840.1.101.3.4.1.42"] = "AES-256-CBC",
        ["2.16.840.1.101.3.4.1.6"] = "AES-128-GCM",
        ["2.16.840.1.101.3.4.1.26"] = "AES-192-GCM",
        ["2.16.840.1.101.3.4.1.46"] = "AES-256-GCM",
        ["2.16.840.1.101.3.4.1.7"] = "AES-128-CCM",
        ["2.16.840.1.101.3.4.1.27"] = "AES-192-CCM",
        ["2.16.840.1.101.3.4.1.47"] = "AES-256-CCM",
        ["2.16.840.1.101.3.4.1.5"] = "AES-128-WRAP",
        ["2.16.840.1.101.3.4.1.25"] = "AES-192-WRAP",
        ["2.16.840.1.101.3.4.1.45"] = "AES-256-WRAP",
        ["2.16.840.1.101.3.4.1.8"] = "AES-128-WRAP-PAD",
        ["2.16.840.1.101.3.4.1.28"] = "AES-192-WRAP-PAD",
        ["2.16.840.1.101.3.4.1.48"] = "AES-256-WRAP-PAD",
        ["1.2.840.113549.1.9.16.3.18"] = "ChaCha20-Poly1305",
        ["1.2.840.113549.3.7"] = "3DES-CBC",
        ["1.3.14.3.2.7"] = "DES-CBC",
        ["1.2.840.113549.3.2"] = "RC2-CBC",
        ["1.2.840.113549.3.4"] = "RC4",
        ["1.2.840.113533.7.66.10"] = "CAST5-CBC",
        ["1.2.840.113549.1.9.16.3.6"] = "3DES-WRAP",
        ["0.3.4401.5.3.1.9.1"] = "Camellia-128-CBC",
        ["0.3.4401.5.3.1.9.21"] = "Camellia-192-CBC",
        ["0.3.4401.5.3.1.9.41"] = "Camellia-256-CBC",
    };

    private static readonly Dictionary<string, string> s_kdfs = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.5.12"] = "PBKDF2",
        ["1.3.6.1.4.1.11591.4.11"] = "scrypt",
        ["1.2.840.113549.1.5.1"] = "PBES1-MD2-DES",
        ["1.2.840.113549.1.5.3"] = "PBES1-MD5-DES",
        ["1.2.840.113549.1.5.4"] = "PBES1-MD2-RC2",
        ["1.2.840.113549.1.5.6"] = "PBES1-MD5-RC2",
        ["1.2.840.113549.1.5.10"] = "PBES1-SHA1-DES",
        ["1.2.840.113549.1.5.11"] = "PBES1-SHA1-RC2",
        ["1.2.840.113549.1.12.1.1"] = "PKCS12-PBE-SHA1-RC4-128",
        ["1.2.840.113549.1.12.1.2"] = "PKCS12-PBE-SHA1-RC4-40",
        ["1.2.840.113549.1.12.1.3"] = "PKCS12-PBE-SHA1-3DES",
        ["1.2.840.113549.1.12.1.4"] = "PKCS12-PBE-SHA1-2DES",
        ["1.2.840.113549.1.12.1.5"] = "PKCS12-PBE-SHA1-RC2-128",
        ["1.2.840.113549.1.12.1.6"] = "PKCS12-PBE-SHA1-RC2-40",
        ["1.2.840.113549.1.5.13"] = "PBES2",
    };

    private static readonly Dictionary<string, string> s_hmacs = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.2.7"] = "HMAC-SHA-1",
        ["1.2.840.113549.2.8"] = "HMAC-SHA-224",
        ["1.2.840.113549.2.9"] = "HMAC-SHA-256",
        ["1.2.840.113549.2.10"] = "HMAC-SHA-384",
        ["1.2.840.113549.2.11"] = "HMAC-SHA-512",
    };

    /// <summary>The name of a hash OID (<c>SHA-256</c>), or the dotted OID when unknown.</summary>
    public static string HashName(string oid) => s_hashes.TryGetValue(oid, out string? n) ? n : oid;

    /// <summary>The name of a cipher OID (<c>AES-256-CBC</c>), or the dotted OID when unknown.</summary>
    public static string CipherName(string oid) => s_ciphers.TryGetValue(oid, out string? n) ? n : oid;

    /// <summary>The name of a key-derivation or password-based-encryption OID, or the dotted OID when unknown.</summary>
    public static string KdfName(string oid) => s_kdfs.TryGetValue(oid, out string? n) ? n : oid;

    /// <summary>The name of an HMAC OID, or the dotted OID when unknown.</summary>
    public static string MacName(string oid) => s_hmacs.TryGetValue(oid, out string? n) ? n : oid;

    /// <summary>
    /// Splits a signature algorithm identifier into the public-key algorithm and the hash (RFC 5280 §4.1.1.2, RFC 4055 §3.1 for RSASSA-PSS).
    /// Composite ML-DSA identifiers come back as <c>Composite ML-DSA</c> with no hash; SLH-DSA parameter sets are named.
    /// </summary>
    public static (string Key, string? Hash) SplitSignature(AlgorithmIdentifier alg)
    {
        if (s_signatures.TryGetValue(alg.Oid, out (string Key, string? Hash) known))
        {
            return known;
        }

        if (alg.Oid == KnownOids.RsaPss)
        {
            try
            {
                return ("RSASSA-PSS", HashName(PssParameters.Parse(alg.Parameters).HashOid));
            }
            catch (X509ParseException)
            {
                return ("RSASSA-PSS", null);
            }
        }

        if (AlgorithmNames.SlhDsaName(alg.Oid) is string slh)
        {
            return (slh, null);
        }

        if (SignatureAlgorithms.IsComposite(alg.Oid))
        {
            return ("Composite ML-DSA (" + alg.Oid + ")", null);
        }

        return (alg.Oid, null);
    }

    /// <summary>The classified algorithms of a signature: the signature scheme first, then its hash when the identifier names one.</summary>
    public static IEnumerable<AlgorithmUse> Signature(ScanContext ctx, AlgorithmIdentifier alg, int? keyBits = null, string? curve = null)
    {
        (string key, string? hash) = SplitSignature(alg);
        yield return ctx.Algorithm(key, AlgorithmRole.Signature, alg.Oid, keyBits, curve);
        if (hash is not null)
        {
            yield return ctx.Algorithm(hash, AlgorithmRole.Hash, null);
        }
    }

    /// <summary>The classified algorithm of a public key (RFC 5280 §4.1.2.7). Keys whose algorithm the library does not model are named by OID.</summary>
    public static AlgorithmUse PublicKey(ScanContext ctx, PublicKeyInfo key, AlgorithmRole role = AlgorithmRole.KeyPair)
    {
        string oid = key.Algorithm.Oid;
        string? curveName = key.CurveOid is string c ? AlgorithmNames.Describe(c) : null;
        int bits = key.KeySizeBits;
        switch (key.KeyAlgorithm)
        {
            case KeyAlgorithm.Rsa or KeyAlgorithm.RsaPss or KeyAlgorithm.RsaOaep:
                string rsa = key.KeyAlgorithm == KeyAlgorithm.RsaPss ? "RSASSA-PSS" : key.KeyAlgorithm == KeyAlgorithm.RsaOaep ? "RSAES-OAEP" : "RSA";
                return ctx.Algorithm(rsa, key.KeyAlgorithm == KeyAlgorithm.RsaOaep ? AlgorithmRole.PublicKeyEncryption : role, oid, bits);
            case KeyAlgorithm.EllipticCurve:
                return ctx.Algorithm(role == AlgorithmRole.KeyEstablishment ? "ECDH" : "ECDSA", role, oid, bits, curveName ?? key.CurveOid);
            case KeyAlgorithm.X25519 or KeyAlgorithm.X448:
                return ctx.Algorithm(AlgorithmNames.Describe(oid), AlgorithmRole.KeyEstablishment, oid, bits);
            case KeyAlgorithm.Ed25519 or KeyAlgorithm.Ed448:
                return ctx.Algorithm(AlgorithmNames.Describe(oid), AlgorithmRole.Signature, oid, bits);
            case KeyAlgorithm.MlKem:
                return ctx.Algorithm(AlgorithmNames.Describe(oid), AlgorithmRole.KeyEstablishment, oid);
            case KeyAlgorithm.MlDsa or KeyAlgorithm.SlhDsa:
                return ctx.Algorithm(AlgorithmNames.Describe(oid), AlgorithmRole.Signature, oid);
            case KeyAlgorithm.HssLms or KeyAlgorithm.Xmss or KeyAlgorithm.XmssMt:
                return ctx.Algorithm(AlgorithmNames.Describe(oid), AlgorithmRole.Signature, oid);
            case KeyAlgorithm.CompositeMlKem:
                return ctx.Algorithm("Composite ML-KEM (" + oid + ")", AlgorithmRole.KeyEstablishment, oid);
            case KeyAlgorithm.CompositeMlDsa:
                return ctx.Algorithm("Composite ML-DSA (" + oid + ")", AlgorithmRole.Signature, oid);
            default:
                return OtherKey(ctx, oid, role, key.KeyBits.Length);
        }
    }

    /// <summary>Names the public-key algorithms the library has no model for: DSA, Diffie-Hellman, the hash-based signature keys.</summary>
    public static AlgorithmUse OtherKey(ScanContext ctx, string oid, AlgorithmRole role, int keyBitsLength = 0)
    {
        return oid switch
        {
            "1.2.840.10040.4.1" => ctx.Algorithm("DSA", AlgorithmRole.Signature, oid),
            "1.2.840.10046.2.1" => ctx.Algorithm("DH", AlgorithmRole.KeyEstablishment, oid),
            "1.2.840.113549.1.3.1" => ctx.Algorithm("DH", AlgorithmRole.KeyEstablishment, oid),
            "1.2.840.113549.1.9.16.3.17" => ctx.Algorithm("HSS-LMS", AlgorithmRole.Signature, oid),
            "1.3.6.1.5.5.7.6.34" => ctx.Algorithm("XMSS", AlgorithmRole.Signature, oid),
            "1.3.6.1.5.5.7.6.35" => ctx.Algorithm("XMSSMT", AlgorithmRole.Signature, oid),
            _ => ctx.Algorithm(oid, role, oid),
        };
    }

    /// <summary>The classified algorithm of a content-encryption or key-wrap identifier.</summary>
    public static AlgorithmUse Cipher(ScanContext ctx, AlgorithmIdentifier alg, AlgorithmRole role = AlgorithmRole.SymmetricEncryption) =>
        ctx.Algorithm(CipherName(alg.Oid), role, alg.Oid);

    /// <summary>The post-quantum security level (1 to 5) NIST assigns to the parameter set, or null for a classical algorithm.</summary>
    public static int? NistQuantumLevel(string name)
    {
        string u = name.ToUpperInvariant();
        return u switch
        {
            "ML-KEM-512" => 1,
            "ML-KEM-768" => 3,
            "ML-KEM-1024" => 5,
            "ML-DSA-44" => 2,
            "ML-DSA-65" => 3,
            "ML-DSA-87" => 5,
            _ when u.StartsWith("SLH-DSA-", StringComparison.Ordinal) && u.Contains("128", StringComparison.Ordinal) => 1,
            _ when u.StartsWith("SLH-DSA-", StringComparison.Ordinal) && u.Contains("192", StringComparison.Ordinal) => 3,
            _ when u.StartsWith("SLH-DSA-", StringComparison.Ordinal) && u.Contains("256", StringComparison.Ordinal) => 5,
            _ => null,
        };
    }

    /// <summary>The classical security level in bits (SP 800-57 Part 1 Table 2), or null when the algorithm has none to quote.</summary>
    public static int? ClassicalLevel(AlgorithmUse use)
    {
        string u = use.Name.ToUpperInvariant();
        if (u.StartsWith("RSA", StringComparison.Ordinal) && use.KeySizeBits is int b)
        {
            return b >= 15360 ? 256 : b >= 7680 ? 192 : b >= 3072 ? 128 : b >= 2048 ? 112 : b >= 1024 ? 80 : 0;
        }

        if (use.Curve is not null && use.KeySizeBits is int e)
        {
            return e >= 512 ? 256 : e >= 384 ? 192 : e >= 256 ? 128 : e >= 224 ? 112 : 80;
        }

        return u switch
        {
            "ED25519" or "X25519" => 128,
            "ED448" or "X448" => 224,
            _ when u.StartsWith("AES-128", StringComparison.Ordinal) => 128,
            _ when u.StartsWith("AES-192", StringComparison.Ordinal) => 192,
            _ when u.StartsWith("AES-256", StringComparison.Ordinal) => 256,
            "SHA-256" => 128,
            "SHA-384" => 192,
            "SHA-512" => 256,
            _ => null,
        };
    }
}
