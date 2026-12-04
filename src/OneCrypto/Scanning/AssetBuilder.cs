using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Builds inventory assets from the library's models. Detectors in other packages use the same helpers, so a certificate is described the same way wherever it was found.</summary>
public static class AssetBuilder
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string EmailProtection = "1.3.6.1.5.5.7.3.4";
    private const string TimeStamping = "1.3.6.1.5.5.7.3.8";
    private const string OcspSigning = "1.3.6.1.5.5.7.3.9";

    /// <summary>The use a certificate is put to, read from its extended key usage and key usage (RFC 5280 §4.2.1.3, §4.2.1.12).</summary>
    public static UseContext ContextOf(Certificate cert)
    {
        if (cert.TryGetExtension(out ExtendedKeyUsage? eku) && eku is not null)
        {
            if (eku.Purposes.Contains(ServerAuth) || eku.Purposes.Contains(ClientAuth))
            {
                return UseContext.Web;
            }

            if (eku.Purposes.Contains(CodeSigning) || eku.Purposes.Contains(TimeStamping) || eku.Purposes.Contains(OcspSigning))
            {
                return UseContext.Signing;
            }

            if (eku.Purposes.Contains(EmailProtection))
            {
                return cert.TryGetExtension(out KeyUsageExtension? mail) && mail is not null && (mail.Usages & (KeyUsages.KeyEncipherment | KeyUsages.KeyAgreement)) != 0 ? UseContext.Encryption : UseContext.Signing;
            }
        }

        if (cert.TryGetExtension(out KeyUsageExtension? ku) && ku is not null)
        {
            if ((ku.Usages & (KeyUsages.KeyEncipherment | KeyUsages.KeyAgreement | KeyUsages.DataEncipherment)) != 0 && (ku.Usages & KeyUsages.DigitalSignature) == 0)
            {
                return UseContext.Encryption;
            }

            if ((ku.Usages & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation)) != 0)
            {
                return UseContext.Signing;
            }
        }

        return UseContext.General;
    }

    /// <summary>
    /// Describes a certificate: its public key first, then the signature scheme and hash it was issued with. Names, validity, serial number and
    /// fingerprint are properties; the CBOM writer turns the key into a related-material component linked to the certificate.
    /// </summary>
    public static CryptoAsset Certificate(ScanContext ctx, Certificate cert, ScanLocation where, string format = "x509-certificate", UseContext? context = null)
    {
        string subject = SafeName(() => cert.Subject.ToString());
        var asset = new CryptoAsset(string.Empty, AssetKind.Certificate, format, subject.Length == 0 ? "(empty subject)" : subject, where)
        {
            NotBefore = cert.NotBefore,
            NotAfter = cert.NotAfter,
            Context = context ?? ContextOf(cert),
        };
        asset.Algorithms.Add(AlgorithmCatalog.PublicKey(ctx, cert.PublicKey));
        AlgorithmIdentifier sig = cert.SignatureAlgorithm;
        foreach (AlgorithmUse u in AlgorithmCatalog.Signature(ctx, sig))
        {
            asset.Algorithms.Add(u);
        }

        asset.With("subject", subject)
            .With("issuer", SafeName(() => cert.Issuer.ToString()))
            .With("serial", Convert.ToHexString(cert.SerialNumber.Span))
            .With("sha256", Convert.ToHexString(cert.ComputeFingerprint(HashAlgorithmName.SHA256)).ToLowerInvariant())
            .With("selfIssued", cert.IsSelfIssued ? "true" : null);
        if (cert.TryGetExtension(out BasicConstraints? bc) && bc is not null && bc.IsCA)
        {
            asset.With("ca", "true");
        }

        return asset;
    }

    /// <summary>Describes a public key found outside a certificate.</summary>
    public static CryptoAsset PublicKey(ScanContext ctx, PublicKeyInfo key, ScanLocation where, string format, string name, UseContext context = UseContext.General)
    {
        var asset = new CryptoAsset(string.Empty, AssetKind.PublicKey, format, name, where) { Context = context };
        asset.Algorithms.Add(AlgorithmCatalog.PublicKey(ctx, key));
        return asset;
    }

    /// <summary>
    /// Describes the algorithm of a PKCS #8 key without exporting it. The public key is derived through the library's loader to learn the key size and curve;
    /// where the platform lacks the algorithm the key is still named from its identifier.
    /// </summary>
    public static AlgorithmUse PrivateKeyAlgorithm(ScanContext ctx, PrivateKeyInfo key)
    {
        try
        {
            using LoadedItems items = Crypto.Load(key.Encoded);
            if (items.PrivateKeys.Count == 1 && items.PrivateKeys[0].PublicKey is PublicKeyInfo pub)
            {
                return AlgorithmCatalog.PublicKey(ctx, pub);
            }
        }
        catch (Exception e) when (e is CryptoLoadException or CryptographicException or FormatException or PlatformNotSupportedException or AlgorithmNotSupportedException or InvalidOperationException)
        {
            // The platform may lack the algorithm; the identifier below still says what it is.
        }

        PublicKeyInfo? fromId = null;
        try
        {
            fromId = PublicKeyInfo.Parse(Wrap(key.Algorithm, key.PublicKeyBits));
        }
        catch (X509ParseException)
        {
            // fall through
        }

        return fromId is not null ? AlgorithmCatalog.PublicKey(ctx, fromId) : AlgorithmCatalog.OtherKey(ctx, key.Algorithm.Oid, AlgorithmRole.KeyPair);
    }

    private static byte[] Wrap(AlgorithmIdentifier alg, ReadOnlyMemory<byte> keyBits)
    {
        // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING } (RFC 5280 §4.1)
        var w = new Asn1Writer();
        w.PushSequence();
        w.WriteEncodedValue(alg.Encoded.Span);
        w.WriteBitString(keyBits.Span);
        w.Pop();

        return w.Encode();
    }

    /// <summary>The algorithms of a password-based encryption scheme (RFC 8018): PBES2 names its KDF, PRF and cipher; the older schemes are named by OID. Reads only the public parameters.</summary>
    public static IEnumerable<AlgorithmUse> PasswordBased(ScanContext ctx, AlgorithmIdentifier alg, IDictionary<string, string>? properties = null)
    {
        if (alg.Oid != "1.2.840.113549.1.5.13")
        {
            yield return ctx.Algorithm(AlgorithmCatalog.KdfName(alg.Oid), AlgorithmRole.KeyDerivation, alg.Oid);
            yield break;
        }

        var found = new List<AlgorithmUse>();
        try
        {
            var r = new Asn1Reader(alg.Parameters.Span, Asn1Rules.Ber);
            Asn1Reader s = r.ReadSequence();
            AlgorithmIdentifier kdf = AlgorithmIdentifier.Parse(s.ReadEncodedValue().ToArray());
            AlgorithmIdentifier enc = AlgorithmIdentifier.Parse(s.ReadEncodedValue().ToArray());
            found.Add(ctx.Algorithm(AlgorithmCatalog.KdfName(kdf.Oid), AlgorithmRole.KeyDerivation, kdf.Oid));
            if (kdf.Oid == "1.2.840.113549.1.5.12")
            {
                var k = new Asn1Reader(kdf.Parameters.Span, Asn1Rules.Ber);
                Asn1Reader p = k.ReadSequence();
                _ = p.ReadEncodedValue();
                long iterations = p.ReadInt64();
                properties?.TryAdd("kdfIterations", iterations.ToString(System.Globalization.CultureInfo.InvariantCulture));
                if (p.TryPeekTag(out Asn1Tag t) && t.TagNumber == Asn1Tags.IntegerType && t.TagClass == Asn1TagClass.Universal)
                {
                    _ = p.ReadInt32();
                }

                if (p.TryPeekTag(out _))
                {
                    AlgorithmIdentifier prf = AlgorithmIdentifier.Parse(p.ReadEncodedValue().ToArray());
                    found.Add(ctx.Algorithm(AlgorithmCatalog.MacName(prf.Oid), AlgorithmRole.Mac, prf.Oid));
                }
                else
                {
                    found.Add(ctx.Algorithm("HMAC-SHA-1", AlgorithmRole.Mac, "1.2.840.113549.2.7"));
                }
            }

            found.Add(AlgorithmCatalog.Cipher(ctx, enc));
        }
        catch (Exception e) when (e is Asn1ParseException or X509ParseException or InvalidOperationException)
        {
            found.Add(ctx.Algorithm("PBES2", AlgorithmRole.KeyDerivation, alg.Oid));
        }

        foreach (AlgorithmUse u in found)
        {
            yield return u;
        }
    }

    private static string SafeName(Func<string> f)
    {
        try
        {
            string s = f();
            return s.Length > 300 ? s[..300] : s;
        }
        catch (Exception e) when (e is X509ParseException or FormatException or ArgumentException)
        {
            return string.Empty;
        }
    }
}
