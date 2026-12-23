using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>Algorithm identifiers of the XML signature specification, its algorithm registry (RFC 4051 as updated by RFC 9231) and the XAdES namespaces.</summary>
internal static class XmlAlgorithms
{
    public const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    public const string Ds11 = "http://www.w3.org/2009/xmldsig11#";
    public const string ExcNs = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public const string More2001 = "http://www.w3.org/2001/04/xmldsig-more#";
    public const string More2007 = "http://www.w3.org/2007/05/xmldsig-more#";
    public const string More2021 = "http://www.w3.org/2021/04/xmldsig-more#";

    public const string C14n10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    public const string C14n10Comments = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
    public const string C14n11 = "http://www.w3.org/2006/12/xml-c14n11";
    public const string C14n11Comments = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
    public const string ExcC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public const string ExcC14nComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

    public const string Enveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    /// <summary>The OPC relationships transform (ECMA-376-2 §10.5.8.2), accepted only in a manifest reference.</summary>
    internal const string RelationshipTransform = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";

    public const string XPathFilter2 = "http://www.w3.org/2002/06/xmldsig-filter2";
    public const string Base64 = "http://www.w3.org/2000/09/xmldsig#base64";
    public const string XPath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    public const string Xslt = "http://www.w3.org/TR/1999/REC-xslt-19991116";

    public const string RsaPssGeneric = More2007 + "rsa-pss";

    /// <summary>The digest algorithm for an identifier (XML Signature §6.2, RFC 9231 §2.1).</summary>
    public static bool TryDigest(string uri, out HashAlgorithmName hash)
    {
        switch (uri)
        {
            case Ds + "sha1": hash = HashAlgorithmName.SHA1; return true;
            case "http://www.w3.org/2001/04/xmlenc#sha256": hash = HashAlgorithmName.SHA256; return true;
            case More2001 + "sha384": hash = HashAlgorithmName.SHA384; return true;
            case "http://www.w3.org/2001/04/xmlenc#sha512": hash = HashAlgorithmName.SHA512; return true;
            case More2007 + "sha3-256": hash = HashAlgorithmName.SHA3_256; return true;
            case More2007 + "sha3-384": hash = HashAlgorithmName.SHA3_384; return true;
            case More2007 + "sha3-512": hash = HashAlgorithmName.SHA3_512; return true;
            case More2007 + "sha3-224": hash = new HashAlgorithmName("SHA3-224"); return true;
            default: hash = default; return false;
        }
    }

    /// <summary>The identifier of the digest algorithm, or null when none is registered.</summary>
    public static string? DigestUri(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA1" => Ds + "sha1",
        "SHA256" => "http://www.w3.org/2001/04/xmlenc#sha256",
        "SHA384" => More2001 + "sha384",
        "SHA512" => "http://www.w3.org/2001/04/xmlenc#sha512",
        "SHA3-256" => More2007 + "sha3-256",
        "SHA3-384" => More2007 + "sha3-384",
        "SHA3-512" => More2007 + "sha3-512",
        _ => null,
    };

    /// <summary>Hashes <paramref name="data"/>, or returns null for an algorithm this platform and library cannot compute.</summary>
    public static byte[]? Hash(HashAlgorithmName hash, ReadOnlySpan<byte> data) => Internal.PlatformHash.Digest(hash, data);

    /// <summary>The signature scheme for a SignatureMethod identifier. RSA-PSS identifiers carry their digest in the name; the generic one takes it from the parameters.</summary>
    public static bool TrySignature(string uri, HashAlgorithmName? pssDigest, out SignatureSpec spec)
    {
        spec = null!;
        try
        {
            if (uri == RsaPssGeneric)
            {
                if (pssDigest is not { } d)
                {
                    return false;
                }

                spec = SignatureSpec.RsaPss(d);
                return true;
            }

            if (uri.StartsWith(More2007, StringComparison.Ordinal) && uri.EndsWith("-rsa-MGF1", StringComparison.OrdinalIgnoreCase))
            {
                string name = uri[More2007.Length..^"-rsa-MGF1".Length].ToLowerInvariant();
                if (TryDigest(Ds + name, out HashAlgorithmName h1) || TryDigest(More2007 + name, out h1) || TryNamedDigest(name, out h1))
                {
                    spec = SignatureSpec.RsaPss(h1);
                    return true;
                }

                return false;
            }

            switch (uri)
            {
                case Ds + "rsa-sha1": spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA1); return true;
                case More2001 + "rsa-sha256": spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256); return true;
                case More2001 + "rsa-sha384": spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA384); return true;
                case More2001 + "rsa-sha512": spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512); return true;
                case More2001 + "ecdsa-sha1": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA1, EcdsaSignatureFormat.Rfc4754); return true;
                case More2001 + "ecdsa-sha256": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA256, EcdsaSignatureFormat.Rfc4754); return true;
                case More2001 + "ecdsa-sha384": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA384, EcdsaSignatureFormat.Rfc4754); return true;
                case More2001 + "ecdsa-sha512": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA512, EcdsaSignatureFormat.Rfc4754); return true;
                case More2021 + "ecdsa-sha3-256": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA3_256, EcdsaSignatureFormat.Rfc4754); return true;
                case More2021 + "ecdsa-sha3-384": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA3_384, EcdsaSignatureFormat.Rfc4754); return true;
                case More2021 + "ecdsa-sha3-512": spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA3_512, EcdsaSignatureFormat.Rfc4754); return true;
                case More2021 + "eddsa-ed25519": spec = SignatureSpec.Ed25519(); return true;
                case More2021 + "eddsa-ed448": spec = SignatureSpec.Ed448(); return true;
                default: return false;
            }
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }

    private static bool TryNamedDigest(string name, out HashAlgorithmName hash)
    {
        switch (name)
        {
            case "sha1": hash = HashAlgorithmName.SHA1; return true;
            case "sha256": hash = HashAlgorithmName.SHA256; return true;
            case "sha384": hash = HashAlgorithmName.SHA384; return true;
            case "sha512": hash = HashAlgorithmName.SHA512; return true;
            case "sha3-256": hash = HashAlgorithmName.SHA3_256; return true;
            case "sha3-384": hash = HashAlgorithmName.SHA3_384; return true;
            case "sha3-512": hash = HashAlgorithmName.SHA3_512; return true;
            default: hash = default; return false;
        }
    }

    /// <summary>The SignatureMethod identifier for a scheme, or null when none is registered (ML-DSA, SLH-DSA and the other post-quantum schemes have none).</summary>
    public static string? SignatureUri(SignatureSpec spec)
    {
        string? h = spec.Hash.Name;
        switch (spec.Kind)
        {
            case SignatureKind.RsaPkcs1:
                return h switch
                {
                    "SHA1" => Ds + "rsa-sha1",
                    "SHA256" => More2001 + "rsa-sha256",
                    "SHA384" => More2001 + "rsa-sha384",
                    "SHA512" => More2001 + "rsa-sha512",
                    _ => null,
                };
            case SignatureKind.RsaPss:
                return h switch
                {
                    "SHA1" => More2007 + "sha1-rsa-MGF1",
                    "SHA256" => More2007 + "sha256-rsa-MGF1",
                    "SHA384" => More2007 + "sha384-rsa-MGF1",
                    "SHA512" => More2007 + "sha512-rsa-MGF1",
                    "SHA3-256" => More2007 + "sha3-256-rsa-MGF1",
                    "SHA3-384" => More2007 + "sha3-384-rsa-MGF1",
                    "SHA3-512" => More2007 + "sha3-512-rsa-MGF1",
                    _ => null,
                };
            case SignatureKind.Ecdsa:
                return h switch
                {
                    "SHA1" => More2001 + "ecdsa-sha1",
                    "SHA256" => More2001 + "ecdsa-sha256",
                    "SHA384" => More2001 + "ecdsa-sha384",
                    "SHA512" => More2001 + "ecdsa-sha512",
                    "SHA3-256" => More2021 + "ecdsa-sha3-256",
                    "SHA3-384" => More2021 + "ecdsa-sha3-384",
                    "SHA3-512" => More2021 + "ecdsa-sha3-512",
                    _ => null,
                };
            case SignatureKind.Ed25519: return More2021 + "eddsa-ed25519";
            case SignatureKind.Ed448: return More2021 + "eddsa-ed448";
            default: return null;
        }
    }
}
