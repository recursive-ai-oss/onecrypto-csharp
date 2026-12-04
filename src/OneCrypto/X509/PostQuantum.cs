using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto;

/// <summary>ML-DSA and SLH-DSA signature verification for certificates, requests, revocation data and CMS.</summary>
internal static class PostQuantum
{
    public static SignatureVerification VerifyMlDsa(PublicKeyInfo key, AlgorithmIdentifier alg, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, string name, bool platform = false)
    {
        if (key.Algorithm.Oid != alg.Oid)
        {
            return new(SignatureStatus.KeyMismatch, name, $"{name} needs an {name} key; the key is {key.Algorithm.Name}.", "RFC 9881");
        }

        return PlatformPostQuantum.VerifyMlDsa(key, data, sig, default, name, "RFC 9881");
    }

    /// <summary>
    /// SLH-DSA verification (RFC 9909: the pure scheme with an empty context) on the library's own implementation, or on the platform
    /// when <paramref name="platform"/> is set (FIPS mode).
    /// </summary>
    public static SignatureVerification VerifySlhDsa(PublicKeyInfo key, AlgorithmIdentifier alg, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, string name, bool platform = false)
    {
        const string Ref = "RFC 9909";
        if (key.Algorithm.Oid != alg.Oid)
        {
            return new(SignatureStatus.KeyMismatch, name, $"{name} needs an {name} key; the key is {key.Algorithm.Name}.", Ref);
        }

        if (platform)
        {
            return PlatformPostQuantum.VerifySlhDsa(key, alg.Oid, data, sig, name);
        }

        if (!TrySlhDsaSet(alg.Oid, out SlhDsaVariant set))
        {
            return new(SignatureStatus.AlgorithmNotSupported, name, "Unknown SLH-DSA parameter set.", Ref);
        }

        if (key.KeyBits.Length != SlhDsaScheme.GetPublicKeySize(set))
        {
            return new(SignatureStatus.Invalid, name, "The SLH-DSA public key has the wrong length.", Ref);
        }

        return SlhDsaScheme.Verify(set, key.KeyBits.Span, data, default, sig)
            ? new(SignatureStatus.Valid, name, string.Empty, Ref)
            : new(SignatureStatus.Invalid, name, "The SLH-DSA signature does not verify.", Ref);
    }

    /// <summary>RFC 9909 §3: object identifiers 2.16.840.1.101.3.4.3.20 to .31 in the order of FIPS 205 Table 2.</summary>
    internal static bool TrySlhDsaSet(string oid, out SlhDsaVariant set)
    {
        const string Arc = "2.16.840.1.101.3.4.3.";
        set = default;
        if (!oid.StartsWith(Arc, StringComparison.Ordinal) || !int.TryParse(oid.AsSpan(Arc.Length), out int n) || n is < 20 or > 31)
        {
            return false;
        }

        set = (SlhDsaVariant)(n - 20);
        return true;
    }

    internal static string SlhDsaOid(SlhDsaVariant set) => "2.16.840.1.101.3.4.3." + (20 + (int)set);
}
