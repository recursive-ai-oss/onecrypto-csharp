using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto;

/// <summary>ML-DSA and SLH-DSA signature verification for certificates, requests, revocation data and CMS.</summary>
internal static class PostQuantum
{
    [ThreadStatic]
    private static long s_ownCalls;

    /// <summary>How many post-quantum operations the library's own implementations have been asked for on this thread; tests use it to show FIPS mode bypasses them.</summary>
    internal static void CountOwnCall() => s_ownCalls++;

    internal static long OwnCalls => s_ownCalls;

    /// <summary>
    /// ML-DSA verification (RFC 9881: the pure scheme with an empty context) on the library's own implementation, or on the platform
    /// when <paramref name="platform"/> is set (FIPS mode).
    /// </summary>
    public static SignatureVerification VerifyMlDsa(PublicKeyInfo key, AlgorithmIdentifier alg, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, string name, bool platform = false)
    {
        if (key.Algorithm.Oid != alg.Oid)
        {
            return new(SignatureStatus.KeyMismatch, name, $"{name} needs an {name} key; the key is {key.Algorithm.Name}.", "RFC 9881");
        }

        return VerifyMlDsaWithContext(key, data, sig, default, name, "RFC 9881", platform);
    }

    /// <summary>Composite ML-DSA verification (draft-ietf-lamps-pq-composite-sigs §3.3) with an application context; X.509 and CMS use the empty one.</summary>
    internal static SignatureVerification VerifyCompositeMlDsa(PublicKeyInfo key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, string name)
    {
        const string Ref = "draft-ietf-lamps-pq-composite-sigs §3.3";
        if (key.KeyAlgorithm != KeyAlgorithm.CompositeMlDsa || !CompositeMlDsa.TryFromOid(key.Algorithm.Oid, out CompositeMlDsaSet set))
        {
            return new(SignatureStatus.KeyMismatch, name, $"Composite ML-DSA needs a composite ML-DSA key; the key is {key.Algorithm.Name}.", Ref);
        }

        CompositeMlDsaPublicKey pub;
        try
        {
            pub = CompositeMlDsaPublicKey.FromBytes(set, key.KeyBits.Span);
        }
        catch (System.Security.Cryptography.CryptographicException e)
        {
            return new(SignatureStatus.Invalid, name, e.Message, Ref);
        }

        return pub.Verify(data, context, sig)
            ? new(SignatureStatus.Valid, name, string.Empty, Ref)
            : new(SignatureStatus.Invalid, name, "A composite ML-DSA component signature does not verify.", Ref);
    }

    /// <summary>ML-DSA verification with a FIPS 204 context string, ours or (FIPS mode) the platform's.</summary>
    internal static SignatureVerification VerifyMlDsaWithContext(PublicKeyInfo key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> context, string name, string reference, bool platform)
    {
        if (platform)
        {
            return PlatformPostQuantum.VerifyMlDsa(key, data, sig, context, name, reference);
        }

        s_ownCalls++;
        if (key.KeyAlgorithm != KeyAlgorithm.MlDsa)
        {
            return new(SignatureStatus.KeyMismatch, name, $"ML-DSA needs an ML-DSA key; the key is {key.Algorithm.Name}.", reference);
        }

        MlDsaParameterSet set = Pkcs.PrivateKeyInfo.MlDsaSetOf(key.Algorithm.Oid);
        if (key.KeyBits.Length != MlDsaScheme.GetPublicKeySize(set))
        {
            return new(SignatureStatus.Invalid, name, "The ML-DSA public key has the wrong length.", reference);
        }

        if (context.Length > MlDsaScheme.MaxContextSize)
        {
            return new(SignatureStatus.Invalid, name, "The ML-DSA context is longer than 255 octets.", "FIPS 204 §5.2");
        }

        return MlDsaScheme.Verify(set, key.KeyBits.Span, data, context, sig)
            ? new(SignatureStatus.Valid, name, string.Empty, reference)
            : new(SignatureStatus.Invalid, name, "The ML-DSA signature does not verify.", reference);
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

        s_ownCalls++;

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

    /// <summary>HSS/LMS (RFC 8554, RFC 9708) and XMSS/XMSS^MT (RFC 8391, RFC 9802) verification. The key and the signature are the raw structures of the RFCs.</summary>
    public static SignatureVerification VerifyHashBased(PublicKeyInfo key, AlgorithmIdentifier alg, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, string name)
    {
        string reference = alg.Oid == KnownOids.HssLmsHashSig ? "RFC 9708" : "RFC 9802";
        if (key.Algorithm.Oid != alg.Oid)
        {
            return new(SignatureStatus.KeyMismatch, name, $"{name} needs an {name} key; the key is {key.Algorithm.Name}.", reference);
        }

        bool ok = alg.Oid switch
        {
            KnownOids.HssLmsHashSig => Hss.Verify(key.KeyBits.Span, data, sig),
            KnownOids.XmssHashSig => Xmss.Verify(key.KeyBits.Span, data, sig),
            _ => XmssMt.Verify(key.KeyBits.Span, data, sig),
        };
        return ok
            ? new(SignatureStatus.Valid, name, string.Empty, reference)
            : new(SignatureStatus.Invalid, name, $"The {name} signature does not verify.", reference);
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
