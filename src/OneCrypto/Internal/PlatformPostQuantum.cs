using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Internal;

/// <summary>
/// The platform's ML-KEM, ML-DSA and SLH-DSA, reached only in FIPS mode (<see cref="Policy.CryptoPolicy.FipsMode"/>) and for keys that live in the operating system,
/// a TPM or an HSM. The library's own implementations are the default everywhere else. The platform marks these types experimental, and this is the one
/// file in the library that uses them for operations, so every suppression sits here. Where the platform lacks an algorithm the calls raise
/// <see cref="AlgorithmNotSupportedException"/> naming the algorithm and the platform; they never fall back to the library's own code.
/// </summary>
#pragma warning disable SYSLIB5006 // The platform marks these types experimental; kept to this file.
internal static class PlatformPostQuantum
{
    public static bool MlKemSupported => MLKem.IsSupported;

    public static bool MlDsaSupported => MLDsa.IsSupported;

    public static bool SlhDsaSupported => SlhDsa.IsSupported;

    public static MLDsa ImportMLDsa(ReadOnlySpan<byte> pkcs8) => MLDsa.ImportPkcs8PrivateKey(pkcs8);

    public static MLKem ImportMLKem(ReadOnlySpan<byte> pkcs8) => MLKem.ImportPkcs8PrivateKey(pkcs8);

    public static byte[] SpkiOf(MLDsa k) => k.ExportSubjectPublicKeyInfo();

    public static byte[] SpkiOf(MLKem k) => k.ExportSubjectPublicKeyInfo();

    public static byte[] Pkcs8Of(MLDsa k) => k.ExportPkcs8PrivateKey();

    public static byte[] Pkcs8Of(MLKem k) => k.ExportPkcs8PrivateKey();

    /// <summary>ML-KEM encapsulation to a SubjectPublicKeyInfo on the platform.</summary>
    public static void MlKemEncapsulate(ReadOnlySpan<byte> spki, out byte[] ciphertext, out byte[] secret)
    {
        Platform.RequireMlKem();
        using MLKem kem = MLKem.ImportSubjectPublicKeyInfo(spki);
        kem.Encapsulate(out ciphertext, out secret);
    }

    /// <summary>ML-DSA verification on the platform; <paramref name="context"/> is the FIPS 204 context string.</summary>
    public static SignatureVerification VerifyMlDsa(PublicKeyInfo key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> context, string name, string reference)
    {
        if (!MLDsa.IsSupported)
        {
            return new(SignatureStatus.AlgorithmNotSupported, name, $"ML-DSA is not available on {RuntimeInformation.OSDescription}.", "FIPS 204");
        }

        MLDsaAlgorithm which = key.Algorithm.Oid switch { KnownOids.MlDsa44 => MLDsaAlgorithm.MLDsa44, KnownOids.MlDsa65 => MLDsaAlgorithm.MLDsa65, _ => MLDsaAlgorithm.MLDsa87 };
        try
        {
            using MLDsa k = MLDsa.ImportMLDsaPublicKey(which, key.KeyBits.Span);
            return k.VerifyData(data, sig, context)
                ? new(SignatureStatus.Valid, name, string.Empty, reference)
                : new(SignatureStatus.Invalid, name, "The ML-DSA signature does not verify.", reference);
        }
        catch (CryptographicException e)
        {
            return new(SignatureStatus.Invalid, name, "The platform could not check the signature: " + e.Message, reference);
        }
    }

    /// <summary>SLH-DSA verification on the platform (RFC 9909: pure, empty context).</summary>
    public static SignatureVerification VerifySlhDsa(PublicKeyInfo key, string oid, ReadOnlySpan<byte> data, ReadOnlySpan<byte> sig, string name)
    {
        const string Ref = "RFC 9909";
        if (!SlhDsa.IsSupported)
        {
            return new(SignatureStatus.AlgorithmNotSupported, name, $"SLH-DSA is not available on {RuntimeInformation.OSDescription}.", "FIPS 205");
        }

        // RFC 9909 §3 object identifiers 2.16.840.1.101.3.4.3.20 to .31, in the order of FIPS 205 Table 2.
        SlhDsaAlgorithm? which = oid[^2..] switch
        {
            "20" => SlhDsaAlgorithm.SlhDsaSha2_128s,
            "21" => SlhDsaAlgorithm.SlhDsaSha2_128f,
            "22" => SlhDsaAlgorithm.SlhDsaSha2_192s,
            "23" => SlhDsaAlgorithm.SlhDsaSha2_192f,
            "24" => SlhDsaAlgorithm.SlhDsaSha2_256s,
            "25" => SlhDsaAlgorithm.SlhDsaSha2_256f,
            "26" => SlhDsaAlgorithm.SlhDsaShake128s,
            "27" => SlhDsaAlgorithm.SlhDsaShake128f,
            "28" => SlhDsaAlgorithm.SlhDsaShake192s,
            "29" => SlhDsaAlgorithm.SlhDsaShake192f,
            "30" => SlhDsaAlgorithm.SlhDsaShake256s,
            "31" => SlhDsaAlgorithm.SlhDsaShake256f,
            _ => null,
        };
        if (which is null)
        {
            return new(SignatureStatus.AlgorithmNotSupported, name, "Unknown SLH-DSA parameter set.", Ref);
        }

        if (key.KeyBits.Length != which.PublicKeySizeInBytes)
        {
            return new(SignatureStatus.Invalid, name, "The SLH-DSA public key has the wrong length.", Ref);
        }

        using SlhDsa k = SlhDsa.ImportSlhDsaPublicKey(which, key.KeyBits.Span);
        return k.VerifyData(data, sig)
            ? new(SignatureStatus.Valid, name, string.Empty, Ref)
            : new(SignatureStatus.Invalid, name, "The SLH-DSA signature does not verify.", Ref);
    }
}
#pragma warning restore SYSLIB5006
