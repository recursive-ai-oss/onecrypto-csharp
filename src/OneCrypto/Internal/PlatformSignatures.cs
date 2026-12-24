using System.Runtime.InteropServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Primitives.Fallback;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Internal;

/// <summary>
/// RSA and ECDSA signature verification through the platform dispatch: the platform's where it can do the job, the verify-only managed
/// verifier elsewhere. Signing and decryption are never done here. All inputs are public.
/// </summary>
internal static class PlatformSignatures
{
    /// <summary>Verifies an RSASSA-PKCS1-v1_5 signature over a digest.</summary>
    /// <param name="modulus">The modulus, big-endian.</param>
    /// <param name="exponent">The public exponent, big-endian.</param>
    /// <param name="hash">The digest algorithm.</param>
    /// <param name="digest">The message digest.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>True when valid.</returns>
    /// <exception cref="ArgumentException">The key is not a usable RSA public key.</exception>
    public static bool RsaVerifyPkcs1(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent, HashAlgorithmName hash, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        if (Platform.RsaVerify == Provider.Bcl && IsPlatformHash(hash))
        {
            return PlatformVerify(modulus, exponent, hash, RSASignaturePadding.Pkcs1, digest, signature);
        }

        return RsaVerifier.VerifyPkcs1(modulus, exponent, hash, digest, signature);
    }

    /// <summary>Verifies an RSASSA-PSS signature over a digest.</summary>
    /// <param name="modulus">The modulus, big-endian.</param>
    /// <param name="exponent">The public exponent, big-endian.</param>
    /// <param name="hash">The message digest algorithm.</param>
    /// <param name="mgfHash">The hash MGF1 runs on.</param>
    /// <param name="saltLength">The salt length in bytes.</param>
    /// <param name="digest">The message digest.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>True when valid.</returns>
    /// <exception cref="ArgumentException">The key is not a usable RSA public key.</exception>
    public static bool RsaVerifyPss(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent, HashAlgorithmName hash, HashAlgorithmName mgfHash, int saltLength, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        // The platform's PSS fixes the salt length at the digest size and MGF1 on the same hash; other parameter sets go to the verifier.
        if (Platform.RsaVerify == Provider.Bcl && IsPlatformHash(hash) && hash == mgfHash && saltLength == digest.Length)
        {
            return PlatformVerify(modulus, exponent, hash, RSASignaturePadding.Pss, digest, signature);
        }

        return RsaVerifier.VerifyPss(modulus, exponent, hash, mgfHash, saltLength, digest, signature);
    }

    private static bool IsPlatformHash(HashAlgorithmName hash) =>
        hash == HashAlgorithmName.SHA1 || hash == HashAlgorithmName.SHA256 || hash == HashAlgorithmName.SHA384 || hash == HashAlgorithmName.SHA512;

    private static bool PlatformVerify(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent, HashAlgorithmName hash, RSASignaturePadding padding, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        if (digest.Length != PlatformHash.DigestSize(hash))
        {
            return false;
        }

        // RFC 8017 section 8.2.2 step 1: the signature is exactly as long as the modulus and below it. Some platforms reduce an
        // unreduced signature modulo n and accept it; the library does not.
        if (!RsaSignatureInRange(modulus, signature))
        {
            return false;
        }

        using RSA rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(new RSAParameters { Modulus = Trim(modulus), Exponent = Trim(exponent) });
        }
        catch (CryptographicException ex)
        {
            throw CannotUseRsaKey(Trim(modulus).Length * 8, ex);
        }

        try
        {
            return rsa.VerifyHash(digest, signature, hash, padding);
        }
        catch (CryptographicException)
        {
            return false; // a malformed signature the platform refuses outright
        }
    }

    /// <summary>An RSA public key the platform does not import (macOS has a lower size limit than the others): signatures under it cannot be checked there.</summary>
    public static AlgorithmNotSupportedException CannotUseRsaKey(int modulusBits, Exception inner) =>
        new($"RSA-{modulusBits}", RuntimeInformation.OSDescription, "the platform cannot use this RSA public key", inner);

    /// <summary>
    /// RFC 8017 section 8.2.2 step 1 for a signature about to go to the platform: exactly as long as the modulus and below it.
    /// Some platforms (macOS) reduce an unreduced signature modulo n and accept it, which makes a second valid encoding of
    /// every signature (Wycheproof "SignatureMalleability"); the library refuses it on every platform. Public data only.
    /// </summary>
    public static bool RsaSignatureInRange(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> signature)
    {
        ReadOnlySpan<byte> n = Trim(modulus);
        return signature.Length == n.Length && signature.SequenceCompareTo(n) < 0;
    }

    /// <summary><see cref="RsaSignatureInRange(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> for a key given as its DER RSAPublicKey (RFC 8017 appendix A.1.1).</summary>
    public static bool RsaSignatureInRange(PublicKeyInfo key, ReadOnlySpan<byte> signature)
    {
        var r = new Asn1Reader(key.KeyBits.Span, Asn1Rules.Ber);
        return RsaSignatureInRange(r.ReadSequence().ReadUnsignedIntegerBytes(), signature);
    }

    private static byte[] Trim(ReadOnlySpan<byte> value)
    {
        int i = 0;
        while (i < value.Length - 1 && value[i] == 0)
        {
            i++;
        }

        return value[i..].ToArray();
    }

    /// <summary>Verifies an ECDSA signature over a digest.</summary>
    /// <param name="curve">The curve.</param>
    /// <param name="publicKey">The public point, uncompressed: 0x04, x, y.</param>
    /// <param name="digest">The message digest.</param>
    /// <param name="signature">The signature.</param>
    /// <param name="format">DER or fixed-width <c>r || s</c>.</param>
    /// <returns>True when valid; false for a bad or malformed signature.</returns>
    /// <exception cref="ArgumentException">The public key is not a valid point on the curve.</exception>
    public static bool EcdsaVerifyHash(EcCurve curve, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature, DSASignatureFormat format)
    {
        if (Platform.EcdsaVerify(curve) != Provider.Bcl)
        {
            return EcdsaVerifier.VerifyHash(curve, publicKey, digest, signature, format);
        }

        int size = curve switch
        {
            EcCurve.NistP256 or EcCurve.BrainpoolP256r1 => 32,
            EcCurve.NistP384 or EcCurve.BrainpoolP384r1 => 48,
            _ => curve == EcCurve.NistP521 ? 66 : 64,
        };
        if (publicKey.Length != 1 + (2 * size) || publicKey[0] != 4)
        {
            throw new ArgumentException("The public key must be an uncompressed point.", nameof(publicKey));
        }

        ECCurve named = curve switch
        {
            EcCurve.NistP256 => ECCurve.NamedCurves.nistP256,
            EcCurve.NistP384 => ECCurve.NamedCurves.nistP384,
            EcCurve.NistP521 => ECCurve.NamedCurves.nistP521,
            EcCurve.BrainpoolP256r1 => ECCurve.NamedCurves.brainpoolP256r1,
            EcCurve.BrainpoolP384r1 => ECCurve.NamedCurves.brainpoolP384r1,
            _ => ECCurve.NamedCurves.brainpoolP512r1,
        };
        using ECDsa ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportParameters(new ECParameters
            {
                Curve = named,
                Q = new ECPoint { X = publicKey.Slice(1, size).ToArray(), Y = publicKey.Slice(1 + size, size).ToArray() },
            });
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("The public key is not a point on the curve.", nameof(publicKey), ex);
        }
        catch (PlatformNotSupportedException ex) when (Platform.CurveIsUsable(named))
        {
            // Windows CNG says this for a point that is not on a curve it has; see Platform.CreateEcdsa.
            throw new ArgumentException("The public key is not a point on the curve.", nameof(publicKey), ex);
        }

        // Platform verifiers differ in how much BER they forgive in a DER signature; the library accepts DER only.
        if (format == DSASignatureFormat.Rfc3279DerSequence && !EcdsaVerifier.TryParseDer(signature, out _, out _))
        {
            return false;
        }

        try
        {
            return ecdsa.VerifyHash(digest, signature, format);
        }
        catch (CryptographicException)
        {
            return false; // a malformed signature the platform refuses outright
        }
    }
}
