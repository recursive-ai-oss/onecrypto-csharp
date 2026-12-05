using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>
/// The small part of JWS (RFC 7515) and JWK (RFC 7517, 7638) that ACME (RFC 8555 §6.2) needs: flattened JSON serialisation, a JWK or a key id in the
/// protected header, and the algorithms RS256, ES256/384/512, EdDSA and HS256 (external account binding only). Internal: JOSE as a public API is a separate piece of work.
/// </summary>
internal static class Jws
{
    /// <summary>The JWS algorithm name and the signature spec for a key, or null when ACME does not accept the key type.</summary>
    internal static (string Alg, SignatureSpec Spec)? AlgorithmFor(ISigningKey key)
    {
        PublicKeyInfo pk = key.PublicKey;
        (string, SignatureSpec)? choice = pk.KeyAlgorithm switch
        {
            KeyAlgorithm.Rsa => ("RS256", SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256)),
            KeyAlgorithm.Ed25519 => ("EdDSA", SignatureSpec.Ed25519()),
            KeyAlgorithm.EllipticCurve => pk.CurveOid switch
            {
                "1.2.840.10045.3.1.7" => ("ES256", SignatureSpec.Ecdsa(HashAlgorithmName.SHA256, EcdsaSignatureFormat.Rfc4754)),
                "1.3.132.0.34" => ("ES384", SignatureSpec.Ecdsa(HashAlgorithmName.SHA384, EcdsaSignatureFormat.Rfc4754)),
                "1.3.132.0.35" => ("ES512", SignatureSpec.Ecdsa(HashAlgorithmName.SHA512, EcdsaSignatureFormat.Rfc4754)),
                _ => null,
            },
            _ => null,
        };
        return choice is { } c && key.Supports(c.Item2) ? c : null;
    }

    /// <summary>The JWK of a public key, with its members in the lexicographic order RFC 7638 §3.2 fixes for the thumbprint input.</summary>
    internal static string Jwk(PublicKeyInfo key)
    {
        switch (key.KeyAlgorithm)
        {
            case KeyAlgorithm.Rsa:
                {
                    using RSA rsa = key.ToRsa();
                    RSAParameters p = rsa.ExportParameters(false);
                    return $"{{\"e\":\"{Base64Url.Encode(p.Exponent!)}\",\"kty\":\"RSA\",\"n\":\"{Base64Url.Encode(p.Modulus!)}\"}}";
                }

            case KeyAlgorithm.EllipticCurve:
                {
                    string crv = key.CurveOid switch
                    {
                        "1.2.840.10045.3.1.7" => "P-256",
                        "1.3.132.0.34" => "P-384",
                        "1.3.132.0.35" => "P-521",
                        _ => throw new EnrollmentException(EnrollmentFailure.NotSupported, "ACME accounts use the NIST curves P-256, P-384 and P-521 (RFC 8555 §6.2)"),
                    };
                    using ECDsa ec = key.ToECDsa();
                    ECParameters p = ec.ExportParameters(false);
                    return $"{{\"crv\":\"{crv}\",\"kty\":\"EC\",\"x\":\"{Base64Url.Encode(p.Q.X!)}\",\"y\":\"{Base64Url.Encode(p.Q.Y!)}\"}}";
                }

            case KeyAlgorithm.Ed25519:
                // RFC 8037 §2: an OKP key holds the 32-byte public key in x.
                return $"{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{Base64Url.Encode(key.KeyBits.Span)}\"}}";
            default:
                throw new EnrollmentException(EnrollmentFailure.NotSupported, $"ACME does not take {key.KeyAlgorithm} keys: use RSA, ECDSA P-256/384/521 or Ed25519");
        }
    }

    /// <summary>The RFC 7638 thumbprint (SHA-256 over the canonical JWK), base64url.</summary>
    internal static string Thumbprint(PublicKeyInfo key) => Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(Jwk(key))));

    /// <summary>Signs a flattened JWS. <paramref name="payload"/> null is the empty payload of POST-as-GET (RFC 8555 §6.3); the empty string payload is not the same thing.</summary>
    internal static async ValueTask<byte[]> SignAsync(ISigningKey key, string url, string? nonce, Uri? kid, string? payload, CancellationToken cancellationToken)
    {
        (string alg, SignatureSpec spec) = AlgorithmFor(key) ?? throw new EnrollmentException(EnrollmentFailure.NotSupported, $"ACME does not take {key.PublicKey} keys here: use RSA, ECDSA P-256/384/521 or Ed25519");
        string header = ProtectedHeader(alg, url, nonce, kid is null ? Jwk(key.PublicKey) : null, kid);
        string protectedPart = Base64Url.Encode(Encoding.UTF8.GetBytes(header));
        string payloadPart = payload is null ? string.Empty : Base64Url.Encode(Encoding.UTF8.GetBytes(payload));
        byte[] signature = await key.SignAsync(Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart), spec, cancellationToken).ConfigureAwait(false);
        return Flattened(protectedPart, payloadPart, Base64Url.Encode(signature));
    }

    /// <summary>The HS256 JWS of an external account binding (RFC 8555 §7.3.4): the protected header names the key id and the newAccount URL, the payload is the account JWK, and there is no nonce.</summary>
    internal static byte[] SignHmac(ReadOnlySpan<byte> macKey, string keyId, string url, string payloadJson)
    {
        string protectedPart = Base64Url.Encode(Encoding.UTF8.GetBytes(ProtectedHeader("HS256", url, null, null, null, keyId)));
        string payloadPart = Base64Url.Encode(Encoding.UTF8.GetBytes(payloadJson));
        byte[] mac = HMACSHA256.HashData(macKey, Encoding.ASCII.GetBytes(protectedPart + "." + payloadPart));
        return Flattened(protectedPart, payloadPart, Base64Url.Encode(mac));
    }

    /// <summary>A JWS signed with a key and the given protected header, with no nonce: the inner object of an account key change (RFC 8555 §7.3.5).</summary>
    internal static async ValueTask<byte[]> SignInnerAsync(ISigningKey key, string url, string payload, CancellationToken cancellationToken) =>
        await SignAsync(key, url, null, null, payload, cancellationToken).ConfigureAwait(false);

    private static string ProtectedHeader(string alg, string url, string? nonce, string? jwk, Uri? kid, string? keyIdLiteral = null)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteString("alg", alg);
            if (jwk is not null)
            {
                w.WritePropertyName("jwk");
                using JsonDocument d = JsonDocument.Parse(jwk);
                d.RootElement.WriteTo(w);
            }

            if (kid is not null)
            {
                w.WriteString("kid", kid.AbsoluteUri);
            }

            if (keyIdLiteral is not null)
            {
                w.WriteString("kid", keyIdLiteral);
            }

            if (nonce is not null)
            {
                w.WriteString("nonce", nonce);
            }

            w.WriteString("url", url);
            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private static byte[] Flattened(string protectedPart, string payloadPart, string signaturePart)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteString("protected", protectedPart);
            w.WriteString("payload", payloadPart);
            w.WriteString("signature", signaturePart);
            w.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }
}
