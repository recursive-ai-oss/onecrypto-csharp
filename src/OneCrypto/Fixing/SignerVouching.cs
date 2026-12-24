using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

// Whose signature a re-sign fix may stand behind. A signature that verifies shows only that somebody holds a key (RFC 5652 §5.6 verifies the signature with the
// signer's public key and says nothing about who that is), so the answer rests on certificates the caller supplied and on nothing read from the file. Also compiled
// into the PDF package.
internal static class SignerVouching
{
    // RFC 5280 §4.2.1.12 and RFC 9336 §3.2: the purposes under which a CA lets a key sign documents and messages.
    private static readonly string[] s_contentPurposes =
    [
        "2.5.29.37.0", // anyExtendedKeyUsage
        "1.3.6.1.5.5.7.3.4", // emailProtection
        "1.3.6.1.5.5.7.3.36", // documentSigning
    ];

    /// <summary>
    /// True when <paramref name="signer"/>, the certificate a good signature verified with, holds the public key of the new signer or of a voucher, or was issued
    /// directly by a voucher that is a CA (RFC 5280 §4.2.1.9, §4.2.1.3) and is for signing content.
    /// </summary>
    public static bool Vouches(Certificate? signer, Certificate newSigner, IReadOnlyList<Certificate> vouchers, CryptoPolicy policy)
    {
        if (signer is null)
        {
            return false;
        }

        try
        {
            if (signer.PublicKey.Equals(newSigner.PublicKey))
            {
                return true;
            }

            foreach (Certificate v in vouchers)
            {
                if (signer.PublicKey.Equals(v.PublicKey) || IssuedBy(signer, v, policy))
                {
                    return true;
                }
            }
        }
        catch (X509ParseException)
        {
            return false;
        }

        return false;
    }

    /// <summary>
    /// True when the caller's CA, asked to issue the new signer's certificate, may take the names of <paramref name="signer"/>: an end-entity certificate that the caller
    /// named as it is, or that a named CA issued directly. A matching key alone is not enough here, because it says nothing about the names beside it.
    /// </summary>
    public static bool NamesMayBeCertified(Certificate? signer, IReadOnlyList<Certificate> vouchers, CryptoPolicy policy)
    {
        if (signer is null)
        {
            return false;
        }

        try
        {
            return signer.BasicConstraints is not { IsCA: true } && vouchers.Any(v => signer.Equals(v) || IssuedBy(signer, v, policy));
        }
        catch (X509ParseException)
        {
            return false;
        }
    }

    /// <summary>True when the request leaves the new signer to be made and names a CA to issue its certificate.</summary>
    public static bool CaIssuesSigner(FixRequest r) =>
        r.SignerCertificate is null && r.SignerKey is null && (r.CaCertificate is not null || r.CaKey is not null);

    /// <summary>The refusal when no signature gives the caller's CA names to certify. Forcing does not lift it.</summary>
    public static FixException NoNamesToCertify(string path, string signedBy) => new(
        FixFailure.InvalidOriginal,
        $"'{path}': The CA is not asked to issue the new signer's certificate: no signature here is good and from an end-entity signer you vouched for by its own certificate (not another on the same key; a certificate marked as a CA does not count) or by the CA that issued it directly. Signed by: {signedBy}. Name one of those with --verify-cert (VerifyCertificates), or give the new signer yourself with --signer-cert and --signer-key. --force does not change this.");

    // A CA certifies servers, devices and time-stamping services too: naming it vouches for those of its certificates that are for signing content. The key usage,
    // when present, allows digitalSignature or nonRepudiation (RFC 5280 §4.2.1.3), and the extended key usage, when present, a purpose above.
    private static bool SignsContent(Certificate certificate) =>
        (certificate.KeyUsage is not { } usage || (usage.Usages & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation)) != 0)
        && (certificate.ExtendedKeyUsage is not { } extended || extended.Purposes.Any(static p => s_contentPurposes.Contains(p)));

    private static bool IssuedBy(Certificate signer, Certificate ca, CryptoPolicy policy) =>
        SignsContent(signer)
        && ca.BasicConstraints is { IsCA: true }
        && (ca.KeyUsage is not { } usage || usage.Usages.HasFlag(KeyUsages.KeyCertSign))
        && signer.Issuer.Matches(ca.Subject)
        // Judged as of issuance: an expired certificate is the usual thing to move away from.
        && signer.VerifySignature(ca.PublicKey, policy, signer.NotBefore).IsValid;

    /// <summary>
    /// The certificates the files of <see cref="FixRequest.VerifyCertificates"/> name. A file that holds an end-entity certificate (a chain or a PKCS #12 file) names
    /// that certificate, so only its end-entity certificates count; the CA certificates beside it vouch only when a file holds nothing else. An OpenPGP key file is
    /// left to the OpenPGP fix: one list serves a batch of both kinds.
    /// </summary>
    public static IReadOnlyList<Certificate> Load(FixRequest r)
    {
        var all = new List<Certificate>();
        foreach (string path in r.VerifyCertificates)
        {
            byte[] data = File.ReadAllBytes(path);
            CryptoLoadException? error;
            if (Crypto.TryLoad(data, out LoadedItems? items, out error, r.Password) && items is not null)
            {
                using (items)
                {
                    if (items.Certificates.Count > 0)
                    {
                        // A malformed basicConstraints counts as end-entity: the file then vouches for less.
                        List<Certificate> ends = [.. items.Certificates.Where(static c => !(c.TryGetExtension(out BasicConstraints? bc) && bc?.IsCA == true))];
                        all.AddRange(ends.Count > 0 ? ends : items.Certificates);
                        continue;
                    }
                }
            }

            if (!IsOpenPgpKey(data))
            {
                throw new FixException(FixFailure.MissingInput, $"'{path}' (--verify-cert) holds no certificate that can be read{(error is null ? "." : ": " + error.Message)}");
            }
        }

        return all;
    }

    // An armored key block, or a binary Public-Key or Secret-Key packet with a known version (RFC 9580 §4.2, §5.5).
    private static bool IsOpenPgpKey(ReadOnlySpan<byte> data)
    {
        if (IsBinaryAsn1(data))
        {
            return false;
        }

        if (data.IndexOf("-----BEGIN PGP P"u8) >= 0)
        {
            return true;
        }

        if (data.Length < 8 || (data[0] & 0x80) == 0)
        {
            return false;
        }

        bool current = (data[0] & 0x40) != 0;
        int tag = current ? data[0] & 0x3F : (data[0] >> 2) & 0x0F;
        int header = current ? data[1] < 192 ? 2 : data[1] < 224 ? 3 : 6 : 1 + (1 << (data[0] & 3));
        return tag is 5 or 6 && header < data.Length && data[header] is >= 2 and <= 6;
    }

    /// <summary>
    /// True for a binary ASN.1 structure: it starts with SEQUENCE and its first octets hold a control octet, which text does not. Such a file is what it is: a
    /// BEGIN line inside it is part of one of its fields, not a text block (RFC 7468 §2 defines the textual encoding of a file of text).
    /// </summary>
    public static bool IsBinaryAsn1(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || data[0] != 0x30)
        {
            return false;
        }

        foreach (byte b in data[..Math.Min(data.Length, 64)])
        {
            if (b is < 0x09 or (> 0x0D and < 0x20 and not 0x1B))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>How a refusal and a forced report name a signer.</summary>
    public static string Name(Certificate certificate)
    {
        string hash = Convert.ToHexStringLower(SHA256.HashData(certificate.Encoded.Span));
        try
        {
            return $"\"{certificate.Subject}\", certificate SHA-256 {hash}";
        }
        catch (X509ParseException)
        {
            return $"certificate SHA-256 {hash}";
        }
    }
}
