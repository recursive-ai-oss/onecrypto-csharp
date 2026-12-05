using System.Linq;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>Choices for <see cref="CertificateFix.Reissue"/>.</summary>
public sealed class ReissueOptions
{
    /// <summary>The CA that issues the replacement. When null and the old certificate is not self-issued, the fix writes a PKCS #10 request for the user to submit; when null and it is self-issued, the replacement is self-signed.</summary>
    public CertificateAuthority? Authority { get; init; }

    /// <summary>The time the replacement starts and the reference for every check. Required: nothing here reads the clock.</summary>
    public required DateTimeOffset Now { get; init; }

    /// <summary>The replacement's validity; null keeps the length of the old certificate's (shortened if the CA's own certificate ends sooner).</summary>
    public TimeSpan? Validity { get; init; }

    /// <summary>The policy that judges the new key and, for self-signed output, the signature; null is <see cref="CryptoPolicy.Standard"/>.</summary>
    public CryptoPolicy? Policy { get; init; }

    /// <summary>Make a self-signed certificate even when the old one was issued by another CA (a new signer for a signed artefact, which no CA has vouched for).</summary>
    public bool SelfSigned { get; init; }

    /// <summary>A key the caller already generated for the new certificate; null generates one for the target.</summary>
    public FixKey? Key { get; init; }
}

/// <summary>Replaces certificates that depend on quantum-vulnerable keys with ones on post-quantum keys.</summary>
public static class CertificateFix
{
    // RFC 5280 §4.2: these are written fresh for the new key and issuer (or carried in their own field below), so they are not copied.
    private static readonly HashSet<string> s_notCopied =
    [
        "2.5.29.19", // basicConstraints: rebuilt from the profile
        "2.5.29.15", // keyUsage
        "2.5.29.37", // extKeyUsage
        "2.5.29.17", // subjectAltName
        "2.5.29.14", // subjectKeyIdentifier: tied to the old key
        "2.5.29.35", // authorityKeyIdentifier: tied to the issuer
        "1.3.6.1.5.5.7.1.1", // authorityInfoAccess: the new issuer writes its own
        "2.5.29.31", // cRLDistributionPoints
        "2.5.29.46", // freshestCRL
        "1.3.6.1.4.1.11129.2.4.2", // embedded SCT list: signs the old certificate's contents
        "1.3.6.1.4.1.11129.2.4.3", // precertificate poison
    ];

    /// <summary>
    /// Replaces <paramref name="old"/> with a certificate for a new key of <paramref name="target"/>. The subject, subject alternative names, key usage (narrowed to what the new
    /// algorithm allows), extended key usage, basic constraints, certificate policies and the remaining extensions carry over (RFC 5280 §4.1–4.2); the validity keeps its length.
    /// </summary>
    /// <remarks>
    /// With <see cref="ReissueOptions.Authority"/> the CA signs the new certificate. Without it, a self-issued certificate becomes a new self-signed one, and any other certificate
    /// gets a PKCS #10 request (RFC 2986) with the same subject and extensions. A key-encapsulation key cannot sign a request, so for an encryption certificate from an outside CA
    /// only the key is written and the result says to enrol through a protocol that proves possession another way. The old certificate and key are never touched.
    /// Files: <c>certificate</c> (PEM), <c>request</c> (PEM) and <c>private-key</c> (unencrypted PKCS #8 PEM).
    /// </remarks>
    /// <exception cref="FixException"><see cref="FixFailure.UnsupportedTarget"/> when the target does not suit the certificate's use or <see cref="FixFailure.MissingInput"/>.</exception>
    /// <exception cref="IssuanceException">The CA refuses the request.</exception>
    public static FixResult Reissue(Certificate old, FixTarget target, ReissueOptions options)
    {
        ArgumentNullException.ThrowIfNull(old);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(options);
        try
        {
            return ReissueCore(old, target, options);
        }
        catch (X509ParseException e)
        {
            // The old certificate is received data: an extension that cannot be read is a refusal with a reason, not a crash.
            throw new FixException(FixFailure.UnsupportedInput, "The certificate has an extension that cannot be read, so it is not reissued: " + e.Message);
        }
    }

    private static FixResult ReissueCore(Certificate old, FixTarget target, ReissueOptions options)
    {
        CryptoPolicy policy = options.Policy ?? CryptoPolicy.Standard;
        if (target.Kind == FixTargetKind.Same)
        {
            throw new FixException(FixFailure.UnsupportedTarget, "Renewing with the same algorithm needs the old private key's algorithm; name the algorithm to move to.");
        }

        KeyUsages ku = old.KeyUsage?.Usages ?? KeyUsages.None;
        bool isCa = old.BasicConstraints?.IsCA == true;
        bool encryptionOnly = ku != KeyUsages.None && (ku & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation | KeyUsages.KeyCertSign | KeyUsages.CrlSign)) == 0;
        if (target.IsEncryption && (isCa || !encryptionOnly))
        {
            throw new FixException(FixFailure.UnsupportedTarget, $"{target.Name} is an encryption algorithm, but this certificate is used for signing (key usage {ku}). Choose ml-dsa-44, ml-dsa-65 or ml-dsa-87.");
        }

        if (target.IsSignature && encryptionOnly)
        {
            throw new FixException(FixFailure.UnsupportedTarget, $"{target.Name} is a signature algorithm, but this certificate is only for encryption (key usage {ku}). Choose ml-kem-768 or x25519-ml-kem-768.");
        }

        var result = new FixResult("reissue");
        FixKey key = options.Key ?? FixKeys.Generate(target);
        try
        {
            if (options.Key is not null && options.Key.Target != target)
            {
                throw new FixException(FixFailure.UnsupportedTarget, $"The supplied key is {options.Key.Target.Name}, not {target.Name}.");
            }

            result.AddFile("private-key", System.Text.Encoding.ASCII.GetBytes(key.ToPem()), $"A new {target.Name} private key (unencrypted PKCS #8): store it as carefully as the one it replaces.");

            TimeSpan validity = options.Validity ?? (old.NotAfter - old.NotBefore);
            KeyUsages newUsage = NarrowUsage(ku, target, isCa);
            List<Extension> carried = [.. old.Extensions.Where(e => !s_notCopied.Contains(e.Oid))];
            IReadOnlyList<GeneralName> names = old.SubjectAlternativeName?.Names ?? [];

            if (options.Authority is { } ca)
            {
                var profile = new CertificateProfile
                {
                    Name = "reissue",
                    IsCa = isCa,
                    MaxPathLength = old.BasicConstraints?.PathLengthConstraint,
                    KeyUsages = newUsage,
                    ExtendedKeyUsages = old.ExtendedKeyUsage?.Purposes ?? [],
                    ExtendedKeyUsageCritical = old.Extensions.FirstOrDefault(static e => e.Oid == "2.5.29.37")?.Critical == true,
                    AllowedSubjectAlternativeNames = [.. Enum.GetValues<GeneralNameKind>()],
                    MaxValidity = validity,
                };
                var issue = new CertificateIssueOptions
                {
                    Profile = profile,
                    NotBefore = options.Now,
                    Validity = LimitedBy(validity, options.Now, ca.Certificate, result),
                    SubjectAlternativeNames = names,
                    PathLength = isCa ? old.BasicConstraints?.PathLengthConstraint : null,
                    AdditionalExtensions = carried,
                };
                Certificate fresh = ca.Issue(key.PublicKey, old.Subject, issue);
                result.AddFile("certificate", System.Text.Encoding.ASCII.GetBytes(fresh.ToPem()), $"A new certificate for the same subject on a {target.Name} key, issued by '{ca.Certificate.Subject}', valid {fresh.NotBefore:u} to {fresh.NotAfter:u}.");
                result.Add(FixAction.Kept, "old-certificate", "The old certificate and key are unchanged and stay valid until they expire or are revoked.");
                return result;
            }

            if (old.IsSelfIssued || options.SelfSigned)
            {
                if (!target.IsSignature)
                {
                    throw new FixException(FixFailure.UnsupportedTarget, $"A self-signed certificate needs a signature algorithm; {target.Name} cannot sign.");
                }

                var o = new CertificateOptions
                {
                    Subject = old.Subject,
                    NotBefore = options.Now,
                    NotAfter = options.Now + validity,
                    Extensions = [.. NewExtensions(old, newUsage, names), .. carried],
                };
                X509Signer signer = X509Signer.FromKey(key.Signing!);
                Certificate fresh = CertificateBuilder.CreateSelfSigned(o, signer, policy);
                result.AddFile("certificate", System.Text.Encoding.ASCII.GetBytes(fresh.ToPem()), $"A new self-signed certificate for the same subject on a {target.Name} key, valid {fresh.NotBefore:u} to {fresh.NotAfter:u}. Anything that trusted the old one must be given this one.");
                result.Add(FixAction.Kept, "old-certificate", "The old certificate is unchanged.");
                return result;
            }

            if (!target.IsSignature)
            {
                result.Add(FixAction.Skipped, "request", $"A {target.Name} key cannot sign a PKCS #10 request, so there is no proof of possession to put in one. Give the new public key to your CA through an enrolment protocol that proves possession another way, or pass --ca and --ca-key to issue it here.");
                return result;
            }

            var csrOptions = new CertificateSigningRequestOptions
            {
                Subject = old.Subject,
                Extensions = NewExtensions(old, newUsage, names),
            };
            X509Signer csrSigner = X509Signer.FromKey(key.Signing!);
            CertificateSigningRequest csr = CertificateSigningRequestBuilder.Create(csrOptions, csrSigner, policy);
            result.AddFile("request", System.Text.Encoding.ASCII.GetBytes(csr.ToPem()), $"A PKCS #10 request for the same subject and extensions on a {target.Name} key; submit it to the CA that issued the old certificate. Automatic enrolment (ACME) is not part of this command.");
            result.Add(FixAction.Kept, "old-certificate", "The old certificate is unchanged.");
            return result;
        }
        finally
        {
            if (options.Key is null)
            {
                key.Dispose();
            }
        }
    }

    private static TimeSpan LimitedBy(TimeSpan validity, DateTimeOffset start, Certificate ca, FixResult result)
    {
        TimeSpan room = ca.NotAfter - start;
        if (room > validity)
        {
            return validity;
        }

        // RFC 5280 §6.1.3(a)(2): a certificate cannot outlive the one that issues it.
        result.Add(FixAction.Skipped, "validity", $"The new certificate is shortened to {room.TotalDays:0} days because the CA certificate ends on {ca.NotAfter:u}.");
        return room;
    }

    private static List<Extension> NewExtensions(Certificate old, KeyUsages usage, IReadOnlyList<GeneralName> names)
    {
        var list = new List<Extension>();
        if (old.BasicConstraints is { } bc)
        {
            list.Add(Extension.Create(bc, critical: true));
        }

        if (usage != KeyUsages.None)
        {
            list.Add(Extension.Create(new KeyUsageExtension(usage), critical: true));
        }

        if (old.ExtendedKeyUsage is { } eku)
        {
            list.Add(Extension.Create(eku, old.Extensions.FirstOrDefault(static e => e.Oid == "2.5.29.37")?.Critical == true));
        }

        if (names.Count > 0)
        {
            list.Add(Extension.Create(new SubjectAlternativeName([.. names]), critical: old.Subject.Rdns.Count == 0));
        }

        return list;
    }

    // RFC 9881 §5 (ML-DSA) and RFC 9935 §5 (ML-KEM) list the key usages their keys may carry; the classical ones that cannot apply are dropped.
    private static KeyUsages NarrowUsage(KeyUsages old, FixTarget target, bool isCa)
    {
        if (target.IsEncryption)
        {
            return KeyUsages.KeyEncipherment;
        }

        KeyUsages allowed = KeyUsages.DigitalSignature | KeyUsages.NonRepudiation | KeyUsages.KeyCertSign | KeyUsages.CrlSign;
        KeyUsages kept = old & allowed;
        if (kept == KeyUsages.None)
        {
            kept = isCa ? KeyUsages.KeyCertSign | KeyUsages.CrlSign : KeyUsages.DigitalSignature;
        }

        return kept;
    }
}
