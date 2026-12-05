using System.Linq;
using System.Net;
using System.Numerics;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto;

/// <summary>What a certificate issued through <see cref="Pki"/> is for. It picks the certificate profile (key usage, extended key usage, names, longest validity).</summary>
public enum PkiCertificateKind
{
    /// <summary>A TLS server: digital signature, server authentication, DNS names or IP addresses (<see cref="CertificateProfile.TlsServer"/>).</summary>
    TlsServer = 0,

    /// <summary>A TLS client: digital signature, client authentication (<see cref="CertificateProfile.TlsClient"/>).</summary>
    TlsClient = 1,

    /// <summary>A signer of mail, documents and code: digital signature and non-repudiation, e-mail protection (<see cref="CertificateProfile.SMime"/>).</summary>
    Signer = 2,

    /// <summary>A recipient of encrypted mail and files: the key can decrypt (key encipherment), e-mail protection.</summary>
    Encryption = 3,

    /// <summary>A time-stamp authority: digital signature, and the critical time-stamping extended key usage RFC 3161 §2.3 requires (<see cref="CertificateProfile.TimeStamping"/>).</summary>
    TimeStamping = 4,
}

/// <summary>
/// The happy path for certificates: a development CA, certificates from it, requests, revocation and chain validation, one call each.
/// The algorithms come from the <see cref="CryptoPolicy"/> you pass (<see cref="CryptoPolicy.Standard"/> when null), so the same code
/// makes hybrid post-quantum keys under <c>Standard</c> and ML-DSA-87 / ML-KEM-1024 under <see cref="CryptoPolicy.Cnsa2"/>, and
/// classical ones under <see cref="CryptoPolicy.Permissive"/> (use that for certificates that today's TLS stacks and browsers must accept).
/// Every call that needs the time takes a <see cref="TimeProvider"/>, <see cref="TimeProvider.System"/> when null.
/// Drop to <see cref="CertificateAuthority"/>, <see cref="CertificateBuilder"/> and <see cref="PathValidator"/> to choose algorithms, extensions or validity.
/// </summary>
public static class Pki
{
    /// <summary>How long a dev CA's root certificate lasts: ten years, well inside the 25 years the root profile allows.</summary>
    private static readonly TimeSpan RootValidity = TimeSpan.FromDays(3650);

    /// <summary>
    /// Creates a self-signed root CA with a new key, for development and internal use (the equivalent of <c>mkcert</c> or <c>step certificate create --profile root-ca</c>).
    /// </summary>
    /// <param name="commonName">The CA's common name, for example <c>Dev CA</c>.</param>
    /// <param name="policy">Chooses the key's algorithm and judges it; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the start of validity; the system clock when null. The certificate is valid for ten years from then.</param>
    /// <returns>The CA's certificate and key. Dispose it when done; save it with <see cref="PkiIdentity.ToPkcs12(string)"/>.</returns>
    /// <exception cref="Policy.PolicyViolationException">The policy refuses the key or signature algorithm.</exception>
    public static PkiIdentity CreateCa(string commonName, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(commonName);
        policy ??= CryptoPolicy.Standard;
        DateTimeOffset now = Now(time);
        (ISigningKey key, PrivateKeyInfo info) = NewSigningKey(policy);
        try
        {
            CertificateAuthority ca = CertificateAuthority.CreateRoot(Name(commonName), X509Signer.FromKey(key), now, RootValidity, new CertificateAuthorityOptions { Policy = policy });
            return new PkiIdentity(ca.Certificate, [], key, info);
        }
        catch
        {
            key.Dispose();
            info.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Issues a TLS server certificate with a new key. The names are DNS names or IP addresses; the first is also the subject's common name.
    /// The certificate lasts as long as the server profile allows at that date (398 days, less as the industry's schedule shortens it), and never past the CA certificate.
    /// </summary>
    /// <param name="ca">The issuing CA, from <see cref="CreateCa"/> or <see cref="PkiIdentity.Load"/>.</param>
    /// <param name="name">A DNS name or an IP address, for example <c>localhost</c> or <c>127.0.0.1</c>.</param>
    /// <param name="policy">Chooses the key's algorithm and judges the issuance; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate with its key; <see cref="PkiIdentity.Chain"/> holds the CA's certificate.</returns>
    /// <exception cref="IssuanceException">The profile refuses the request (a name that is not allowed, validity outside the profile).</exception>
    public static PkiIdentity IssueTlsServer(PkiIdentity ca, string name, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        IssueTlsServer(ca, [name], policy, time);

    /// <summary>As <see cref="IssueTlsServer(PkiIdentity, string, CryptoPolicy?, TimeProvider?)"/>, for several names (DNS names and IP addresses) on one certificate.</summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="names">At least one name; the first is the common name.</param>
    /// <param name="policy">Chooses the key's algorithm and judges the issuance; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate with its key.</returns>
    /// <exception cref="ArgumentException">No names.</exception>
    public static PkiIdentity IssueTlsServer(PkiIdentity ca, IReadOnlyList<string> names, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(names);
        if (names.Count == 0)
        {
            throw new ArgumentException("A server certificate needs at least one name.", nameof(names));
        }

        return IssueWithNewKey(ca, PkiCertificateKind.TlsServer, names[0], [.. names.Select(NameFor)], policy, time);
    }

    /// <summary>Issues a TLS client certificate with a new key. A name with an <c>@</c> also becomes an e-mail address name.</summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="name">The common name, for example a user or device name or an e-mail address.</param>
    /// <param name="policy">Chooses the key's algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate with its key.</returns>
    public static PkiIdentity IssueTlsClient(PkiIdentity ca, string name, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        IssueWithNewKey(ca, PkiCertificateKind.TlsClient, name, name.Contains('@', StringComparison.Ordinal) ? [GeneralName.Email(name)] : [], policy, time);

    /// <summary>
    /// Issues a certificate for signing mail, documents and files (CMS and PDF signatures) with a new key.
    /// </summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="email">The signer's e-mail address; it is the common name and the e-mail address name.</param>
    /// <param name="policy">Chooses the key's algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate with its key.</returns>
    public static PkiIdentity IssueSigner(PkiIdentity ca, string email, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        IssueWithNewKey(ca, PkiCertificateKind.Signer, email, [GeneralName.Email(email)], policy, time);

    /// <summary>
    /// Issues a certificate to encrypt to (a recipient for <see cref="Cms.Encrypt(ReadOnlySpan{byte}, Certificate, CryptoPolicy?)"/>), with a new key
    /// established for decryption: hybrid X25519 with ML-KEM-768 under <c>Standard</c>, ML-KEM-1024 under <c>Cnsa2</c>, RSA-3072 under <c>Permissive</c>.
    /// </summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="email">The recipient's e-mail address; it is the common name and the e-mail address name.</param>
    /// <param name="policy">Chooses the key's algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate with its key.</returns>
    public static PkiIdentity IssueEncryption(PkiIdentity ca, string email, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        IssueWithNewKey(ca, PkiCertificateKind.Encryption, email, [GeneralName.Email(email)], policy, time);

    /// <summary>Issues a certificate for a time-stamp authority with a new key, to run a <see cref="TimeStampAuthority"/> of your own (for tests, or an internal service).</summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="name">The authority's common name.</param>
    /// <param name="policy">Chooses the key's algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate with its key.</returns>
    public static PkiIdentity IssueTimeStamping(PkiIdentity ca, string name, CryptoPolicy? policy = null, TimeProvider? time = null) =>
        IssueWithNewKey(ca, PkiCertificateKind.TimeStamping, name, [], policy, time);

    /// <summary>
    /// Creates a certificate request (PKCS #10) for a signing key you hold, signed by that key as proof of possession, with the names as a subject alternative name request.
    /// </summary>
    /// <param name="key">The key the certificate will certify; any backend (in memory, operating system, token, agent).</param>
    /// <param name="commonName">The subject's common name.</param>
    /// <param name="names">DNS names, IP addresses or e-mail addresses to request; none is fine.</param>
    /// <param name="policy">Judges the request's signature algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The request.</returns>
    public static CertificateSigningRequest CreateCsr(ISigningKey key, string commonName, IEnumerable<string>? names = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(commonName);
        GeneralName[] general = [.. (names ?? []).Select(NameFor)];
        return CertificateSigningRequestBuilder.Create(CsrOptions(commonName, general), X509Signer.FromKey(key), policy ?? CryptoPolicy.Standard);
    }

    /// <summary>Creates a new signing key by the policy and a certificate request for it. The key is returned as PKCS #8 so that it can be saved; see <see cref="CreateCsr(ISigningKey, string, IEnumerable{string}?, CryptoPolicy?, TimeProvider?)"/>.</summary>
    /// <param name="commonName">The subject's common name.</param>
    /// <param name="names">DNS names, IP addresses or e-mail addresses to request; none is fine.</param>
    /// <param name="privateKey">The new private key. Dispose it when done.</param>
    /// <param name="policy">Chooses the key's algorithm; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The request.</returns>
    public static CertificateSigningRequest CreateCsr(string commonName, IEnumerable<string>? names, out PrivateKeyInfo privateKey, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        policy ??= CryptoPolicy.Standard;
        (ISigningKey key, PrivateKeyInfo info) = NewSigningKey(policy);
        try
        {
            CertificateSigningRequest csr = CreateCsr(key, commonName, names, policy, time);
            privateKey = info;
            return csr;
        }
        catch
        {
            info.Dispose();
            throw;
        }
        finally
        {
            key.Dispose();
        }
    }

    /// <summary>
    /// Issues a certificate for a request. The request's signature must verify (the requester holds the key); names come from the request.
    /// The certificate profile and longest validity come from <paramref name="kind"/>.
    /// </summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="request">The request.</param>
    /// <param name="kind">What the certificate is for.</param>
    /// <param name="policy">Judges the CA's signature; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="IssuanceException">The request's signature does not verify, or the profile refuses it.</exception>
    public static Certificate Issue(PkiIdentity ca, CertificateSigningRequest request, PkiCertificateKind kind = PkiCertificateKind.TlsServer, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        DateTimeOffset now = Now(time);
        CertificateProfile profile = ProfileOf(kind);
        return Authority(ca, policy).Issue(request, new CertificateIssueOptions { Profile = profile, NotBefore = now, Validity = Lifetime(ca, profile, now) });
    }

    /// <summary>
    /// Makes a certificate revocation list that revokes <paramref name="certificates"/> (RFC 5280 §5). It is a complete list for the CA: pass every
    /// certificate you have revoked so far. The list is valid for seven days from now and its number is the issue time in seconds, so that a later list always has a higher number.
    /// </summary>
    /// <param name="ca">The issuing CA.</param>
    /// <param name="certificates">The revoked certificates, which the CA must have issued.</param>
    /// <param name="reason">The reason recorded for them all; <see cref="RevocationReason.Unspecified"/> by default.</param>
    /// <param name="policy">Judges the CA's signature; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock; the system clock when null.</param>
    /// <returns>The CRL.</returns>
    /// <exception cref="ArgumentException">A certificate was not issued by this CA.</exception>
    public static CertificateRevocationList Revoke(PkiIdentity ca, IEnumerable<Certificate> certificates, RevocationReason reason = RevocationReason.Unspecified, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        DateTimeOffset now = Now(time);
        Certificate[] list = [.. certificates];
        foreach (Certificate c in list)
        {
            if (!c.Issuer.Matches(ca.Certificate.Subject))
            {
                throw new ArgumentException("A certificate to revoke was not issued by this CA.", nameof(certificates));
            }
        }

        return Authority(ca, policy).IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = now,
            NextUpdate = now.AddDays(7),
            Number = new BigInteger(now.ToUnixTimeSeconds()),
            Revoked = [.. list.Select(c => new RevokedCertificateInfo(c.SerialNumberValue, now, reason))],
        });
    }

    /// <summary>
    /// Validates a certificate chain (RFC 5280 §6) against the trust anchors you supply, at the time you supply. The result is the validator's full report:
    /// the verdict, the path, and one result per rule. Without revocation data the report says revocation is unknown: <see cref="ValidationReport.Outcome"/> is
    /// <see cref="VerificationOutcome.RevocationUnknown"/>, never <see cref="VerificationOutcome.Valid"/>, and <see cref="ValidationReport.RevocationSummary"/> says why.
    /// <see cref="ValidationReport.IsValid"/> keeps its path-only meaning; use <see cref="ValidationReport.Outcome"/> for the answer.
    /// Pass CRLs to the overload to settle revocation offline.
    /// </summary>
    /// <param name="certificate">The certificate to check.</param>
    /// <param name="trusted">The trust anchors, for example a dev CA's root. Only these are trusted.</param>
    /// <param name="intermediates">Untrusted certificates that may help build the path.</param>
    /// <param name="policy">Judges every algorithm on the path; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>The report.</returns>
    public static ValidationReport Validate(Certificate certificate, IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates = null, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(trusted);
        return PathValidator.Validate(certificate, new ValidationOptions
        {
            TrustAnchors = [.. trusted.Select(TrustAnchor.FromCertificate)],
            Intermediates = [.. intermediates ?? []],
            ReferenceTime = Now(time),
            Policy = policy ?? CryptoPolicy.Standard,
        });
    }

    /// <summary>
    /// Like <see cref="Validate(Certificate, IEnumerable{Certificate}, IEnumerable{Certificate}?, CryptoPolicy?, TimeProvider?)"/>, with CRLs that settle revocation offline
    /// (for example from <see cref="Revoke"/>). A certificate on the path that no CRL covers leaves the outcome <see cref="VerificationOutcome.RevocationUnknown"/>.
    /// </summary>
    /// <param name="certificate">The certificate to check.</param>
    /// <param name="trusted">The trust anchors. Only these are trusted.</param>
    /// <param name="intermediates">Untrusted certificates that may help build the path; may be null.</param>
    /// <param name="crls">The CRLs to judge revocation by, at the reference time. Nothing is fetched.</param>
    /// <param name="policy">Judges every algorithm on the path; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock for the reference time; the system clock when null.</param>
    /// <returns>The report.</returns>
    public static ValidationReport Validate(Certificate certificate, IEnumerable<Certificate> trusted, IEnumerable<Certificate>? intermediates, IEnumerable<CertificateRevocationList> crls, CryptoPolicy? policy = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(trusted);
        ArgumentNullException.ThrowIfNull(crls);
        return PathValidator.Validate(certificate, new ValidationOptions
        {
            TrustAnchors = [.. trusted.Select(TrustAnchor.FromCertificate)],
            Intermediates = [.. intermediates ?? []],
            ReferenceTime = Now(time),
            Policy = policy ?? CryptoPolicy.Standard,
            Revocation = new RevocationData { Crls = [.. crls] },
            RevocationRequired = RevocationScope.AllCertificates,
            UnknownRevocationIsFatal = false,
        });
    }

    private static PkiIdentity IssueWithNewKey(PkiIdentity ca, PkiCertificateKind kind, string commonName, GeneralName[] names, CryptoPolicy? policy, TimeProvider? time)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(commonName);
        policy ??= CryptoPolicy.Standard;
        DateTimeOffset now = Now(time);
        CertificateProfile profile = ProfileOf(kind);
        IKey key;
        PrivateKeyInfo info;
        if (kind == PkiCertificateKind.Encryption)
        {
            (key, info) = NewDecryptionKey(policy);
        }
        else
        {
            (ISigningKey signing, info) = NewSigningKey(policy);
            key = signing;
        }

        try
        {
            Certificate cert = Authority(ca, policy).Issue(key.PublicKey, Name(commonName), new CertificateIssueOptions
            {
                Profile = profile,
                NotBefore = now,
                Validity = Lifetime(ca, profile, now),
                SubjectAlternativeNames = names,
            });
            return new PkiIdentity(cert, [ca.Certificate, .. ca.Chain], key, info);
        }
        catch
        {
            key.Dispose();
            info.Dispose();
            throw;
        }
    }

    // As long as the profile allows, but never past the issuing certificate (RFC 5280 §6.1.3(a)(2) wants every certificate on a path valid when it is used).
    private static TimeSpan Lifetime(PkiIdentity ca, CertificateProfile profile, DateTimeOffset notBefore)
    {
        TimeSpan longest = profile.MaxValidityAt(notBefore);
        TimeSpan remaining = ca.Certificate.NotAfter - notBefore;
        return remaining < longest ? remaining : longest;
    }

    private static CertificateAuthority Authority(PkiIdentity ca, CryptoPolicy? policy)
    {
        ArgumentNullException.ThrowIfNull(ca);
        ISigningKey key = ca.SigningKey ?? throw new ArgumentException("The CA's key cannot sign.", nameof(ca));
        return new CertificateAuthority(ca.Certificate, X509Signer.FromKey(key), new CertificateAuthorityOptions { Policy = policy ?? CryptoPolicy.Standard });
    }

    private static CertificateProfile ProfileOf(PkiCertificateKind kind) => kind switch
    {
        PkiCertificateKind.TlsServer => CertificateProfile.TlsServer,
        PkiCertificateKind.TlsClient => CertificateProfile.TlsClient,
        PkiCertificateKind.Signer => CertificateProfile.SMime,
        PkiCertificateKind.Encryption => EncryptionProfile,
        PkiCertificateKind.TimeStamping => CertificateProfile.TimeStamping,
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    // A key that decrypts is certified for key encipherment only (RFC 5280 §4.2.1.3); the S/MIME profile's signing usages would be wrong for it.
    private static readonly CertificateProfile EncryptionProfile = new()
    {
        Name = "smime-encryption",
        KeyUsages = KeyUsages.KeyEncipherment,
        ExtendedKeyUsages = [KnownOids.EmailProtection],
        SubjectAlternativeNameRequired = true,
        AllowedSubjectAlternativeNames = [GeneralNameKind.Rfc822Name],
        MaxValidity = CertificateProfile.SMime.MaxValidity,
    };

    private static CertificateSigningRequestOptions CsrOptions(string commonName, GeneralName[] names) => new()
    {
        Subject = Name(commonName),
        Extensions = names.Length == 0 ? [] : [Extension.Create(new SubjectAlternativeName(names), critical: false)],
    };

    private static GeneralName NameFor(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (IPAddress.TryParse(name, out IPAddress? ip))
        {
            return GeneralName.FromIPAddress(ip.GetAddressBytes());
        }

        return name.Contains('@', StringComparison.Ordinal) ? GeneralName.Email(name) : GeneralName.Dns(name);
    }

    private static DistinguishedName Name(string commonName) => DistinguishedName.Create((KnownOids.CommonName, commonName));

    private static DateTimeOffset Now(TimeProvider? time) => (time ?? TimeProvider.System).GetUtcNow();

    // The key the policy names for new signing keys, with its PKCS #8 form so that the identity can be saved (the policy's own generator keeps the key opaque).
    private static (ISigningKey Key, PrivateKeyInfo Info) NewSigningKey(CryptoPolicy policy)
    {
        switch (policy.NewSignatureSuite)
        {
            case PostQuantumSignatureSuite.CompositeMlDsa65Ed25519:
                {
                    CompositeMlDsaPrivateKey k = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519);
                    return (PrivateKey.FromCompositeMlDsa(k, ownsKey: true), PrivateKeyInfo.FromCompositeMlDsaPrivateKey(k));
                }

            case PostQuantumSignatureSuite.MlDsa87:
                {
                    MlDsaPrivateKey k = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa87);
                    return (PrivateKey.FromMlDsaPrivateKey(k, ownsKey: true), PrivateKeyInfo.FromMlDsaPrivateKey(k));
                }

            default:
                {
                    var k = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
                    return (PrivateKey.FromECDsa(k, ownsKey: true), PrivateKeyInfo.FromAsymmetricAlgorithm(k));
                }
        }
    }

    private static (IKey Key, PrivateKeyInfo Info) NewDecryptionKey(CryptoPolicy policy)
    {
        switch (policy.NewKemSuite)
        {
            case PostQuantumKemSuite.X25519MlKem768:
                {
                    CompositeMlKemPrivateKey k = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
                    return (PrivateKey.FromCompositeMlKem(k, ownsKey: true), PrivateKeyInfo.FromCompositeMlKemPrivateKey(k));
                }

            case PostQuantumKemSuite.MlKem1024:
                {
                    MlKemDecapsulationKey k = MlKemDecapsulationKey.Generate(MlKemSet.MlKem1024);
                    return (PrivateKey.FromMlKemDecapsulationKey(k, ownsKey: true), PrivateKeyInfo.FromMlKemDecapsulationKey(k));
                }

            default:
                {
                    var k = System.Security.Cryptography.RSA.Create(3072);
                    return (PrivateKey.FromRsa(k, ownsKey: true), PrivateKeyInfo.FromAsymmetricAlgorithm(k));
                }
        }
    }
}
