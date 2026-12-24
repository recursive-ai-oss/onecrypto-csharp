using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

/// <summary>A throwaway PKI for the validation tests: root, intermediate, a time-stamp authority and signers with chosen validity. Keys are generated per run; every instant is explicit.</summary>
internal sealed class ProcessKit
{
    internal static readonly DateTimeOffset Base = new(2024, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly Lazy<ProcessKit> Instance = new(() => new ProcessKit());

    private readonly RSA _tsaKey;

    private ProcessKit()
    {
        var rootKey = RSA.Create(2048);
        var opts = new CertificateAuthorityOptions { CrlUrls = ["http://pki.example.test/ca.crl"] };
        Root = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "Kit Root")), X509Signer.FromRsa(rootKey, HashAlgorithmName.SHA256), Base.AddYears(-4), TimeSpan.FromDays(365 * 20), opts);
        var interKey = RSA.Create(2048);
        InterSigner = X509Signer.FromRsa(interKey, HashAlgorithmName.SHA256);
        Certificate inter = Root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(interKey), DistinguishedName.Create((KnownOids.CommonName, "Kit Intermediate")),
            new CertificateIssueOptions { Profile = CertificateProfile.Intermediate, NotBefore = Base.AddYears(-4), Validity = TimeSpan.FromDays(3650) });
        Intermediate = new CertificateAuthority(inter, InterSigner, opts);
        _tsaKey = RSA.Create(2048);
        var tsaKey = _tsaKey;
        TsaSigner = X509Signer.FromRsa(tsaKey, HashAlgorithmName.SHA256);
        TsaCertificate = Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(tsaKey), DistinguishedName.Create((KnownOids.CommonName, "Kit TSA")),
            new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = Base.AddYears(-2), Validity = TimeSpan.FromDays(1900) });
        Tsa = NewAuthority(HashAlgorithmName.SHA256);
        Trust = StaticTrustSource.FromCertificates("kit root", [Root.Certificate]);
    }

    internal static ProcessKit Shared => Instance.Value;

    internal CertificateAuthority Root { get; }

    internal CertificateAuthority Intermediate { get; }

    internal X509Signer InterSigner { get; }

    internal X509Signer TsaSigner { get; }

    internal Certificate TsaCertificate { get; }

    internal TimeStampAuthority Tsa { get; }

    internal StaticTrustSource Trust { get; }

    internal TimeStampAuthority NewAuthority(HashAlgorithmName signatureHash) => new(new TimeStampAuthorityOptions
    {
        Certificate = TsaCertificate,
        Signer = X509Signer.FromRsa(_tsaKey, signatureHash),
        DefaultPolicy = "1.2.3.4.5",
        SignatureSpec = SignatureSpec.RsaPkcs1(signatureHash),
        ChainCertificates = [Intermediate.Certificate],
        Policy = signatureHash == HashAlgorithmName.SHA1 ? CryptoPolicy.Permissive : CryptoPolicy.Standard,
    }, new CounterTimeStampSerialSource(1));

    /// <summary>A signer certificate with the given validity, issued by the intermediate.</summary>
    internal (Certificate Cert, RSA Key) Signer(DateTimeOffset notBefore, TimeSpan validity, string name = "Kit Signer")
    {
        var key = RSA.Create(2048);
        Certificate c = Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, name)), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = notBefore,
            Validity = validity,
            SubjectAlternativeNames = [GeneralName.Email("signer@example.test")],
        });
        return (c, key);
    }

    /// <summary>CRLs from the intermediate and the root issued at <paramref name="thisUpdate"/>, listing <paramref name="revoked"/> as revoked at <paramref name="revokedAt"/>.</summary>
    internal RevocationData Crls(DateTimeOffset thisUpdate, DateTimeOffset? revokedAt = null, RevocationReason reason = RevocationReason.Superseded, params Certificate[] revoked)
    {
        CertificateRevocationList inter = Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = thisUpdate,
            NextUpdate = thisUpdate.AddDays(30),
            Number = 7,
            Revoked = [.. revoked.Select(r => new RevokedCertificateInfo(r.SerialNumberValue, revokedAt ?? thisUpdate.AddDays(-1), reason))],
        });
        CertificateRevocationList root = Root.IssueCrl(new CrlIssueOptions { ThisUpdate = thisUpdate, NextUpdate = thisUpdate.AddDays(30), Number = 3 });
        return new RevocationData { Crls = [inter, root] };
    }

    /// <summary><see cref="Crls"/>, the intermediate's saying that it keeps certificates that have expired (expiredCertsOnCRL).</summary>
    internal RevocationData CrlsKeepingExpired(DateTimeOffset thisUpdate)
    {
        byte[] since = [0x18, 0x0F, .. System.Text.Encoding.ASCII.GetBytes(Base.AddYears(-4).ToString("yyyyMMddHHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture))];
        CertificateRevocationList inter = RevocationListBuilder.Create(
            new RevocationListOptions { ThisUpdate = thisUpdate, NextUpdate = thisUpdate.AddDays(30), Number = 8, Extensions = [Extension.Create("2.5.29.60", false, since)] },
            InterSigner,
            Intermediate.Certificate);
        return new RevocationData { Crls = [inter, Crls(thisUpdate).Crls[1]] };
    }

    /// <summary>A time-stamp over <paramref name="covered"/> issued at <paramref name="at"/>.</summary>
    internal TimeStampEvidence Stamp(string name, TimeStampKind kind, byte[] covered, DateTimeOffset at, TimeStampAuthority? authority = null, bool coversSignature = true, bool coversData = false, bool coversPrevious = false, HashAlgorithmName? imprintHash = null, byte[]? stampedInstead = null)
    {
        HashAlgorithmName h = imprintHash ?? HashAlgorithmName.SHA256;
        TimeStampRequest req = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = h, MessageImprint = CryptographicOperations.HashData(h, stampedInstead ?? covered) });
        TimeStampResponse resp = (authority ?? Tsa).Handle(req.Encoded, at);
        if (!resp.IsGranted)
        {
            throw new InvalidOperationException($"time-stamp refused: {resp.Status} {resp.FailureInfo} {string.Join(';', resp.StatusStrings)}");
        }

        return new TimeStampEvidence
        {
            Name = name,
            Kind = kind,
            Token = resp.TokenEncoded,
            ComputeImprint = hash => CryptographicOperations.HashData(hash, covered),
            CoversSignature = coversSignature,
            CoversValidationData = coversData,
            CoversPreviousTimeStamps = coversPrevious,
        };
    }

    /// <summary>A signature over <paramref name="content"/> in the neutral view: digest reference, signed bytes, signing certificate reference.</summary>
    internal static SignatureValidationInput Signature(Certificate cert, RSA key, byte[] content, Certificate[] chain, HashAlgorithmName? hash = null, IReadOnlyList<TimeStampEvidence>? stamps = null, Func<byte[], IReadOnlyList<TimeStampEvidence>>? stampsFor = null, RevocationData? revocation = null)
    {
        HashAlgorithmName h = hash ?? HashAlgorithmName.SHA256;
        byte[] digest = CryptographicOperations.HashData(h, content);
        byte[] signedBytes = [.. "signed-attributes:"u8, .. digest];
        byte[] value = key.SignData(signedBytes, h, RSASignaturePadding.Pkcs1);
        string oid = h == HashAlgorithmName.SHA1 ? "1.2.840.113549.1.1.5" : "1.2.840.113549.1.1.11";
        IReadOnlyList<TimeStampEvidence> ts = stampsFor is not null ? stampsFor(value) : stamps ?? [];
        return new SignatureValidationInput
        {
            Format = SignatureFormat.CAdES,
            Id = "test",
            References = [new SignedDataReference { Name = "content", DigestAlgorithm = h, DeclaredDigest = digest, ComputedDigest = digest }],
            Signature = new SignatureCrypto { SignedBytes = signedBytes, Algorithm = AlgorithmIdentifier.WithNull(oid), Value = value },
            CandidateCertificates = [cert],
            SigningCertificate = new SigningCertificateReference { DigestAlgorithm = HashAlgorithmName.SHA256, CertificateDigest = cert.ComputeFingerprint(HashAlgorithmName.SHA256), Issuer = cert.Issuer, SerialNumber = cert.SerialNumber },
            TimeStamps = ts,
            ValidationData = new ValidationMaterial { Certificates = chain, Revocation = revocation },
        };
    }

    internal static DateTimeOffset At(int year, int month, int day) => new(year, month, day, 12, 0, 0, TimeSpan.Zero);
}
