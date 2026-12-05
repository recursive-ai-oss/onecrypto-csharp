using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests;

/// <summary>
/// A throwaway PKI built with the library itself: a root, an intermediate, a signer, a time-stamp authority, and revocation data for them. Generated fresh in
/// every run; nothing here is a real key.
/// </summary>
internal sealed class XadesKit
{
    private static readonly Lazy<XadesKit> Instance = new(() => new XadesKit());

    private XadesKit()
    {
        Now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        RSA rootKey = RSA.Create(3072);
        CertificateAuthorityOptions opts = new() { CrlUrls = ["http://pki.example.test/ca.crl"], OcspUrls = ["http://ocsp.example.test/"] };
        Root = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "Test Root")), X509Signer.FromRsa(rootKey, HashAlgorithmName.SHA256), Now.AddDays(-900), TimeSpan.FromDays(3650), opts);
        ECDsa interKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        InterSigner = X509Signer.FromECDsa(interKey);
        Certificate inter = Root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(interKey), DistinguishedName.Create((KnownOids.CommonName, "Test Intermediate")),
            new CertificateIssueOptions { Profile = CertificateProfile.Intermediate, NotBefore = Now.AddDays(-800), Validity = TimeSpan.FromDays(1800) });
        Intermediate = new CertificateAuthority(inter, InterSigner, opts);
        ECDsa tsaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        TsaCertificate = Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(tsaKey), DistinguishedName.Create((KnownOids.CommonName, "Test Time-Stamp Authority")),
            new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = Now.AddDays(-700), Validity = TimeSpan.FromDays(900) });
        Authority = new TimeStampAuthority(new TimeStampAuthorityOptions
        {
            Certificate = TsaCertificate,
            Signer = X509Signer.FromECDsa(tsaKey),
            DefaultPolicy = "1.2.3.4.5",
            ChainCertificates = [inter],
        }, new CounterTimeStampSerialSource(1000));
    }

    public static XadesKit Shared => Instance.Value;

    public DateTimeOffset Now { get; }

    public CertificateAuthority Root { get; }

    public CertificateAuthority Intermediate { get; }

    public X509Signer InterSigner { get; }

    public Certificate TsaCertificate { get; }

    public TimeStampAuthority Authority { get; }

    public TrustAnchor Anchor => TrustAnchor.FromCertificate(Root.Certificate);

    public Certificate[] Chain => [Intermediate.Certificate];

    /// <summary>A signer of the kind ("p256", "rsa" or "ed25519"), valid from 400 days before <see cref="Now"/>.</summary>
    public TestIdentity Signer(string kind = "p256", string name = "Test Signer")
    {
        ISigningKey key = kind switch
        {
            "rsa" => PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true),
            "ed25519" => PrivateKey.FromEd25519(Primitives.Ed25519PrivateKey.Generate(), ownsKey: true),
            _ => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true),
        };
        Certificate cert = Intermediate.Issue(key.PublicKey, DistinguishedName.Create((KnownOids.CommonName, name)), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = Now.AddDays(-400),
            Validity = TimeSpan.FromDays(700),
            SubjectAlternativeNames = [GeneralName.Email("signer@example.test")],
        });
        return new TestIdentity(key, cert, null);
    }

    /// <summary>A time-stamp function backed by the library's own authority, stamping at <paramref name="at"/>.</summary>
    public XadesTimestampFunction Tsa(DateTimeOffset at) => (request, ct) => ValueTask.FromResult(Authority.Handle(request.Encoded, at).Encoded.ToArray());

    /// <summary>CRLs from the intermediate and the root, dated at <paramref name="thisUpdate"/>, listing <paramref name="revoked"/>.</summary>
    public RevocationData Crls(DateTimeOffset thisUpdate, params Certificate[] revoked)
    {
        CertificateRevocationList inter = Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = thisUpdate,
            NextUpdate = thisUpdate.AddDays(30),
            Number = 7,
            Revoked = [.. revoked.Select(r => new RevokedCertificateInfo(r.SerialNumberValue, thisUpdate.AddDays(-1), RevocationReason.Superseded))],
        });
        CertificateRevocationList root = Root.IssueCrl(new CrlIssueOptions { ThisUpdate = thisUpdate, NextUpdate = thisUpdate.AddDays(30), Number = 3 });
        return new RevocationData { Crls = [inter, root] };
    }
}
