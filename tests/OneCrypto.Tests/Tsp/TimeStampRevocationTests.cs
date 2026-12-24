using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.Tsp;

/// <summary>The revocation status of a time-stamp authority reported after the time the token states (RFC 3161 section 4).</summary>
public class TimeStampRevocationTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Stamped = Now.AddDays(-30);
    private static readonly Lazy<Pki> Shared = new(() => new Pki());

    private sealed class Pki
    {
        public Pki()
        {
            ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Root = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "TSA Root")), X509Signer.FromECDsa(rootKey), Now.AddDays(-900), TimeSpan.FromDays(3650), new CertificateAuthorityOptions());
            ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Tsa = Root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "TSA")),
                new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = Now.AddDays(-700), Validity = TimeSpan.FromDays(900) });
            var authority = new TimeStampAuthority(new TimeStampAuthorityOptions { Certificate = Tsa, Signer = X509Signer.FromECDsa(key), DefaultPolicy = "1.2.3.4.5" }, new CounterTimeStampSerialSource(1));
            Request = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = HashAlgorithmName.SHA256, MessageImprint = SHA256.HashData("data"u8), CertReq = true });
            Response = authority.Handle(Request.Encoded, Stamped).Encoded.ToArray();
        }

        public CertificateAuthority Root { get; }

        public Certificate Tsa { get; }

        public TimeStampRequest Request { get; }

        public byte[] Response { get; }
    }

    // Root, intermediate, time-stamp authority.
    private sealed class Deep
    {
        public Deep()
        {
            Root = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "Deep Root")), X509Signer.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256)), Now.AddDays(-900), TimeSpan.FromDays(3650), new CertificateAuthorityOptions());
            ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Ca = Root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(caKey), DistinguishedName.Create((KnownOids.CommonName, "Deep CA")),
                new CertificateIssueOptions { Profile = CertificateProfile.Intermediate, NotBefore = Now.AddDays(-800), Validity = TimeSpan.FromDays(1800) });
            var ca = new CertificateAuthority(Ca, X509Signer.FromECDsa(caKey), new CertificateAuthorityOptions());
            ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Certificate tsa = ca.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "Deep TSA")),
                new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = Now.AddDays(-700), Validity = TimeSpan.FromDays(900) });
            var authority = new TimeStampAuthority(new TimeStampAuthorityOptions { Certificate = tsa, Signer = X509Signer.FromECDsa(key), DefaultPolicy = "1.2.3.4.5" }, new CounterTimeStampSerialSource(1));
            Request = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = HashAlgorithmName.SHA256, MessageImprint = SHA256.HashData("data"u8), CertReq = true });
            Response = authority.Handle(Request.Encoded, Stamped).Encoded.ToArray();
        }

        public CertificateAuthority Root { get; }

        public Certificate Ca { get; }

        public TimeStampRequest Request { get; }

        public byte[] Response { get; }
    }

    // A list issued the given number of days after the time-stamp; when it lists the authority, the entry is dated a day before the list.
    private static CertificateRevocationList Crl(int daysAfter, RevocationReason? reason = null, bool listed = false) =>
        Shared.Value.Root.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = Stamped.AddDays(daysAfter),
            NextUpdate = Stamped.AddDays(daysAfter + 7),
            Number = 100 + daysAfter,
            Revoked = listed ? [new RevokedCertificateInfo(Shared.Value.Tsa.SerialNumberValue, Stamped.AddDays(daysAfter - 1), reason)] : [],
        });

    private static CmsCheckStatus Trust(params CertificateRevocationList[] crls)
    {
        Pki p = Shared.Value;
        TimeStampReport report = TimeStampVerifier.Verify(p.Request, p.Response, new TimeStampVerifyOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(p.Root.Certificate)],
            Revocation = new RevocationData { Crls = crls },
        });
        return report.Find("trust")!.Status;
    }

    [Theory]
    [InlineData(RevocationReason.KeyCompromise)]
    [InlineData(RevocationReason.CACompromise)]
    [InlineData(RevocationReason.PrivilegeWithdrawn)]
    [InlineData(RevocationReason.CertificateHold)]
    [InlineData(null)]
    public void ALaterRevocationThatReachesBackCountsBesideAnOlderCleanList(RevocationReason? reason)
    {
        CertificateRevocationList clean = Crl(0), later = Crl(10, reason, listed: true);
        Assert.Equal(CmsCheckStatus.Failed, Trust(clean, later));
        Assert.Equal(CmsCheckStatus.Failed, Trust(later, clean));
    }

    [Theory]
    [InlineData(RevocationReason.Unspecified)]
    [InlineData(RevocationReason.AffiliationChanged)]
    [InlineData(RevocationReason.Superseded)]
    [InlineData(RevocationReason.CessationOfOperation)]
    public void ALaterRevocationForAReasonThatKeepsEarlierTokensDoesNot(RevocationReason reason) =>
        Assert.Equal(CmsCheckStatus.Passed, Trust(Crl(0), Crl(10, reason, listed: true)));

    // Looking for a release asks of every list whether it speaks for each certificate of the path, the self-signed one of another name included.
    [Fact]
    public void AListOfAnotherIssuerDoesNotDisturbTheSearchForARelease()
    {
        var other = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "Unrelated Root")), X509Signer.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256)), Now.AddDays(-900), TimeSpan.FromDays(3650), new CertificateAuthorityOptions());
        CertificateRevocationList unrelated = other.IssueCrl(new CrlIssueOptions { ThisUpdate = Stamped.AddDays(30), NextUpdate = Stamped.AddDays(37), Number = 1 });
        Assert.Equal(CmsCheckStatus.Failed, Trust(Crl(0), unrelated, Crl(10, RevocationReason.CertificateHold, listed: true)));
    }

    [Fact]
    public void ALaterHoldThatWasLiftedDoesNot() =>
        Assert.Equal(CmsCheckStatus.Passed, Trust(Crl(0), Crl(10, RevocationReason.CertificateHold, listed: true), Crl(20)));

    private static CmsCheckStatus TrustWith(Certificate[] anchors, params CertificateRevocationList[] crls)
    {
        Pki p = Shared.Value;
        TimeStampReport report = TimeStampVerifier.Verify(p.Request, p.Response, new TimeStampVerifyOptions
        {
            TrustAnchors = [.. anchors.Select(TrustAnchor.FromCertificate)],
            // The root certificate is at hand, trusted or not, so that what it signed can be checked.
            ExtraCertificates = [p.Root.Certificate],
            Revocation = new RevocationData { Crls = crls },
        });
        return report.Find("trust")!.Status;
    }

    // An authority the caller trusts directly is judged by what is supplied about it, as when the root above it is trusted.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ATrustedAuthorityShownRevokedIsNotPassedOver(bool rootToo)
    {
        Certificate[] anchors = rootToo ? [Shared.Value.Root.Certificate, Shared.Value.Tsa] : [Shared.Value.Tsa];
        Assert.Equal(CmsCheckStatus.Failed, TrustWith(anchors, Crl(10, RevocationReason.KeyCompromise, listed: true)));
        // Revoked before the token, on a list issued after it.
        Assert.Equal(CmsCheckStatus.Failed, TrustWith(anchors, Shared.Value.Root.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = Stamped.AddDays(1),
            NextUpdate = Stamped.AddDays(8),
            Number = 5,
            Revoked = [new RevokedCertificateInfo(Shared.Value.Tsa.SerialNumberValue, Stamped.AddDays(-5), RevocationReason.KeyCompromise)],
        })));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ATrustedAuthorityStaysGoodWhereNothingReachesTheToken(bool rootToo)
    {
        Certificate[] anchors = rootToo ? [Shared.Value.Root.Certificate, Shared.Value.Tsa] : [Shared.Value.Tsa];
        Assert.Equal(CmsCheckStatus.Passed, TrustWith(anchors));
        Assert.Equal(CmsCheckStatus.Passed, TrustWith(anchors, Crl(10)));
        Assert.Equal(CmsCheckStatus.Passed, TrustWith(anchors, Crl(10, RevocationReason.Superseded, listed: true)));
    }

    // With no certificate at hand that issued the trusted authority, nothing can check a list that names it.
    [Fact]
    public void AListNobodyCanCheckThatNamesATrustedAuthorityIsNotPassedOver()
    {
        Pki p = Shared.Value;
        TimeStampReport report = TimeStampVerifier.Verify(p.Request, p.Response, new TimeStampVerifyOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(p.Tsa)],
            Revocation = new RevocationData { Crls = [Crl(10, RevocationReason.KeyCompromise, listed: true)] },
        });
        Assert.Equal(CmsCheckStatus.Failed, report.Find("trust")!.Status);
    }

    // The root's list says nothing about the authority below the intermediate, so a token it does not revoke has an unknown status, not a failed one.
    [Theory]
    [InlineData(true, RevocationReason.KeyCompromise, CmsCheckStatus.Failed)]
    [InlineData(true, RevocationReason.Superseded, CmsCheckStatus.RevocationUnknown)]
    [InlineData(false, RevocationReason.KeyCompromise, CmsCheckStatus.RevocationUnknown)]
    public void ARevocationOfATrustedIntermediateAfterTheTokenCounts(bool listed, RevocationReason reason, CmsCheckStatus expected)
    {
        var deep = new Deep();
        CertificateRevocationList list = deep.Root.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = Stamped.AddDays(10),
            NextUpdate = Stamped.AddDays(17),
            Number = 6,
            Revoked = listed ? [new RevokedCertificateInfo(deep.Ca.SerialNumberValue, Stamped.AddDays(9), reason)] : [],
        });
        TimeStampReport report = TimeStampVerifier.Verify(deep.Request, deep.Response, new TimeStampVerifyOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(deep.Root.Certificate), TrustAnchor.FromCertificate(deep.Ca)],
            Revocation = new RevocationData { Crls = [list] },
        });
        Assert.Equal(expected, report.Find("trust")!.Status);
    }

    // Lists that carry the issuer's name and that its key did not sign cost nothing and say nothing.
    [Fact]
    public void ListsTheIssuerDidNotSignAreNotCounted()
    {
        var other = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "TSA Root")), X509Signer.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256)), Now.AddDays(-900), TimeSpan.FromDays(3650), new CertificateAuthorityOptions());
        CertificateRevocationList[] junk = [.. Enumerable.Range(1, 80).Select(i => other.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = Stamped.AddDays(10),
            NextUpdate = Stamped.AddDays(17),
            Number = i,
            Revoked = [new RevokedCertificateInfo(Shared.Value.Tsa.SerialNumberValue, Stamped.AddDays(9), RevocationReason.KeyCompromise)],
        }))];
        Assert.Equal(CmsCheckStatus.Passed, Trust([Crl(0), .. junk]));
    }

    private static CertificateAuthority Namesake(out Certificate certificate)
    {
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "TSA Root")), X509Signer.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256)), Now.AddDays(-900), TimeSpan.FromDays(3650), new CertificateAuthorityOptions());
        certificate = ca.Certificate;
        return ca;
    }

    // Many certificates of the issuer's name and many lists that none of them signed: the checks stop at the budget, and the answer is not "good".
    [Fact]
    public void TheSignatureChecksOfTheSearchAreBounded()
    {
        Pki p = Shared.Value;
        var pool = new List<Certificate>();
        for (int i = 0; i < 40; i++)
        {
            Namesake(out Certificate c);
            pool.Add(c);
        }

        CertificateAuthority other = Namesake(out _);
        CertificateRevocationList[] unsigned = [.. Enumerable.Range(1, 40).Select(i => other.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = Stamped.AddDays(10),
            NextUpdate = Stamped.AddDays(17),
            Number = i,
            Revoked = [new RevokedCertificateInfo(p.Tsa.SerialNumberValue, Stamped.AddDays(9), RevocationReason.KeyCompromise)],
        }))];
        TrustAnchor[] anchors = [TrustAnchor.FromCertificate(p.Root.Certificate)];
        PathReport path = PathValidator.Validate(p.Tsa, new ValidationOptions { TrustAnchors = anchors, ReferenceTime = Stamped }).SelectedPath!;

        var work = new TimeStampRevocation.Work();
        var finding = TimeStampRevocation.Find(path, pool, anchors, Stamped, new RevocationData { Crls = unsigned }, null, CryptoPolicy.Standard, null, work);
        Assert.Equal(ValidationLimits.Default.MaxSignatureChecks, work.SignatureChecks);
        Assert.Contains("work limit", finding!.Value.Reason);

        // The key a list names is tried first: one check finds an honest list among the same certificates.
        work = new TimeStampRevocation.Work();
        Assert.Null(TimeStampRevocation.Find(path, pool, anchors, Stamped, new RevocationData { Crls = [Crl(10, RevocationReason.Superseded, listed: true)] }, null, CryptoPolicy.Standard, null, work));
        Assert.InRange(work.SignatureChecks, 1, 2);
    }
}
