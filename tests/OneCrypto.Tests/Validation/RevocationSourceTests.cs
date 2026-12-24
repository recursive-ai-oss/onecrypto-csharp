using System.Numerics;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using RevocationStatus = RecursiveAI.OneCrypto.Validation.RevocationStatus;

namespace OneCrypto.Tests.Validation;

/// <summary>What supplied revocation data says about a certificate, whatever list, path or time it comes from.</summary>
public class RevocationSourceTests
{
    private static readonly DateTimeOffset Now = RNode.Now;

    private static CertificateRevocationList List(RNode issuer, int daysAgo, int number, Certificate? listed = null,
        RevocationReason reason = RevocationReason.KeyCompromise, int expiresInDays = 20, int? deltaBase = null, IReadOnlyList<Extension>? extensions = null, Certificate? signer = null) =>
        RevocationListBuilder.Create(
            new RevocationListOptions
            {
                ThisUpdate = Now.AddDays(-daysAgo),
                NextUpdate = Now.AddDays(expiresInDays),
                Number = number,
                DeltaBaseNumber = deltaBase,
                Revoked = listed is null ? [] : [new RevokedCertificateInfo(RNode.Serial(listed), Now.AddDays(-daysAgo - 1), reason)],
                Extensions = extensions ?? [],
            },
            issuer.Signer,
            signer ?? issuer.Certificate);

    private static ValidationReport Validate(Certificate target, IEnumerable<TrustAnchor> anchors, IEnumerable<Certificate> pool, IEnumerable<CertificateRevocationList> crls,
        RevocationScope scope = RevocationScope.AllCertificates, DateTimeOffset? at = null, DateTimeOffset? dataAt = null) =>
        PathValidator.Validate(target, new ValidationOptions
        {
            TrustAnchors = [.. anchors],
            Intermediates = [.. pool],
            ReferenceTime = at ?? Now,
            RevocationDataTime = dataAt,
            RevocationModel = at is null ? RevocationModel.Current : RevocationModel.PastTime,
            Revocation = new RevocationData { Crls = [.. crls] },
            RevocationRequired = scope,
        });

    private static TrustAnchor Anchor(RNode n) => TrustAnchor.FromCertificate(n.Certificate);

    private static RevocationStatus Target(ValidationReport r) => r.SelectedPath!.Certificates[^1].Revocation.Status;

    [Fact]
    public void ACertificateTrustedDirectlyIsStillRefusedWhenItsIssuerRevokedIt()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        TrustAnchor[] anchors = [Anchor(root), Anchor(leaf)];
        ValidationReport revoked = Validate(leaf.Certificate, anchors, [], [List(root, 1, 2, leaf.Certificate)]);
        Assert.Equal(ValidationVerdict.Invalid, revoked.Verdict);
        Assert.Equal(RevocationStatus.Revoked, revoked.RevocationSummary);

        // Without the issuer the list cannot be checked, and nothing says the certificate is good.
        ValidationReport unchecked_ = Validate(leaf.Certificate, [Anchor(leaf)], [], [List(root, 1, 2, leaf.Certificate)], RevocationScope.None);
        Assert.Equal(ValidationVerdict.Indeterminate, unchecked_.Verdict);

        Assert.True(Validate(leaf.Certificate, anchors, [], [List(root, 1, 2)]).IsValid);
        Assert.True(Validate(leaf.Certificate, [Anchor(leaf)], [], []).IsValid);
    }

    [Fact]
    public void ACertificateTrustedDirectlyNeedsNoAuthorityKeyIdentifier()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        Certificate bare = RNode.Reissue(leaf, root, []);
        ValidationReport r = Validate(bare, [TrustAnchor.FromCertificate(bare)], [], []);
        Assert.True(r.IsValid, r.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARevocationReadUnderOneAnchorHoldsUnderTheOther(bool reversed)
    {
        using RNode first = RNode.Make("First root", null, true);
        using RNode second = RNode.Make("Second root", null, true);
        using RNode ca = RNode.Make("CA", first, true);
        Certificate cross = RNode.Reissue(ca, second, [RNode.CaBasic, RNode.CaUsage]);
        // The CA's list signer is certified under the second root only.
        using RNode signer = RNode.Make("CRL signer", second, false, [Extension.Create(new KeyUsageExtension(KeyUsages.CrlSign), true)], subject: ca.Certificate.Subject);
        using RNode leaf = RNode.Make("leaf", ca, false);
        TrustAnchor[] anchors = [Anchor(first), Anchor(second)];
        Certificate[] pool = [ca.Certificate, cross, signer.Certificate];
        if (reversed)
        {
            Array.Reverse(anchors);
            Array.Reverse(pool);
        }

        CertificateRevocationList revoking = List(signer, 1, 2, leaf.Certificate);
        ValidationReport r = Validate(leaf.Certificate, anchors, pool, [revoking], RevocationScope.None);
        Assert.Equal(ValidationVerdict.Invalid, r.Verdict);
        Assert.Equal(RevocationStatus.Revoked, r.RevocationSummary);

        // The same data about another certificate changes nothing.
        using RNode other = RNode.Make("other", ca, false);
        Assert.True(Validate(other.Certificate, anchors, pool, [revoking], RevocationScope.None).IsValid);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AListIssuedAfterExpiryShowsNothingGoodUnlessItKeepsExpiredCertificates(bool keeps)
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false, notBefore: Now.AddYears(-1), notAfter: Now.AddDays(-10));
        // expiredCertsOnCRL (X.509 (10/2019) §9.5.2.8): a GeneralizedTime.
        byte[] since = [0x18, 0x0F, .. System.Text.Encoding.ASCII.GetBytes(Now.AddYears(-2).ToString("yyyyMMddHHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture))];
        CertificateRevocationList list = List(root, 1, 2, extensions: keeps ? [Extension.Create("2.5.29.60", false, since)] : []);
        ValidationReport r = Validate(leaf.Certificate, [Anchor(root)], [], [list], at: Now.AddDays(-20), dataAt: Now);
        Assert.Equal(keeps ? RevocationStatus.Good : RevocationStatus.Unknown, Target(r));

        // A list from before the expiry needs no such word.
        ValidationReport before = Validate(leaf.Certificate, [Anchor(root)], [], [List(root, 12, 1)], at: Now.AddDays(-20), dataAt: Now.AddDays(-11));
        Assert.Equal(RevocationStatus.Good, Target(before));
    }

    [Fact]
    public void AnExpiredDeltaKeepsARevocationForGood()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        ValidationReport r = Validate(leaf.Certificate, [Anchor(root)], [], [List(root, 1, 5), List(root, 30, 6, leaf.Certificate, expiresInDays: -20, deltaBase: 5)]);
        Assert.Equal(RevocationStatus.Revoked, Target(r));
    }

    [Fact]
    public void AHoldInAnExpiredListStandsUntilSomethingLaterLiftsIt()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList held = List(root, 10, 5, leaf.Certificate, RevocationReason.CertificateHold, expiresInDays: -2);
        ValidationReport older = Validate(leaf.Certificate, [Anchor(root)], [], [held, List(root, 12, 4)], RevocationScope.None);
        Assert.Equal(RevocationStatus.Unknown, Target(older));
        Assert.Equal(ValidationVerdict.Indeterminate, older.Verdict);

        ValidationReport later = Validate(leaf.Certificate, [Anchor(root)], [], [held, List(root, 1, 6)]);
        Assert.Equal(RevocationStatus.Good, Target(later));
        Assert.True(later.IsValid);
    }

    [Fact]
    public void ACleanLaterListOfTheSameReasonPartitionLiftsAHold()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        Extension Partition(RevocationReasons reasons) => Extension.Create(new IssuingDistributionPoint(null, OnlySomeReasons: reasons), true);
        RevocationReasons holdAndKey = RevocationReasons.CertificateHold | RevocationReasons.KeyCompromise;
        RevocationReasons rest = (RevocationReasons)0x1FE & ~holdAndKey;
        ValidationReport r = Validate(leaf.Certificate, [Anchor(root)], [],
        [
            List(root, 3, 5, leaf.Certificate, RevocationReason.CertificateHold, extensions: [Partition(holdAndKey)]),
            List(root, 1, 6, extensions: [Partition(holdAndKey)]),
            List(root, 1, 7, extensions: [Partition(rest)]),
        ]);
        Assert.Equal(RevocationStatus.Good, Target(r));
    }

    [Fact]
    public void AListSignedUnderAnAlgorithmThePolicyRefusesDoesNotLeaveItsRevocationGood()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList weak = RevocationListBuilder.Create(
            new RevocationListOptions
            {
                ThisUpdate = Now.AddDays(-1),
                NextUpdate = Now.AddDays(6),
                Number = 3,
                Revoked = [new RevokedCertificateInfo(RNode.Serial(leaf.Certificate), Now.AddDays(-2), RevocationReason.KeyCompromise)],
            },
            X509Signer.FromECDsa(root.Key, System.Security.Cryptography.HashAlgorithmName.SHA1),
            root.Certificate,
            RecursiveAI.OneCrypto.Policy.CryptoPolicy.Permissive);
        var options = new ValidationOptions
        {
            TrustAnchors = [Anchor(root)],
            ReferenceTime = new DateTimeOffset(2032, 1, 1, 0, 0, 0, TimeSpan.Zero),
            CheckAnchorValidity = false,
            Revocation = new RevocationData { Crls = [weak] },
        };
        ValidationReport r = PathValidator.Validate(leaf.Certificate, options);
        Assert.Equal(RevocationStatus.Unknown, Target(r));
        Assert.Contains("cannot be used", r.SelectedPath!.Certificates[^1].Revocation.Reason, StringComparison.Ordinal);
    }
}
