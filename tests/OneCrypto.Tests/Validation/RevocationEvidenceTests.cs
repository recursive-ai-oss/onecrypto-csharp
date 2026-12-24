using System.Numerics;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using RevocationStatus = RecursiveAI.OneCrypto.Validation.RevocationStatus;

namespace OneCrypto.Tests.Validation;

/// <summary>Several CRLs and OCSP responses about one certificate: their order, and the limit on how many are read.</summary>
public class RevocationEvidenceTests
{
    private static readonly DateTimeOffset Now = RNode.Now;

    private static CertificateRevocationList Crl(RNode issuer, int daysAgo, BigInteger? revoked = null, RevocationReason reason = RevocationReason.KeyCompromise) =>
        RevocationListBuilder.Create(
            new RevocationListOptions
            {
                ThisUpdate = Now.AddDays(-daysAgo),
                NextUpdate = Now.AddDays(20),
                Number = 100 - daysAgo,
                Revoked = revoked is { } s ? [new RevokedCertificateInfo(s, Now.AddDays(-daysAgo - 1), reason)] : [],
            },
            issuer.Signer,
            issuer.Certificate);

    private static OcspBasicResponse Ocsp(RNode issuer, Certificate about, int hoursAgo, bool revoked, RevocationReason reason = RevocationReason.KeyCompromise)
    {
        var source = new InMemoryRevocationSource(TimeSpan.FromDays(2));
        if (revoked)
        {
            source.SetRevoked(about.SerialNumber.Span, Now.AddDays(-3), reason);
        }
        else
        {
            source.SetGood(about.SerialNumber.Span);
        }

        var responder = new OcspResponder(new OcspResponderOptions { Issuer = issuer.Certificate, ResponderCertificate = issuer.Certificate, Signer = issuer.Signer, Source = source });
        OcspRequest request = OcspRequestBuilder.Create(new OcspRequestOptions { Requests = [OcspCertId.Create(about, issuer.Certificate)] });
        return responder.Handle(request.Encoded, Now.AddHours(-hoursAgo)).BasicResponse!;
    }

    private static CertificateReport Check(RNode root, Certificate leaf, IEnumerable<CertificateRevocationList>? crls = null, IEnumerable<OcspBasicResponse>? ocsp = null, int? limit = null, bool strict = true)
    {
        var options = new ValidationOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)],
            ReferenceTime = Now,
            Revocation = new RevocationData { Crls = [.. crls ?? []], OcspResponses = [.. ocsp ?? []] },
            RevocationRequired = RevocationScope.EndEntity,
            StrictStructure = strict,
            Limits = limit is { } n ? new ValidationLimits { MaxRevocationObjectsPerCertificate = n } : ValidationLimits.Default,
        };
        return PathValidator.Validate(leaf, options).SelectedPath!.Certificates[0];
    }

    [Fact]
    public void ARevocationInANewerListCountsWhereverItStands()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList older = Crl(root, 5);
        CertificateRevocationList newer = Crl(root, 1, RNode.Serial(leaf.Certificate));
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, [older, newer]).Revocation.Status);
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, [newer, older]).Revocation.Status);
    }

    [Fact]
    public void AHoldIsLiftedOnlyByALaterList()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList held = Crl(root, 3, serial, RevocationReason.CertificateHold);
        CertificateRevocationList before = Crl(root, 5);
        CertificateRevocationList after = Crl(root, 1);
        foreach (CertificateRevocationList[] crls in new[] { new[] { held, before }, [before, held] })
        {
            Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, crls).Revocation.Status);
        }

        foreach (CertificateRevocationList[] crls in new[] { new[] { held, after }, [after, held] })
        {
            Assert.Equal(RevocationStatus.Good, Check(root, leaf.Certificate, crls).Revocation.Status);
        }
    }

    private static CertificateRevocationList Numbered(RNode issuer, int daysAgo, int? number, BigInteger? revoked = null, int? deltaBase = null, bool userCertsOnly = false,
        RevocationReason reason = RevocationReason.CertificateHold) =>
        RevocationListBuilder.Create(
            new RevocationListOptions
            {
                ThisUpdate = Now.AddDays(-daysAgo),
                NextUpdate = Now.AddDays(20),
                Number = number,
                DeltaBaseNumber = deltaBase,
                Revoked = revoked is { } s ? [new RevokedCertificateInfo(s, Now.AddDays(-daysAgo - 1), reason)] : [],
                Extensions = userCertsOnly ? [Extension.Create(new IssuingDistributionPoint(null, OnlyContainsUserCerts: true), true)] : [],
            },
            issuer.Signer,
            issuer.Certificate);

    private static void EveryOrder(RNode root, Certificate leaf, RevocationStatus expected, params CertificateRevocationList[] crls)
    {
        foreach (CertificateRevocationList[] order in Orders(crls))
        {
            Assert.Equal(expected, Check(root, leaf, order).Revocation.Status);
        }
    }

    private static IEnumerable<CertificateRevocationList[]> Orders(CertificateRevocationList[] crls) =>
        crls.Length <= 1 ? [crls] : crls.SelectMany((first, i) => Orders([.. crls[..i], .. crls[(i + 1)..]]).Select(rest => (CertificateRevocationList[])[first, .. rest]));

    [Theory]
    [InlineData(9)]
    [InlineData(10)]
    public void ALaterListWhoseNumberDoesNotRiseLeavesTheHold(int laterNumber)
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList held = Numbered(root, 3, 10, RNode.Serial(leaf.Certificate));
        CertificateRevocationList later = Numbered(root, 1, laterNumber);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, held, later);
        Assert.Contains("cRLNumber", Check(root, leaf.Certificate, [later, held]).Revocation.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void NumbersAreComparedOnlyWithinOneScopeAndWhenBothListsHaveOne()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 3, 10, serial), Numbered(root, 1, 9, userCertsOnly: true));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 3, 10, serial, userCertsOnly: true), Numbered(root, 1, 9));

        // A list without a number is usable only without StrictStructure, and is then ordered by date alone.
        foreach ((int? holding, int? releasing) in new (int?, int?)[] { (null, 9), (10, null), (null, null) })
        {
            CertificateRevocationList held = Numbered(root, 3, holding, serial), later = Numbered(root, 1, releasing);
            foreach (CertificateRevocationList[] order in Orders([held, later]))
            {
                Assert.Equal(RevocationStatus.Good, Check(root, leaf.Certificate, order, strict: false).Revocation.Status);
            }
        }
    }

    [Fact]
    public void EveryHoldHasToBeLifted()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList first = Numbered(root, 5, 10, serial);
        CertificateRevocationList second = Numbered(root, 3, 5, serial);
        CertificateRevocationList release = Numbered(root, 1, 8);
        // The release follows the second hold by date and number, but not the first.
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, first, second, release);
        // A release that follows both, by date and number, lifts them even when it is not the newest release.
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, first, second, release, Numbered(root, 2, 11));
    }

    [Fact]
    public void AHoldFromADeltaListCarriesTheDeltasDateAndNumber()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList complete = Numbered(root, 6, 5);
        CertificateRevocationList delta = Numbered(root, 3, 7, RNode.Serial(leaf.Certificate), deltaBase: 5);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, delta);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, delta, Numbered(root, 1, 6));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, delta, Numbered(root, 4, 8));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, complete, delta, Numbered(root, 1, 8));
    }

    /// <summary>A delta list on the complete list number 5, about <paramref name="serial"/> when a reason is given and silent about it otherwise.</summary>
    private static CertificateRevocationList Delta(RNode issuer, int daysAgo, int number, BigInteger serial, RevocationReason? reason = null) =>
        Numbered(issuer, daysAgo, number, reason is null ? null : serial, deltaBase: 5, reason: reason ?? RevocationReason.CertificateHold);

    [Fact]
    public void DeltaListsWithOneNumberThatDisagreeLeaveTheRevocation()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList complete = Numbered(root, 6, 5), holding = Numbered(root, 6, 5, serial);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, Delta(root, 3, 7, serial, RevocationReason.KeyCompromise), Delta(root, 3, 7, serial));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, Delta(root, 3, 7, serial, RevocationReason.CertificateHold), Delta(root, 2, 7, serial, RevocationReason.RemoveFromCrl));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, holding, Delta(root, 3, 7, serial), Delta(root, 2, 7, serial, RevocationReason.RemoveFromCrl));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(RevocationReason.RemoveFromCrl)]
    [InlineData(RevocationReason.CertificateHold)]
    public void APermanentRevocationInAnOlderDeltaStays(RevocationReason? newer)
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked,
            Numbered(root, 6, 5), Delta(root, 3, 6, serial, RevocationReason.KeyCompromise), Delta(root, 1, 7, serial, newer), Numbered(root, 1, 8));
    }

    [Fact]
    public void ALaterRemoveFromCrlLiftsAHold()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList removal = Delta(root, 1, 7, serial, RevocationReason.RemoveFromCrl);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 6, 5), Delta(root, 3, 6, serial, RevocationReason.CertificateHold), removal);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 6, 5, serial), Delta(root, 3, 6, serial), removal);
    }

    [Fact]
    public void ARemoveFromCrlThatIsNotLaterByDateAndNumberLiftsNothing()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList complete = Numbered(root, 6, 5);
        CertificateRevocationList hold = Delta(root, 3, 7, serial, RevocationReason.CertificateHold);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, Delta(root, 4, 6, serial, RevocationReason.RemoveFromCrl), hold);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, Delta(root, 4, 8, serial, RevocationReason.RemoveFromCrl), hold);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, complete, Delta(root, 1, 6, serial, RevocationReason.RemoveFromCrl), hold);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, Numbered(root, 6, 5, serial), Delta(root, 6, 4, serial, RevocationReason.RemoveFromCrl));

        // RFC 5280 §5.2.4: a delta list may carry the thisUpdate of the list it updates; its higher number says it came after.
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 6, 5, serial), Delta(root, 6, 7, serial, RevocationReason.RemoveFromCrl));
    }

    /// <summary>The past-time model, judged four days ago with data collected now, in every order of the lists.</summary>
    private static void EveryOrderAtAnEarlierTime(RNode root, Certificate leaf, RevocationStatus expected, params CertificateRevocationList[] crls)
    {
        foreach (CertificateRevocationList[] order in Orders(crls))
        {
            var options = new ValidationOptions
            {
                TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)],
                ReferenceTime = Now.AddDays(-4),
                RevocationDataTime = Now,
                RevocationModel = RevocationModel.PastTime,
                Revocation = new RevocationData { Crls = [.. order] },
                RevocationRequired = RevocationScope.EndEntity,
            };
            Assert.Equal(expected, PathValidator.Validate(leaf, options).SelectedPath!.Certificates[0].Revocation.Status);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void InThePastTimeModelARevocationAfterTheReferenceTimeDoesNotEndAHold(bool onADelta)
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList held = Numbered(root, 3, 5, serial);
        // On hold at the reference time, then revoked for good.
        CertificateRevocationList later = onADelta ? Delta(root, 1, 7, serial, RevocationReason.Superseded) : Numbered(root, 1, 6, serial, reason: RevocationReason.Superseded);
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Revoked, held, later);
    }

    [Fact]
    public void InThePastTimeModelAHoldEndsWithARemovalOrANewHoldThatBeginsLater()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList held = Numbered(root, 8, 5, serial);
        CertificateRevocationList clean = Numbered(root, 1, 12); // issued after the reference time, so it can answer "good" for then

        // Released before the time asked about.
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Good, held, Numbered(root, 6, 6), clean);
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Good, held, Delta(root, 6, 7, serial, RevocationReason.RemoveFromCrl), clean);

        // With no list issued at or after that time the hold is lifted, but nothing answers for then.
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Unknown, held, Numbered(root, 6, 6));

        // A release issued after the time asked about does not show that the hold had ended by then.
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Revoked, held, Numbered(root, 1, 6, serial));
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Revoked, held, Delta(root, 1, 7, serial, RevocationReason.CertificateHold));
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Revoked, held, clean);
        EveryOrderAtAnEarlierTime(root, leaf.Certificate, RevocationStatus.Revoked, held, Delta(root, 1, 7, serial, RevocationReason.RemoveFromCrl));
    }

    /// <summary>A list issued <paramref name="daysAgo"/> days ago whose nextUpdate has passed.</summary>
    private static CertificateRevocationList Expired(RNode issuer, int daysAgo, int number, BigInteger serial, int? deltaBase = null) =>
        RevocationListBuilder.Create(
            new RevocationListOptions
            {
                ThisUpdate = Now.AddDays(-daysAgo),
                NextUpdate = Now.AddHours(-1),
                Number = number,
                DeltaBaseNumber = deltaBase,
                Revoked = [new RevokedCertificateInfo(serial, Now.AddDays(-daysAgo - 1), RevocationReason.CertificateHold)],
            },
            issuer.Signer,
            issuer.Certificate);

    [Theory]
    [InlineData(null)]
    [InlineData(5)] // a delta on the releasing list's predecessor
    [InlineData(11)] // a delta on a complete list that was not supplied
    public void AReleaseDoesNotCountAgainstALaterHoldInDataPastItsNextUpdate(int? deltaBase)
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList held = Numbered(root, 8, 10, serial), release = Numbered(root, 5, 11);
        CertificateRevocationList again = Expired(root, 3, 12, serial, deltaBase);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Revoked, held, release, again);
        Assert.Contains("does not follow it", Check(root, leaf.Certificate, [release, again, held]).Revocation.Reason, StringComparison.Ordinal);

        // A release after that data counts; data past its nextUpdate that is older than the release changes nothing; alone it revokes nothing.
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, held, release, again, Numbered(root, 1, 13));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, held, release, Expired(root, 6, 9, serial, deltaBase));
        EveryOrder(root, leaf.Certificate, RevocationStatus.Unknown, again);
    }

    [Fact]
    public void AReleaseDoesNotCountAgainstALaterHoldInAnOcspResponsePastItsNextUpdate()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        CertificateRevocationList held = Numbered(root, 8, 10, serial), release = Numbered(root, 5, 11);
        OcspBasicResponse again = Ocsp(root, leaf.Certificate, 60, true, RevocationReason.CertificateHold);
        CertificateReport report = Check(root, leaf.Certificate, [held, release], [again]);
        Assert.Equal(RevocationStatus.Revoked, report.Revocation.Status);
        Assert.Contains("does not follow it", report.Revocation.Reason, StringComparison.Ordinal);
        Assert.Equal(RevocationStatus.Good, Check(root, leaf.Certificate, [held, release, Numbered(root, 1, 12)], [again]).Revocation.Status);
        Assert.Equal(RevocationStatus.Good, Check(root, leaf.Certificate, [held, Numbered(root, 1, 11)], [again]).Revocation.Status);
        Assert.Equal(RevocationStatus.Unknown, Check(root, leaf.Certificate, ocsp: [again]).Revocation.Status);
    }

    [Fact]
    public void AHoldOnADeltaIsLiftedByANewerCompleteList()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 4, 5), Delta(root, 3, 6, serial, RevocationReason.CertificateHold), Numbered(root, 2, 7));
    }

    [Fact]
    public void ACompleteListThatCatchesUpWithItsDeltasLeavesAReleasedCertificateGood()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        BigInteger serial = RNode.Serial(leaf.Certificate);
        EveryOrder(root, leaf.Certificate, RevocationStatus.Good, Numbered(root, 3, 5, serial), Delta(root, 2, 6, serial, RevocationReason.RemoveFromCrl), Numbered(root, 2, 6));
    }

    [Fact]
    public void DataThatDoesNotApplyOrVerifyDoesNotCountTowardsTheLimit()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode other = RNode.Make("Other", null, true);
        using RNode sameName = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList[] unrelated = [.. Enumerable.Range(2, 4).Select(d => Crl(other, d)), .. Enumerable.Range(2, 4).Select(d => Crl(sameName, d))];
        CertificateRevocationList revoking = Crl(root, 1, RNode.Serial(leaf.Certificate));
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, [.. unrelated, revoking], limit: 1).Revocation.Status);
        Assert.Equal(RevocationStatus.Good, Check(root, leaf.Certificate, [.. unrelated, Crl(root, 1)], limit: 1).Revocation.Status);

        // A second copy of a list is the same list.
        CertificateRevocationList clean = Crl(root, 2);
        Assert.Equal(RevocationStatus.Good, Check(root, leaf.Certificate, [clean, clean, clean], limit: 1).Revocation.Status);
    }

    [Fact]
    public void PastTheLimitTheStatusIsUnknownUnlessARevocationWasFound()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        CertificateRevocationList revoking = Crl(root, 1, RNode.Serial(leaf.Certificate));
        CertificateRevocationList[] clean = [Crl(root, 5), Crl(root, 4)];
        CertificateReport unread = Check(root, leaf.Certificate, [.. clean, Crl(root, 3)], limit: 2);
        Assert.Equal(RevocationStatus.Unknown, unread.Revocation.Status);
        Assert.Contains("limit", unread.Revocation.Reason, StringComparison.Ordinal);
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, [.. clean, revoking], limit: 2).Revocation.Status);
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, [revoking, .. clean], limit: 2).Revocation.Status);
    }

    [Fact]
    public void OcspResponsesAboutOthersDoNotCountAndTheLimitLeavesUnknown()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("leaf", root, false);
        using RNode bystander = RNode.Make("bystander", root, false);
        OcspBasicResponse[] others = [.. Enumerable.Range(2, 4).Select(h => Ocsp(root, bystander.Certificate, h, false))];
        OcspBasicResponse revoked = Ocsp(root, leaf.Certificate, 1, true);
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, ocsp: [.. others, revoked], limit: 1).Revocation.Status);

        OcspBasicResponse[] good = [Ocsp(root, leaf.Certificate, 3, false), Ocsp(root, leaf.Certificate, 2, false)];
        Assert.Equal(RevocationStatus.Unknown, Check(root, leaf.Certificate, [Crl(root, 2)], [.. good, Ocsp(root, leaf.Certificate, 4, false)], limit: 1).Revocation.Status);
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, [Crl(root, 2)], [.. good, revoked], limit: 1).Revocation.Status);
        Assert.Equal(RevocationStatus.Revoked, Check(root, leaf.Certificate, ocsp: [revoked, .. good], limit: 1).Revocation.Status);
    }
}
