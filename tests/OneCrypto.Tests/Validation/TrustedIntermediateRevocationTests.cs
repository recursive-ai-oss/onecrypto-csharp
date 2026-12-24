using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using static OneCrypto.Tests.Validation.RNode;

namespace OneCrypto.Tests.Validation;

// A trust anchor that another certificate issued: supplied data that shows it revoked counts (RFC 5280 §6.3.3).
public class TrustedIntermediateRevocationTests
{
    private static CertificateRevocationList List(RNode issuer, Certificate? listed, X509Signer? signer = null) =>
        RevocationListBuilder.Create(
            new RevocationListOptions
            {
                ThisUpdate = Now.AddDays(-1),
                NextUpdate = Now.AddDays(20),
                Number = 2,
                Revoked = listed is null ? [] : [new RevokedCertificateInfo(Serial(listed), Now.AddDays(-2), RevocationReason.KeyCompromise)],
            },
            signer ?? issuer.Signer,
            issuer.Certificate);

    private static ValidationReport Validate(Certificate target, RNode[] anchors, Certificate[] pool, params CertificateRevocationList[] crls) =>
        PathValidator.Validate(target, Options(anchors, pool, new RevocationData { Crls = crls }));

    [Fact]
    public void ARevokedIntermediateThatIsAlsoTrustedDoesNotCarryTheLeaf()
    {
        using RNode root = Make("Root", null, true), ca = Make("CA", root, true), leaf = Make("leaf", ca, false);
        ValidationReport r = Validate(leaf.Certificate, [root, ca], [], List(ca, null), List(root, ca.Certificate));
        Assert.Equal(ValidationVerdict.Invalid, r.Verdict);
        Assert.Equal(ValidationRule.Revocation, r.DecidingRule!.Rule);

        ValidationReport clean = Validate(leaf.Certificate, [root, ca], [], List(ca, null), List(root, null));
        Assert.True(clean.IsValid, clean.ToString());
    }

    [Fact]
    public void TheSameHoldsWhenOnlyTheIntermediateIsTrustedAndItsIssuerIsAtHand()
    {
        using RNode root = Make("Root", null, true), ca = Make("CA", root, true), leaf = Make("leaf", ca, false);
        Assert.Equal(ValidationVerdict.Invalid, Validate(leaf.Certificate, [ca], [root.Certificate], List(root, ca.Certificate)).Verdict);
        Assert.True(Validate(leaf.Certificate, [ca], [root.Certificate], List(root, null)).IsValid);
    }

    [Fact]
    public void WithNothingToVouchForTheDataTheAnswerIsUndecided()
    {
        using RNode root = Make("Root", null, true), ca = Make("CA", root, true), leaf = Make("leaf", ca, false);
        ValidationReport r = Validate(leaf.Certificate, [ca], [], List(root, ca.Certificate));
        Assert.Equal(ValidationVerdict.Indeterminate, r.Verdict);
        Assert.Equal(VerificationOutcome.Indeterminate, r.Outcome);
    }

    [Fact]
    public void AWorkLimitNeverHidesTheRevocationOfATrustedIntermediate()
    {
        using RNode root = Make("Root", null, true), ca = Make("CA", root, true), leaf = Make("leaf", ca, false);
        for (int checks = 0; checks <= 12; checks++)
        {
            ValidationOptions o = Options([root, ca], [], new RevocationData { Crls = [List(ca, null), List(root, ca.Certificate)] });
            ValidationReport r = PathValidator.Validate(leaf.Certificate, new ValidationOptions
            {
                TrustAnchors = o.TrustAnchors,
                ReferenceTime = o.ReferenceTime,
                Revocation = o.Revocation,
                Limits = new ValidationLimits { MaxSignatureChecks = checks },
            });
            Assert.False(r.IsValid, $"{checks}: {r}");
        }
    }

    [Fact]
    public void AListItsIssuerDidNotSignRevokesNothing()
    {
        using RNode root = Make("Root", null, true), ca = Make("CA", root, true), leaf = Make("leaf", ca, false), other = Make("Root", null, true);
        ValidationReport r = Validate(leaf.Certificate, [root, ca], [], List(root, ca.Certificate, other.Signer));
        Assert.True(r.IsValid, r.ToString());
    }
}
