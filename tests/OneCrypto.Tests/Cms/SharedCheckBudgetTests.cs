using System.Text;
using OneCrypto.Tests.Validation;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Validation;
using static OneCrypto.Tests.Validation.RNode;

namespace OneCrypto.Tests.Cms;

// The path validations of one verification share a budget of twice MaxSignatureChecks; a signature they have in common is charged once.
public class SharedCheckBudgetTests
{
    private const int Signers = 20;

    // How many of the signers had their path decided: each needs its own certificate checked, and all of them the one CA certificate.
    private static int Decided(int checks)
    {
        using RNode root = Make("Root", null, true), ca = Make("CA", root, true);
        RNode[] leaves = [.. Enumerable.Range(0, Signers).Select(i => Make("signer " + i, ca, false))];
        SignedData message = SignedData.Create(Encoding.ASCII.GetBytes("content"), [.. leaves.Select(l => new CmsSignerSpec { Certificate = l.Certificate, Signer = l.Signer })]);
        SignedDataReport report = message.Verify(new SignedDataVerifyOptions
        {
            ExtraCertificates = [ca.Certificate],
            Chain = new ValidationOptions
            {
                TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)],
                ReferenceTime = Now,
                Limits = new ValidationLimits { MaxSignatureChecks = checks },
            },
        });
        foreach (RNode leaf in leaves)
        {
            leaf.Dispose();
        }

        return report.Signers.Count(s => s.Checks.Any(c => c.Rule == "chain" && c.Status is not (CmsCheckStatus.Unsupported or CmsCheckStatus.Failed)));
    }

    [Fact]
    public void ManySignersUnderOneAuthorityAreAllDecided()
    {
        Assert.Equal(Signers, Decided(ValidationLimits.Default.MaxSignatureChecks));
        // 21 different signatures, within twice twelve.
        Assert.Equal(Signers, Decided(12));
    }

    [Fact]
    public void TheSignersDrawOnOneBudget() => Assert.InRange(Decided(8), 1, Signers - 1);
}
