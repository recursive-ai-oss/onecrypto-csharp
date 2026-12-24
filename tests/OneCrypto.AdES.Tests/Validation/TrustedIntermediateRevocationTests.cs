using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using static RecursiveAI.OneCrypto.AdES.Tests.Validation.ProcessKit;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

// A trusted CA that the root above it shows revoked (EN 319 102-1 §5.2.6.4 step 4).
public class TrustedIntermediateRevocationTests
{
    private static readonly ProcessKit Kit = Shared;

    [Theory]
    [InlineData(false, ValidationIndication.TotalPassed, ValidationSubIndication.None)]
    [InlineData(true, ValidationIndication.Indeterminate, ValidationSubIndication.RevokedCaNoPoe)]
    public void ARevocationOfATrustedIntermediateDecides(bool revoked, ValidationIndication indication, ValidationSubIndication sub)
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        DateTimeOffset now = At(2025, 6, 1);
        RevocationData lists = Kit.Crls(now.AddDays(-1));
        CertificateRevocationList root = Kit.Root.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = now.AddDays(-1),
            NextUpdate = now.AddDays(29),
            Number = 4,
            Revoked = revoked ? [new RevokedCertificateInfo(Kit.Intermediate.Certificate.SerialNumberValue, now.AddDays(-10), RevocationReason.KeyCompromise)] : [],
        });
        SignatureValidationInput input = Signature(cert, key, "content"u8.ToArray(), [Kit.Intermediate.Certificate], revocation: new RevocationData { Crls = [lists.Crls[0], root] });
        var policy = new ValidationPolicy { TrustSource = StaticTrustSource.FromCertificates("both", [Kit.Root.Certificate, Kit.Intermediate.Certificate]) };
        SignatureValidationResult r = SignatureValidator.Validate(input, policy, now);
        Assert.True(r.Indication == indication && r.SubIndication == sub, r.ToString());
    }
}
