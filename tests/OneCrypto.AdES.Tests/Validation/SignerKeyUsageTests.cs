using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

public class SignerKeyUsageTests
{
    // RFC 5280 §4.2.1.3: signing needs digitalSignature or nonRepudiation where the certificate states its key usage.
    [Theory]
    [InlineData(KeyUsages.DigitalSignature, true)]
    [InlineData(KeyUsages.NonRepudiation, true)]
    [InlineData(KeyUsages.None, true)]
    [InlineData(KeyUsages.KeyAgreement, false)]
    public void ASignerNeedsAKeyUsageThatAllowsSigning(KeyUsages usage, bool passes)
    {
        AdesKit kit = AdesKit.Shared;
        CertificateProfile profile = new() { Name = "usage " + usage, KeyUsages = usage, MaxValidity = TimeSpan.FromDays(800), AllowedSubjectAlternativeNames = [.. CertificateProfile.SMime.AllowedSubjectAlternativeNames] };
        TestSigner s = kit.Signer(KeyKind.P256, profile: profile);
        SignedData cms = CadesSigner.Sign("content"u8.ToArray(), new CmsSignerSpec { Certificate = s.Certificate, Key = s.Key }, CadesRoundTripTests.Options(CadesLevel.Basic));
        CadesSignerReport signer = Assert.Single(CadesVerifier.Verify(cms, kit.Verify(kit.Now, CadesRoundTripTests.Revocation())).Signers);
        Assert.Equal(passes ? ValidationIndication.TotalPassed : ValidationIndication.Indeterminate, signer.Validation.Indication);
        Assert.Equal(passes ? ValidationSubIndication.None : ValidationSubIndication.ChainConstraintsFailure, signer.Validation.SubIndication);
        if (!passes)
        {
            Assert.Contains("neither digitalSignature nor nonRepudiation", signer.Validation.Reason, StringComparison.Ordinal);
        }

        // A policy that waives the signer's key usage (RequireSigningKeyUsage) accepts it.
        ValidationPolicy waived = new()
        {
            Name = "test", TrustSource = new StaticTrustSource("test", [kit.Anchor]), ExtraCertificates = kit.Chain, ExtraRevocation = CadesRoundTripTests.Revocation(), RequireSigningKeyUsage = false,
        };
        SignatureValidationResult any = SignatureValidator.Validate(CadesReader.ToValidationInputs(cms)[0], waived, kit.Now);
        Assert.Equal(ValidationIndication.TotalPassed, any.Indication);
    }
}
