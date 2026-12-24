using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.Pades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Pdf;
using PadesMapper = RecursiveAI.OneCrypto.AdES.Tests.Pades.PadesMapper;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

/// <summary>What a signature carries and no rule reads is named in the result, and leaves the verdict alone.</summary>
public class UncheckedContentTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;

    [Theory]
    [InlineData("1.2.840.113549.1.9.16.2.48")]
    [InlineData("1.2.840.113549.1.9.16.2.27")]
    [InlineData("1.2.840.113549.1.9.16.2.25")]
    public void AnUnsignedAttributeThatIsNotReadIsNamed(string oid)
    {
        SignedData cms = CadesSigner.Sign("content"u8.ToArray(), CadesRoundTripTests.Spec(KeyKind.Rsa2048), CadesRoundTripTests.Options(CadesLevel.Basic));
        SignedData extra = cms.WithUnsignedAttribute(0, CmsAttributeEntry.Create(oid, [0x05, 0x00]));
        CadesSignerReport report = Assert.Single(CadesVerifier.Verify(extra, Kit.Verify(Kit.Now, CadesRoundTripTests.Revocation())).Signers);
        Assert.Equal(CadesVerdict.Valid, report.Verdict);
        Assert.Contains(report.Checks, c => c.Rule == "not-checked" && c.Status == CmsCheckStatus.Warning && c.Reason.Contains(oid, StringComparison.Ordinal));
        Assert.Contains(report.Validation.Warnings, w => w.Contains(oid, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ADocumentTimeStampThatCannotBeReadIsNamedOnEverySignature()
    {
        (byte[] pdf, ValidationMaterial material) = await PadesProcessTests.MakeAsync(PadesLevel.LongTerm);
        using var file = OnePdf.PdfDocument.Open(pdf);
        PadesSignatureView[] views =
        [
            .. PadesMapper.Views(file),
            new PadesSignatureView { FieldName = "Stamp9", SubFilter = "ETSI.RFC3161", Contents = new byte[] { 1, 2, 3 }, OpenSignedData = static () => null, Position = long.MaxValue },
        ];
        SignatureValidationResult one = Assert.Single(PadesValidator.Validate(views, material, PadesProcessTests.Policy(), Kit.Now.AddHours(1)));
        Assert.Contains(one.Warnings, static w => w.Contains("Stamp9", StringComparison.Ordinal));
    }
}

/// <summary>CAdES signatures by Ed448 use SHAKE256 as their message digest (RFC 8419).</summary>
public class CadesEd448Tests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnEd448SignatureVerifies(bool detached)
    {
        AdesKit kit = AdesKit.Shared;
        byte[] content = "content"u8.ToArray();
        SignedData cms = CadesSigner.Sign(content, CadesRoundTripTests.Spec(KeyKind.Ed448), CadesRoundTripTests.Options(CadesLevel.Basic, detached));
        CadesReport report = detached
            ? await CadesVerifier.VerifyDetachedAsync(cms, new MemoryStream(content), kit.Verify(kit.Now, CadesRoundTripTests.Revocation()), TestContext.Current.CancellationToken)
            : CadesVerifier.Verify(cms, kit.Verify(kit.Now, CadesRoundTripTests.Revocation()));
        CadesSignerReport signer = Assert.Single(report.Signers);
        Assert.True(signer.Validation.Indication == ValidationIndication.TotalPassed, signer.Validation.Indication + " " + signer.Validation.SubIndication);
    }
}
