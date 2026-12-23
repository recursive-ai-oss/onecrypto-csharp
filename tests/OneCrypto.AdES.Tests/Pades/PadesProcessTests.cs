using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Pades;

/// <summary>PAdES through the one EN 319 102-1 process: the package's own PDF-neutral mapping over files the `.Pdf` bridge wrote (ETSI EN 319 142-1).</summary>
public class PadesProcessTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;

    private static string Fixture(string name, [System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "testdata", "scan", "pdf", name));

    internal static ValidationPolicy Policy() => new()
    {
        Name = "test",
        TrustSource = new StaticTrustSource("kit", [Kit.Anchor]),
        Revocation = RevocationScope.AllCertificates,
        ExtraCertificates = Kit.Chain,
    };

    internal static async Task<(byte[] Pdf, ValidationMaterial Material)> MakeAsync(PadesLevel level, byte[]? input = null)
    {
        TestSigner s = Kit.Signer(KeyKind.P256);
        DateTimeOffset at = Kit.Now;
        RevocationData revocation = AdesKit.Merge(Kit.Crls(at), Kit.Ocsp(at, s.Certificate, Kit.TsaCertificate));
        var vd = new PadesValidationData { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = at, Revocation = revocation };
        PadesTimestampFunction tsa = (request, ct) => ValueTask.FromResult(Kit.Authority.Handle(request.Encoded, at).Encoded.ToArray());
        using var doc = PdfDocument.Open(input ?? File.ReadAllBytes(Fixture("unsigned.pdf")), new PdfOpenOptions { AllowEditing = true });
        using var ms = new MemoryStream();
        doc.SignPades(ms, s.Key, s.Certificate, s.Chain, new PadesSignOptions { Level = PadesLevel.Timestamped, ReferenceTime = at, Timestamp = tsa });
        byte[] pdf = ms.ToArray();
        if (level > PadesLevel.Timestamped)
        {
            pdf = await PadesAugmenter.AugmentAsync(pdf, new PadesAugmentOptions { Level = level, Timestamp = tsa, ValidationData = vd });
        }

        var material = new ValidationMaterial { Certificates = [.. Kit.Chain, Kit.TsaCertificate, Kit.Root.Certificate], Revocation = revocation };
        return (pdf, material);
    }

    [Theory]
    [InlineData(PadesLevel.LongTerm, SignatureLevel.BaselineLT)]
    [InlineData(PadesLevel.LongTermArchive, SignatureLevel.BaselineLTA)]
    public async Task APadesFileIsJudgedByTheProcessAtItsLevel(PadesLevel level, SignatureLevel expected)
    {
        (byte[] pdf, ValidationMaterial material) = await MakeAsync(level);
        using PdfDocument file = PdfDocument.Open(pdf);
        IReadOnlyList<SignatureValidationInput> inputs = RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(PadesMapper.Views(file), material);
        SignatureValidationInput input = Assert.Single(inputs);
        Assert.Equal(SignatureFormat.PAdES, input.Format);
        Assert.Equal(level == PadesLevel.LongTermArchive, input.TimeStamps.Any(static t => t.Kind == TimeStampKind.Archive));

        SignatureValidationResult r = SignatureValidator.Validate(input, Policy(), Kit.Now.AddHours(1));
        Assert.True(r.Indication == ValidationIndication.TotalPassed, r.Indication + "/" + r.SubIndication + " " + r.Reason);
        Assert.Equal(expected, r.Level);
        Assert.NotEmpty(ValidationReportWriter.Write(r, null));
    }

    [Fact]
    public async Task ThePdfBridgeGivesTheEtsiVerdictAndReportInOneCall()
    {
        (byte[] pdf, _) = await MakeAsync(PadesLevel.LongTermArchive);
        using PdfDocument file = PdfDocument.Open(pdf);
        PdfEtsiReport r = file.ValidateEtsiAt([Kit.Root.Certificate], Kit.Now.AddHours(1));
        SignatureValidationResult one = Assert.Single(r.Signatures);
        Assert.Equal(ValidationIndication.TotalPassed, one.Indication);
        Assert.True(r.AllPassed);
        Assert.Null(Assert.Single(r.Qualifications));
        Assert.NotNull(r.Report);

        byte[] bad = [.. pdf];
        bad[200] ^= 0x20;
        using PdfDocument tampered = PdfDocument.Open(bad);
        Assert.False(tampered.ValidateEtsiAt([Kit.Root.Certificate], Kit.Now.AddHours(1)).AllPassed);
    }

    [Fact]
    public async Task AChangedByteInTheSignedRangeFailsAndAFileTimeStampsDoNotMakeItPass()
    {
        (byte[] pdf, ValidationMaterial material) = await MakeAsync(PadesLevel.LongTermArchive);
        byte[] bad = [.. pdf];
        bad[200] ^= 0x20;
        using PdfDocument file = PdfDocument.Open(bad);
        IReadOnlyList<SignatureValidationResult> results = PadesValidator.ValidateAll(PadesMapper.Views(file), null, Policy(), Kit.Now.AddHours(1));
        _ = material;
        Assert.NotEqual(ValidationIndication.TotalPassed, Assert.Single(results).Indication);
    }

    [Fact]
    public void ABrokenByteRangeOrContentsIsAFormatFailureNotAnException()
    {
        var views = new List<PadesSignatureView>
        {
            new() { SubFilter = "ETSI.CAdES.detached", Contents = new byte[] { 1, 2, 3 }, OpenSignedData = () => null, Position = 10, FieldName = "garbage" },
        };
        SignatureValidationResult r = Assert.Single(PadesValidator.ValidateAll(views, null, Policy(), Kit.Now));
        Assert.Equal(ValidationIndication.TotalFailed, r.Indication);
        Assert.Equal(ValidationSubIndication.FormatFailure, r.SubIndication);
    }

    [Fact]
    public async Task ADssWithUnreadableObjectsNamesThemAndStillWorks()
    {
        (byte[] _, ValidationMaterial material) = await MakeAsync(PadesLevel.Timestamped);
        var dss = new PadesDss
        {
            Certificates = [.. material.Certificates.Select(static c => c.Encoded), new byte[] { 1, 2, 3 }],
            Crls = [new byte[] { 0x30, 0x03, 1, 2, 3 }],
            OcspResponses = [new byte[] { 0x30, 0x00 }],
        };
        ValidationMaterial read = dss.ToMaterial(out IReadOnlyList<string> unreadable);
        Assert.Equal(material.Certificates.Count, read.Certificates.Count);
        Assert.Equal(3, unreadable.Count);
    }
}
