using System.Text;
using System.Xml.Linq;
using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Tests.Validation;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Pades;

/// <summary>What was added to a PDF after it was signed is part of every ETSI verdict (ISO 32000-2 §12.8, EN 319 102-1 §5.2.8).</summary>
public class PadesChangesTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;

    private static DateTimeOffset Later => Kit.Now.AddHours(1);

    [Theory]
    [InlineData(PadesLevel.Timestamped)]
    [InlineData(PadesLevel.LongTermArchive)]
    public async Task APageAddedAfterSigningFailsEveryEtsiRoute(PadesLevel level)
    {
        (byte[] honest, ValidationMaterial material) = await PadesProcessTests.MakeAsync(level);
        byte[] changed = Edit(honest, static d => d.InsertBlankPage(1, 612, 792));
        using PdfDocument file = PdfDocument.Open(changed);

        PdfEtsiReport report = file.ValidateEtsiAt([Kit.Root.Certificate], Later);
        SignatureValidationResult one = Assert.Single(report.Signatures);
        Assert.False(report.AllPassed);
        Assert.Equal(ValidationIndication.TotalFailed, one.Indication);
        Assert.Equal(ValidationSubIndication.HashFailure, one.SubIndication);
        Assert.Contains("not permitted", one.Reason, StringComparison.Ordinal);
        Assert.Contains(one.Constraints, static c => c.Name == "PdfChangesAfterSigning" && c.Status == ValidationIndication.TotalFailed);
        XNamespace vr = report.Report!.Root!.Name.Namespace;
        Assert.Equal(one.Reason, Assert.Single(report.Report.Descendants(vr + "ReportData")).Element(vr + "Value")!.Value);

        SignatureValidationResult direct = Assert.Single(PadesValidator.Validate(PadesMapper.Views(file), material, PadesProcessTests.Policy(), Later));
        Assert.Equal(ValidationIndication.TotalFailed, direct.Indication);
        SignatureValidationInput input = Assert.Single(RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(PadesMapper.Views(file), material));
        Assert.Equal(ValidationIndication.TotalFailed, SignatureValidator.Validate(input, PadesProcessTests.Policy(), Later).Indication);
    }

    [Fact]
    public async Task TheReportOnAChangedFileMatchesTheSchema()
    {
        (byte[] honest, _) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive);
        using PdfDocument file = PdfDocument.Open(Edit(honest, static d => d.InsertBlankPage(1, 612, 792)));
        ValidationReportTests.AssertMatchesSchema(file.ValidateEtsiAt([Kit.Root.Certificate], Later).Report!);
    }

    [Fact]
    public async Task AChangedFileIsNotReportedAsQualified()
    {
        (byte[] honest, _) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive);
        TrustedListSet lists = Lists();

        using PdfDocument file = PdfDocument.Open(honest);
        PdfEtsiReport before = file.ValidateEtsiAt([Kit.Root.Certificate], Later, lists);
        Assert.NotEqual(SignatureQualificationLevel.NotValid, Assert.Single(before.Qualifications)!.Level);

        using PdfDocument changed = PdfDocument.Open(Edit(honest, static d => d.InsertBlankPage(1, 612, 792)));
        PdfEtsiReport after = changed.ValidateEtsiAt([Kit.Root.Certificate], Later, lists);
        Assert.Equal(SignatureQualificationLevel.NotValid, Assert.Single(after.Qualifications)!.Level);
        XNamespace vr = after.Report!.Root!.Name.Namespace;
        Assert.EndsWith("total-failed", Assert.Single(after.Report.Descendants(vr + "SignatureValidationStatus")).Element(vr + "MainIndication")!.Value, StringComparison.Ordinal);
        Assert.EndsWith(":NotValid", Assert.Single(after.Report.Descendants(vr + "SignatureQualityInformation")).Value, StringComparison.Ordinal);
    }

    private static TrustedListSet Lists()
    {
        byte[] lotl = Encoding.UTF8.GetBytes(SyntheticTl.Lotl("https://tl.example.test/xx.xml", Kit.Root.Certificate));
        byte[] tl = Encoding.UTF8.GetBytes(SyntheticTl.List("Test Trust Services", Kit.Intermediate.Certificate, ("granted", "2016-07-01T00:00:00Z", SyntheticTl.Asi(TrustedListUris.ForESignatures))));
        var pins = new PinnedHashVerifier();
        pins.Pin(lotl);
        pins.Pin(tl);
        return TrustedListSet.Load(lotl, new Dictionary<string, ReadOnlyMemory<byte>> { ["https://tl.example.test/xx.xml"] = tl },
            new TrustedListOptions { ListOfListsSigners = [Kit.Root.Certificate], Verifier = pins });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AChangeThatCouldNotBeCheckedIsIndeterminate(bool onTheDocumentTimeStamp)
    {
        (byte[] pdf, ValidationMaterial material) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive);
        using PdfDocument file = PdfDocument.Open(pdf);
        PadesSignatureView[] views =
        [
            .. PadesMapper.Views(file).Select(v => (v.SubFilter == "ETSI.RFC3161") != onTheDocumentTimeStamp ? v : new PadesSignatureView
            {
                FieldName = v.FieldName,
                SubFilter = v.SubFilter,
                Contents = v.Contents,
                OpenSignedData = v.OpenSignedData,
                Position = v.Position,
                CheckChanges = static _ => new PadesChange(PadesChangeStatus.NotChecked, "could not be checked"),
            }),
        ];

        SignatureValidationResult one = Assert.Single(PadesValidator.Validate(views, material, PadesProcessTests.Policy(), Later));
        Assert.Equal(ValidationIndication.Indeterminate, one.Indication);
        Assert.Equal(ValidationSubIndication.SigConstraintsFailure, one.SubIndication);
        Assert.Equal("could not be checked", one.Reason);
        SignatureValidationInput input = Assert.Single(RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(views, material));
        Assert.False(SignatureValidator.Validate(input, PadesProcessTests.Policy(), Later).IsValid);

        SignatureValidationResult untouched = Assert.Single(PadesValidator.Validate(PadesMapper.Views(file), material, PadesProcessTests.Policy(), Later));
        Assert.True(untouched.IsValid, untouched.Reason);
    }

    [Fact]
    public async Task AViewTheCallerBuiltSaysThatLaterChangesWereNotChecked()
    {
        (byte[] pdf, ValidationMaterial material) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive);
        using PdfDocument file = PdfDocument.Open(pdf);
        PadesSignatureView[] own =
        [
            .. PadesMapper.Views(file).Select(static v => new PadesSignatureView { SubFilter = v.SubFilter, Contents = v.Contents, OpenSignedData = v.OpenSignedData, Position = v.Position }),
        ];

        SignatureValidationResult one = Assert.Single(PadesValidator.Validate(own, material, PadesProcessTests.Policy(), Later));
        Assert.True(one.IsValid, one.Reason);
        Assert.Contains(one.Warnings, static w => w.Contains("has not been checked", StringComparison.Ordinal));
        SignatureValidationInput input = Assert.Single(RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(own, material));
        Assert.Contains(input.FormatFindings, static f => f.Rule == "pades.changes" && !f.Fatal);

        SignatureValidationResult checkedView = Assert.Single(PadesValidator.Validate(PadesMapper.Views(file), material, PadesProcessTests.Policy(), Later));
        Assert.DoesNotContain(checkedView.Warnings, static w => w.Contains("has not been checked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ALaterVisibleSignatureCountsWhenItLeadsToAnAnchorOfTheCallersPolicy()
    {
        (byte[] first, ValidationMaterial material) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive);
        byte[] trusted = await SignVisibly(first, Kit);
        // A signer of another PKI, which the policy does not anchor; the file carries that PKI's certificates.
        AdesKit other = AdesKit.CreateRsaOnly();
        byte[] stranger = await SignVisibly(first, other);

        SignatureValidationResult[] both = Validate(trusted, material);
        Assert.Equal(2, both.Length);
        Assert.All(both, static r => Assert.True(r.IsValid, r + " " + r.Reason));

        SignatureValidationResult earlier = Validate(stranger, material)[0];
        Assert.Equal(ValidationIndication.Indeterminate, earlier.Indication);
        Assert.Equal(ValidationSubIndication.SigConstraintsFailure, earlier.SubIndication);

        // The inputs of the mapper are made without a policy, so no later visible signature counts there.
        using PdfDocument file = PdfDocument.Open(trusted);
        SignatureValidationInput input = RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(PadesMapper.Views(file), material)[0];
        Assert.False(SignatureValidator.Validate(input, PadesProcessTests.Policy(), Later).IsValid);
    }

    private static SignatureValidationResult[] Validate(byte[] pdf, ValidationMaterial material)
    {
        using PdfDocument file = PdfDocument.Open(pdf);
        return [.. PadesValidator.Validate(PadesMapper.Views(file), material, PadesProcessTests.Policy(), Later)];
    }

    // Only the later signer's PKI differs between the two files; both time-stamps come from the anchored one.
    private static async Task<byte[]> SignVisibly(byte[] pdf, AdesKit pki)
    {
        TestSigner signer = pki.Signer(KeyKind.Rsa2048);
        DateTimeOffset at = Kit.Now;
        RevocationData revocation = AdesKit.Merge(Kit.Crls(at), pki.Crls(at), pki.Ocsp(at, signer.Certificate), Kit.Ocsp(at, Kit.TsaCertificate));
        PadesTimestampFunction tsa = (request, ct) => ValueTask.FromResult(Kit.Authority.Handle(request.Encoded, at).Encoded.ToArray());
        using var doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true });
        using var ms = new MemoryStream();
        doc.SignPades(ms, signer.Key, signer.Certificate, signer.Chain, new PadesSignOptions
        {
            Level = PadesLevel.Timestamped,
            ReferenceTime = at,
            Timestamp = tsa,
            Pdf = new PdfSigningOptions { PageIndex = 0, Rectangle = new PdfRectangle(40, 100, 300, 160), SignerName = "Second" },
        });
        return await PadesAugmenter.AugmentAsync(ms.ToArray(), new PadesAugmentOptions
        {
            Level = PadesLevel.LongTermArchive,
            Timestamp = tsa,
            ValidationData = new PadesValidationData { TrustAnchors = [Kit.Anchor, pki.Anchor], Intermediates = [.. Kit.Chain, .. pki.Chain], ReferenceTime = at, Revocation = revocation },
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AHighlightOrABoxedEmptySignatureFieldAddedAfterSigningIsIndeterminate(bool emptyField)
    {
        (byte[] pdf, _) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive);
        byte[] changed = Edit(pdf, emptyField ? AddEmptySignatureField : AddHighlight);
        using PdfDocument file = PdfDocument.Open(changed);

        SignatureValidationResult one = Assert.Single(file.ValidateEtsiAt([Kit.Root.Certificate], Later).Signatures);
        Assert.Equal(ValidationIndication.Indeterminate, one.Indication);
        Assert.Equal(ValidationSubIndication.SigConstraintsFailure, one.SubIndication);
    }

    private static void AddHighlight(PdfDocument doc) => doc.Pages[0].AddMarkupAnnotation(new PdfMarkupAnnotationOptions
    {
        Kind = PdfMarkupKind.Highlight,
        Rectangle = new PdfRectangle(40, 695, 200, 715),
        Quads = [new PdfMarkupQuad(40, 715, 200, 715, 40, 695, 200, 695)],
    });

    // A field for the next signer, with a box on the page.
    private static void AddEmptySignatureField(PdfDocument doc)
    {
        var rect = new PdfArray();
        foreach (int v in new[] { 40, 100, 300, 160 })
        {
            rect.Append(new PdfInteger(v));
        }

        var field = new PdfDictionary();
        field.SetEntry("Type", new PdfName("Annot"));
        field.SetEntry("Subtype", new PdfName("Widget"));
        field.SetEntry("FT", new PdfName("Sig"));
        field.SetEntry("T", PdfString.FromText("Next"));
        field.SetEntry("Rect", rect);
        field.SetEntry("F", new PdfInteger(4));
        PdfReference added = doc.AddObject(field);
        doc.Pages[0].Dictionary.GetArray("Annots")!.Append(added);
        doc.Catalog.GetDictionary("AcroForm")!.GetArray("Fields")!.Append(added);
    }

    [Fact]
    public async Task ASecondSignatureAndFillingAnEmptyFieldStillPass()
    {
        (byte[] first, _) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive, FormPdf());
        byte[] filled = Edit(first, static d => d.Form!.SetValue("name", "Ada"));
        AssertPasses(filled, 1);
        (byte[] both, _) = await PadesProcessTests.MakeAsync(PadesLevel.LongTermArchive, filled);
        AssertPasses(both, 2);
    }

    private static void AssertPasses(byte[] pdf, int signatures)
    {
        using PdfDocument file = PdfDocument.Open(pdf);
        PdfEtsiReport r = file.ValidateEtsiAt([Kit.Root.Certificate], Later);
        Assert.Equal(signatures, r.Signatures.Count);
        Assert.True(r.AllPassed, string.Join("; ", r.Signatures.Select(static s => s.ToString() + " " + s.Reason)));
    }

    private static byte[] Edit(byte[] pdf, Action<PdfDocument> change)
    {
        using PdfDocument doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true });
        change(doc);
        using var ms = new MemoryStream();
        doc.SaveIncremental(ms);
        return ms.ToArray();
    }

    /// <summary>A one-page form with one empty text field.</summary>
    private static byte[] FormPdf()
    {
        string[] objects =
        [
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] /DA (/F1 0 Tf 0 g) /DR << /Font << /F1 4 0 R >> >> >> >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << >> /Annots [5 0 R] >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            "<< /Type /Annot /Subtype /Widget /FT /Tx /T (name) /Rect [40 600 300 620] /F 4 /P 3 0 R >>",
        ];
        var sb = new StringBuilder("%PDF-1.7\n");
        var offsets = new List<int>();
        for (int i = 0; i < objects.Length; i++)
        {
            offsets.Add(sb.Length);
            sb.Append(i + 1).Append(" 0 obj\n").Append(objects[i]).Append("\nendobj\n");
        }

        int xref = sb.Length;
        sb.Append("xref\n0 ").Append(objects.Length + 1).Append("\n0000000000 65535 f \n");
        foreach (int o in offsets)
        {
            sb.Append(o.ToString("D10", System.Globalization.CultureInfo.InvariantCulture)).Append(" 00000 n \n");
        }

        sb.Append("trailer\n<< /Size ").Append(objects.Length + 1).Append(" /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }
}
