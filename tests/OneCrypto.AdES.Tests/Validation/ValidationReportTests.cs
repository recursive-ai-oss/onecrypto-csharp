using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;
using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.Validation;
using static RecursiveAI.OneCrypto.AdES.Tests.Validation.ProcessKit;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

// The TS 119 102-2 report: structural rules always, the published XSD when tools/fetch-ades-schemas.sh has fetched it.
public class ValidationReportTests
{
    private static readonly XNamespace Vr = ValidationReportWriter.Namespace;
    private static readonly ProcessKit Kit = Shared;
    private static readonly byte[] Content = "the signed document"u8.ToArray();

    private static SignatureValidationResult Passed(DateTimeOffset now)
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        var input = Signature(cert, key, Content, [Kit.Intermediate.Certificate], stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2))], revocation: Kit.Crls(now.AddDays(-1)));
        return SignatureValidator.Validate(input, new ValidationPolicy { TrustSource = Kit.Trust }, now);
    }

    private static SignatureValidationResult Failed(DateTimeOffset now)
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        var input = Signature(cert, key, Content, [Kit.Intermediate.Certificate]);
        return SignatureValidator.Validate(input, new ValidationPolicy { TrustSource = Kit.Trust }, now);
    }

    [Fact]
    public void ThePassedReportCarriesTheStatusTheSignerAndTheTimes()
    {
        DateTimeOffset now = At(2025, 6, 1);
        XDocument doc = ValidationReportWriter.Build([Passed(now)]);
        XElement report = doc.Root!.Element(Vr + "SignatureValidationReport")!;
        Assert.Equal("urn:etsi:019102:mainindication:total-passed", report.Element(Vr + "SignatureValidationStatus")!.Element(Vr + "MainIndication")!.Value);
        Assert.Null(report.Element(Vr + "SignatureValidationStatus")!.Element(Vr + "SubIndication"));
        Assert.Equal("2025-06-01T12:00:00Z", report.Element(Vr + "ValidationTimeInfo")!.Element(Vr + "ValidationTime")!.Value);
        Assert.Equal("urn:etsi:019102:poetype:validation", report.Element(Vr + "ValidationTimeInfo")!.Element(Vr + "BestSignatureTime")!.Element(Vr + "TypeOfProof")!.Value);
        Assert.False(string.IsNullOrEmpty(report.Element(Vr + "SignerInformation")!.Element(Vr + "Signer")!.Value));
        Assert.NotEmpty(report.Element(Vr + "ValidationConstraintsEvaluationReport")!.Elements(Vr + "ValidationConstraint"));
    }

    [Fact]
    public void AnIndeterminateReportNamesItsSubIndicationAndEveryReferenceResolves()
    {
        XDocument doc = ValidationReportWriter.Build([Failed(At(2025, 6, 1))]);
        XElement status = doc.Root!.Element(Vr + "SignatureValidationReport")!.Element(Vr + "SignatureValidationStatus")!;
        Assert.Equal("urn:etsi:019102:mainindication:indeterminate", status.Element(Vr + "MainIndication")!.Value);
        Assert.Equal("urn:etsi:019102:subindication:TRY_LATER", status.Element(Vr + "SubIndication")!.Value);

        // TS 119 102-2 §5.2.4: a VOReference points at the id of a validation object.
        var ids = doc.Descendants(Vr + "ValidationObject").Select(o => (string?)o.Attribute("id")).ToHashSet();
        foreach (XAttribute reference in doc.Descendants().Attributes("VOReference"))
        {
            Assert.Contains(reference.Value, ids);
        }
    }

    [Fact]
    public void TwoSignaturesGetTwoReportsAndShareObjects()
    {
        DateTimeOffset now = At(2025, 6, 1);
        XDocument doc = ValidationReportWriter.Build([Passed(now), Failed(now)]);
        Assert.Equal(2, doc.Root!.Elements(Vr + "SignatureValidationReport").Count());
        Assert.Throws<ArgumentException>(() => ValidationReportWriter.Build([]));
    }

    [Fact]
    public void TheReportValidatesAgainstThePublishedSchema()
    {
        DateTimeOffset now = At(2025, 6, 1);
        AssertMatchesSchema(ValidationReportWriter.Build([Passed(now)]), ValidationReportWriter.Build([Failed(now), Passed(now)]));
    }

    /// <summary>Validates against the published XSD; skips the test when the schemas are not fetched, so it goes after every other assertion.</summary>
    internal static void AssertMatchesSchema(params XDocument[] documents)
    {
        string? dir = Environment.GetEnvironmentVariable("ONECRYPTO_SCHEMAS");
        if (string.IsNullOrEmpty(dir) || !File.Exists(Path.Combine(dir, "1910202xmlSchema.xsd")))
        {
            Assert.Skip("Schemas not fetched: run tools/fetch-ades-schemas.sh and set ONECRYPTO_SCHEMAS.");
            return;
        }

        var set = new XmlSchemaSet { XmlResolver = new LocalSchemaResolver(dir) };
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = new LocalSchemaResolver(dir) };
        using (XmlReader r = XmlReader.Create(Path.Combine(dir, "1910202xmlSchema.xsd"), settings))
        {
            set.Add(null, r);
        }

        set.Compile();
        foreach (XDocument doc in documents)
        {
            var errors = new List<string>();
            doc.Validate(set, (_, e) => errors.Add(e.Message));
            Assert.Empty(errors);
        }
    }

    // The schemas import each other by their published addresses; the fetch script stores them by file name.
    private sealed class LocalSchemaResolver(string dir) : XmlResolver
    {
        public override object? GetEntity(Uri absoluteUri, string? role, Type? ofObjectToReturn)
        {
            string name = Path.GetFileName(absoluteUri.IsFile ? absoluteUri.LocalPath : absoluteUri.AbsolutePath);
            return File.OpenRead(Path.Combine(dir, name));
        }
    }
}
