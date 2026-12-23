using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xml;

/// <summary>
/// The relationships transform of a signed package manifest (ECMA-376-2 §10.6). The expected octets are written out by hand from the standard, and a manifest
/// entry carries their digest: the signature is good only when the transform produces exactly them.
/// </summary>
public class RelationshipsTransformTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Namespace = "http://schemas.openxmlformats.org/package/2006/relationships";
    private const string Algorithm = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";
    private const string C14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    private const string Uri = "/word/_rels/document.xml.rels?ContentType=application/vnd.openxmlformats-package.relationships+xml";

    private const string Part =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        + "<r:Relationships xmlns:r=\"" + Namespace + "\" xmlns:unused=\"urn:unused\">\r\n"
        + "  <!-- a comment -->\r\n"
        + "  <r:Relationship Type=\"urn:t/image\" Target=\"media/b.png\" Id=\"rId21\"/>\r\n"
        + "  <r:Relationship Id=\"rId3\" Type=\"urn:t/styles\" Target=\"styles.xml\"/>\r\n"
        + "  <r:Relationship Id=\"rId6\" Type=\"urn:t/footnotes\" Target=\"a &amp; &quot;b&quot;.xml\"></r:Relationship>\r\n"
        + "  <r:Relationship Id=\"rId8\" Type=\"urn:t/image\" Target=\"http://example.com/\" TargetMode=\"External\"/>\r\n"
        + "</r:Relationships>";

    private const string Head = "<Relationships xmlns=\"" + Namespace + "\">";
    private const string Tail = "</Relationships>";
    private const string R21 = "<Relationship Id=\"rId21\" Target=\"media/b.png\" TargetMode=\"Internal\" Type=\"urn:t/image\"></Relationship>";
    private const string R3 = "<Relationship Id=\"rId3\" Target=\"styles.xml\" TargetMode=\"Internal\" Type=\"urn:t/styles\"></Relationship>";
    private const string R6 = "<Relationship Id=\"rId6\" Target=\"a &amp; &quot;b&quot;.xml\" TargetMode=\"Internal\" Type=\"urn:t/footnotes\"></Relationship>";
    private const string R8 = "<Relationship Id=\"rId8\" Target=\"http://example.com/\" TargetMode=\"External\" Type=\"urn:t/image\"></Relationship>";

    private const string OneId = "<m:RelationshipReference SourceId=\"rId3\"/>";

    private static string Transform(string content, string algorithm = Algorithm) =>
        "<ds:Transform Algorithm=\"" + algorithm + "\" xmlns:m=\"http://schemas.openxmlformats.org/package/2006/digital-signature\">" + content + "</ds:Transform>";

    private static string Canonical(string algorithm = C14n) => "<ds:Transform Algorithm=\"" + algorithm + "\"/>";

    private static XmlSignatureReport Check(string transforms, string expected, string? part = Part)
    {
        string manifest = "<ds:Manifest xmlns:ds=\"" + Ds + "\"><ds:Reference URI=\"" + Uri + "\"><ds:Transforms>" + transforms
            + "</ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>"
            + Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(expected))) + "</ds:DigestValue></ds:Reference></ds:Manifest>";
        using TestIdentity id = TestPki.CreateBare("ec");
        byte[] signed = XmlSigner.Sign(new XmlSignRequest
        {
            References = [new XmlReferenceSpec { Uri = "#package", Transforms = [XmlTransformSpec.Canonicalization(C14nMethod.Canonical10)] }],
            Objects = ["<ds:Object xmlns:ds=\"" + Ds + "\" Id=\"package\">" + manifest + "</ds:Object>"],
        }, id.Key, null, TestPki.Now);
        XmlReferenceResolver resolver = uri => uri == Uri && part is not null ? Encoding.UTF8.GetBytes(part) : (ReadOnlyMemory<byte>?)null;
        return XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = resolver }).Single();
    }

    private static string Why(XmlSignatureReport report) => string.Join("; ", report.Checks.Where(static c => c.Status == XmlCheckStatus.Failed).Select(static c => c.Rule + ": " + c.Reason));

    [Theory]
    [InlineData("<m:RelationshipReference SourceId=\"rId3\"/>", R3)]
    [InlineData("<m:RelationshipsGroupReference SourceType=\"urn:t/image\"/>", R21 + R8)]
    // Sorted by Id as strings, whatever order the transform and the part list them in.
    [InlineData("<m:RelationshipReference SourceId=\"rId6\"/>\n <m:RelationshipReference SourceId=\"rId3\"/><m:RelationshipsGroupReference SourceType=\"urn:t/image\"/>", R21 + R3 + R6 + R8)]
    // Selected by both, written once.
    [InlineData("<m:RelationshipReference SourceId=\"rId21\"/><m:RelationshipsGroupReference SourceType=\"urn:t/image\"/>", R21 + R8)]
    // §10.6 step 2: matching is ASCII case-insensitive.
    [InlineData("<m:RelationshipReference SourceId=\"RID3\"/><m:RelationshipsGroupReference SourceType=\"URN:T/Footnotes\"/>", R3 + R6)]
    [InlineData("<m:RelationshipReference SourceId=\"rId99\"/>", "")]
    public void SelectsSortsAndWritesTheRelationships(string selection, string selected)
    {
        XmlSignatureReport report = Check(Transform(selection) + Canonical(), Head + selected + Tail);
        Assert.True(report.IsValid, Why(report));
        Assert.Contains(report.Checks, static c => c.Rule == "manifest-digest" && c.Status == XmlCheckStatus.Passed);
    }

    [Fact]
    public void CanonicalXmlWithCommentsGivesTheSameOctets() =>
        Assert.True(Check(Transform(OneId) + Canonical(C14n + "#WithComments"), Head + R3 + Tail).IsValid);

    [Theory]
    [InlineData("Target=\"styles.xml\"", "Target=\"other.xml\"", false)]
    [InlineData("Target=\"styles.xml\"", "Target=\"styles.xml\" TargetMode=\"External\"", false)]
    // The default written out, and a relationship nothing selects, leave the selection as it was.
    [InlineData("Target=\"styles.xml\"", "Target=\"styles.xml\" TargetMode=\"Internal\"", true)]
    [InlineData("Target=\"media/b.png\"", "Target=\"media/c.png\"", true)]
    public void OnlyTheSelectedRelationshipsAreSigned(string from, string to, bool valid)
    {
        XmlSignatureReport report = Check(Transform(OneId) + Canonical(), Head + R3 + Tail, Part.Replace(from, to, StringComparison.Ordinal));
        Assert.Equal(valid, report.IsValid);
    }

    public static TheoryData<string> UnrecognisedTransforms => new()
    {
        Transform(OneId),
        Transform(OneId) + Canonical("http://www.w3.org/2001/10/xml-exc-c14n#"),
        Transform(OneId) + Canonical() + Canonical(),
        Canonical() + Transform(OneId) + Canonical(),
        Transform(OneId) + "<ds:Transform Algorithm=\"" + C14n + "\"><x/></ds:Transform>",
        Transform(string.Empty) + Canonical(),
        Transform(OneId + "<m:RelationshipExclusion SourceId=\"rId6\"/>") + Canonical(),
        Transform("<x:RelationshipReference xmlns:x=\"urn:other\" SourceId=\"rId3\"/>") + Canonical(),
        Transform(OneId + "text") + Canonical(),
        Transform("<m:RelationshipReference SourceId=\"rId3\" Other=\"1\"/>") + Canonical(),
        Transform("<m:RelationshipReference SourceType=\"urn:t/styles\"/>") + Canonical(),
        Transform("<m:RelationshipsGroupReference SourceId=\"rId3\"/>") + Canonical(),
        Transform("<m:RelationshipReference SourceId=\"rId3\"><x/></m:RelationshipReference>") + Canonical(),
        "<ds:Transform Algorithm=\"" + Algorithm + "\" Other=\"1\" xmlns:m=\"http://schemas.openxmlformats.org/package/2006/digital-signature\">" + OneId + "</ds:Transform>" + Canonical(),
    };

    [Theory]
    [MemberData(nameof(UnrecognisedTransforms))]
    public void AnUnrecognisedTransformLeavesThePartUnchecked(string transforms) => AssertUnchecked(Check(transforms, Head + R3 + Tail));

    [Theory]
    [InlineData("</r:Relationships>", "<r:Other/></r:Relationships>")]
    [InlineData("</r:Relationships>", "text</r:Relationships>")]
    [InlineData("</r:Relationships>", "<?pi x?></r:Relationships>")]
    [InlineData("<r:Relationships ", "<?pi x?><r:Relationships ")]
    [InlineData("<r:Relationships ", "<r:Relationships Id=\"root\" ")]
    [InlineData("Id=\"rId3\"", "Id=\"rId3\" Other=\"1\"")]
    [InlineData("Id=\"rId3\"", "Id=\"rId3\" xml:space=\"preserve\"")]
    [InlineData("Target=\"styles.xml\"/>", "Target=\"styles.xml\"><r:Other/></r:Relationship>")]
    [InlineData("Id=\"rId3\" ", "")]
    [InlineData(" Type=\"urn:t/styles\"", "")]
    [InlineData(" Target=\"styles.xml\"", "")]
    [InlineData("Target=\"styles.xml\"", "Target=\"styles.xml\" TargetMode=\"internal\"")]
    [InlineData("Id=\"rId6\"", "Id=\"rId3\"")]
    [InlineData(Namespace + "\" xmlns:unused", "urn:other\" xmlns:unused")]
    [InlineData("</r:Relationships>", "")]
    [InlineData("<r:Relationships ", "<!DOCTYPE r:Relationships []><r:Relationships ")]
    public void AnUnrecognisedPartIsLeftUnchecked(string from, string to)
    {
        string part = Part.Replace(from, to, StringComparison.Ordinal);
        Assert.NotEqual(Part, part);
        AssertUnchecked(Check(Transform(OneId) + Canonical(), Head + R3 + Tail, part));
    }

    [Fact]
    public void APartThatIsNotSuppliedIsUnchecked() => AssertUnchecked(Check(Transform(OneId) + Canonical(), Head + R3 + Tail, part: null));

    [Fact]
    public void TheTransformIsRefusedOutsideAManifest()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        byte[] signed = XmlSigner.Sign(new XmlSignRequest { References = [new XmlReferenceSpec { Uri = Uri, DetachedData = Encoding.UTF8.GetBytes(Part) }] }, id.Key, null, TestPki.Now);
        string changed = Encoding.UTF8.GetString(signed).Replace("<ds:DigestMethod", "<ds:Transforms><ds:Transform Algorithm=\"" + Algorithm + "\"/><ds:Transform Algorithm=\"" + C14n + "\"/></ds:Transforms><ds:DigestMethod", StringComparison.Ordinal);
        XmlSignatureReport report = XmlSignatureVerifier.VerifyAll(Encoding.UTF8.GetBytes(changed),
            new XmlVerifyOptions { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = _ => Encoding.UTF8.GetBytes(Part) }).Single();
        Assert.False(report.IsValid);
        Assert.Contains("only allowed in a manifest", report.References[0].UnresolvedReason, StringComparison.Ordinal);
    }

    // Signatures made by Office and by other producers, from Apache POI's test data (tools/fetch-poi-office-signatures.sh). Their certificates are old and
    // untrusted, so the key comes from KeyInfo and the digests and signature value are what is judged.
    [Theory]
    [InlineData("hello-world-signed.docx", "word/document.xml")]
    [InlineData("hello-world-signed-twice.docx", "word/document.xml")]
    [InlineData("hello-world-signed.pptx", "ppt/presentation.xml")]
    [InlineData("hello-world-signed.xlsx", "xl/workbook.xml")]
    [InlineData("hyperlink-example-signed.docx", "word/document.xml")]
    [InlineData("ms-office-2010-signed.docx", "word/document.xml")]
    [InlineData("ms-office-2010-signed.pptx", "ppt/presentation.xml")]
    [InlineData("ms-office-2010-signed.xlsx", "xl/workbook.xml")]
    [InlineData("signed.docx", "word/document.xml")]
    public void SignedOfficeFilesVerify(string file, string mainPart)
    {
        string? vectors = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS");
        Assert.SkipWhen(vectors is null || !File.Exists(Path.Combine(vectors, "poi-xmldsign", file)), "Not fetched: run tools/fetch-poi-office-signatures.sh and set ONECRYPTO_VECTORS.");

        Dictionary<string, byte[]> parts = new(StringComparer.OrdinalIgnoreCase);
        using (ZipArchive zip = ZipFile.OpenRead(Path.Combine(vectors!, "poi-xmldsign", file)))
        {
            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                using Stream content = entry.Open();
                using MemoryStream copy = new();
                content.CopyTo(copy);
                parts["/" + System.Uri.UnescapeDataString(entry.FullName)] = copy.ToArray();
            }
        }

        XmlVerifyOptions options = new()
        {
            ReferenceTime = TestPki.Now,
            UseKeyInfoCertificates = true,
            Resolver = uri => parts.TryGetValue(System.Uri.UnescapeDataString(uri.Split('?')[0]), out byte[]? part) ? part : (ReadOnlyMemory<byte>?)null,
        };
        List<byte[]> signatures = [.. parts.Where(static p => p.Key.StartsWith("/_xmlsignatures/", StringComparison.Ordinal) && p.Key.EndsWith(".xml", StringComparison.Ordinal)).Select(static p => p.Value)];
        Assert.NotEmpty(signatures);
        foreach (byte[] signature in signatures)
        {
            XmlSignatureReport report = XmlSignatureVerifier.VerifyAll(signature, options).Single();
            Assert.True(report.IsValid, Why(report));

            // XadesVerifier judges more (Office 2007 has no XAdES properties); it checks the references and manifest entries the same way.
            foreach (XadesReport xades in XadesVerifier.VerifyAll(signature, new XadesVerifyOptions { ReferenceTime = TestPki.Now, Resolver = options.Resolver }))
            {
                Assert.DoesNotContain(xades.Signature.Checks, static c => c.Status == XmlCheckStatus.Failed && c.Rule != "signature-value");
            }
        }

        parts["/" + mainPart] = [.. parts["/" + mainPart], (byte)' '];
        XmlSignatureReport changed = XmlSignatureVerifier.VerifyAll(signatures[0], options).Single();
        XmlCheck failed = Assert.Single(changed.Checks, static c => c.Status == XmlCheckStatus.Failed);
        Assert.Equal("manifest-digest", failed.Rule);
        Assert.Contains(mainPart, failed.Reason, StringComparison.Ordinal);
    }

    private static void AssertUnchecked(XmlSignatureReport report)
    {
        Assert.False(report.IsValid);
        XmlCheck failed = Assert.Single(report.Checks, static c => c.Status == XmlCheckStatus.Failed);
        Assert.Equal("manifest-resolved", failed.Rule);
        Assert.Contains("document.xml.rels", failed.Reason, StringComparison.Ordinal);
    }
}
