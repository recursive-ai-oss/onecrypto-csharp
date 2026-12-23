using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Wire.Xml;
using AdesValidation = RecursiveAI.OneCrypto.AdES.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xml;

/// <summary>The parts a signed <c>ds:Manifest</c> lists are checked with the signature (XML Signature 1.1 §5.1).</summary>
public class ManifestTests
{
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";
    private const string Relationships = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";

    private static readonly XadesKit s_kit = XadesKit.Shared;

    public enum Outcome
    {
        Good,
        Failed,
        Unchecked,
    }

    public enum Parts
    {
        Unchanged,
        OneChanged,
        OneMissing,
        NoneSupplied,
        OneNeedsAnUnsupportedTransform,
        OneChangedAndOneMissing,
    }

    public static TheoryData<Parts, Outcome> Cases => new()
    {
        { Parts.Unchanged, Outcome.Good },
        { Parts.OneChanged, Outcome.Failed },
        { Parts.OneMissing, Outcome.Unchecked },
        { Parts.NoneSupplied, Outcome.Unchecked },
        { Parts.OneNeedsAnUnsupportedTransform, Outcome.Unchecked },
        { Parts.OneChangedAndOneMissing, Outcome.Failed },
    };

    private static string Reference(string uri, string signedText, string? transform = null) =>
        "<ds:Reference URI=\"" + uri + "\">" + (transform is null ? string.Empty : "<ds:Transforms><ds:Transform Algorithm=\"" + transform + "\"/></ds:Transforms>")
        + "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>" + Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(signedText)))
        + "</ds:DigestValue></ds:Reference>";

    private static string Manifest(string id, params string[] references) => "<ds:Manifest xmlns:ds=\"" + Ds + "\" Id=\"" + id + "\">" + string.Concat(references) + "</ds:Manifest>";

    private static string TwoParts(Parts parts) =>
        Manifest("parts", Reference("one.bin", "one"), Reference("two.bin", "two", parts == Parts.OneNeedsAnUnsupportedTransform ? Relationships : null));

    private static XmlReferenceResolver Supply(Parts parts) => uri => uri switch
    {
        "one.bin" when parts != Parts.NoneSupplied => Encoding.UTF8.GetBytes(parts is Parts.OneChanged or Parts.OneChangedAndOneMissing ? "ONE" : "one"),
        "two.bin" when parts is not (Parts.NoneSupplied or Parts.OneMissing or Parts.OneChangedAndOneMissing) => Encoding.UTF8.GetBytes("two"),
        _ => (ReadOnlyMemory<byte>?)null,
    };

    private static XadesSignOptions SignOptions(TestIdentity id) => new() { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain };

    // The shape of an Office signature: a signed ds:Object holding the manifest.
    private static byte[] SignXades(TestIdentity id, string manifest) => XadesSigner.Sign(XadesSignRequest.EnvelopingXml(manifest), SignOptions(id), id.Key);

    private static XadesVerifyOptions VerifyOptions(XmlReferenceResolver? resolver) => new()
    {
        ReferenceTime = s_kit.Now.AddHours(2),
        TrustAnchors = [s_kit.Anchor],
        Certificates = s_kit.Chain,
        Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)),
        Resolver = resolver,
    };

    private static AdesValidation.ValidationPolicy Policy() => new()
    {
        TrustSource = AdesValidation.StaticTrustSource.FromCertificates("test", [s_kit.Root.Certificate]),
        ExtraCertificates = s_kit.Chain,
        ExtraRevocation = s_kit.Crls(s_kit.Now.AddMinutes(10)),
    };

    private static void AssertProcess(Outcome expected, AdesValidation.SignatureValidationResult result)
    {
        if (expected == Outcome.Good)
        {
            Assert.True(result.IsValid, result.Indication + " " + result.SubIndication);
            return;
        }

        Assert.False(result.IsValid);
        Assert.Equal(expected == Outcome.Failed ? AdesValidation.ValidationSubIndication.HashFailure : AdesValidation.ValidationSubIndication.SignedDataNotFound, result.SubIndication);
    }

    private static void AssertXml(Outcome expected, XmlSignatureReport report)
    {
        Assert.Equal(expected == Outcome.Good, report.IsValid);
        List<XmlCheck> failed = [.. report.Checks.Where(static c => c.Status == XmlCheckStatus.Failed)];
        if (expected == Outcome.Failed)
        {
            Assert.Contains(failed, static c => c.Rule == "manifest-digest" && c.Reason.Contains("one.bin", StringComparison.Ordinal));
        }
        else if (expected == Outcome.Unchecked)
        {
            Assert.All(failed, static c => Assert.Equal("manifest-resolved", c.Rule));
            Assert.Contains(failed, static c => c.Reason.Contains(".bin", StringComparison.Ordinal));
        }
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void EveryVerifierReportsTheListedParts(Parts parts, Outcome expected)
    {
        using TestIdentity id = s_kit.Signer();
        byte[] signed = SignXades(id, TwoParts(parts));
        XmlReferenceResolver resolver = Supply(parts);

        AssertXml(expected, XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = s_kit.Now, Certificates = [id.Certificate], Resolver = resolver }).Single());

        XadesReport xades = XadesVerifier.VerifyAll(signed, VerifyOptions(resolver)).Single();
        Assert.Equal(expected switch { Outcome.Good => XadesStatus.Valid, Outcome.Failed => XadesStatus.Invalid, _ => XadesStatus.Indeterminate }, xades.Status);

        AssertProcess(expected, XadesValidator.ValidateAll(signed, Policy(), s_kit.Now.AddHours(2), resolver).Single());
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public async Task AnAsicSignatureReportsTheListedParts(Parts parts, Outcome expected)
    {
        using TestIdentity id = s_kit.Signer();
        XmlReferenceResolver supply = Supply(parts);
        List<(string Name, byte[] Data)> files = [("cover.txt", "cover"u8.ToArray())];
        foreach (string name in (string[])["one.bin", "two.bin"])
        {
            if (supply(name) is { } data)
            {
                files.Add((name, data.ToArray()));
            }
        }

        AsicContainer container = await AsicXadesMaker.MakeAsync(extended: true, files, id.Key, SignOptions(id), XadesLevel.Basic, augment: null);
        AsicEntry entry = new("META-INF/signatures900.xml", SignXades(id, TwoParts(parts)));

        IReadOnlyList<AdesValidation.SignatureValidationInput> inputs = await AsicXades.ReadAsync(container.With(entry), entry, TestContext.Current.CancellationToken);
        AssertProcess(expected, AdesValidation.SignatureValidator.Validate(Assert.Single(inputs), Policy(), s_kit.Now.AddHours(2), AdesValidation.ValidationProcess.Auto));
    }

    private static XmlSignatureReport SignAndVerify(TestIdentity id, XmlReferenceSpec reference, IReadOnlyList<string> objects, XmlReferenceResolver? resolver)
    {
        byte[] signed = XmlSigner.Sign(new XmlSignRequest { References = [reference], Objects = objects }, id.Key, null, TestPki.Now);
        return XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = resolver }).Single();
    }

    private static XmlReferenceSpec ToManifest(string uri) => new() { Uri = uri, Type = Ds + "Manifest", Transforms = [XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] };

    private static string Object(string content) => "<ds:Object xmlns:ds=\"" + Ds + "\">" + content + "</ds:Object>";

    [Theory]
    [InlineData("one", true)]
    [InlineData("ONE", false)]
    public void AReferenceToTheManifestItselfAndAFurtherManifestAreFollowed(string supplied, bool valid)
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        string inner = Manifest("inner", Reference("one.bin", "one"));
        // The outer entry digests the inner manifest in its canonical form, which is how it is written here.
        string canonical = Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(XmlTree.Parse(Encoding.UTF8.GetBytes(inner)).Root, C14nMethod.Canonical10));
        string outer = Manifest("outer", Reference("#inner", canonical));
        XmlSignatureReport report = SignAndVerify(id, ToManifest("#outer"), [Object(outer), Object(inner)], _ => Encoding.UTF8.GetBytes(supplied));
        Assert.Equal(valid, report.IsValid);
        Assert.Equal(valid ? XmlCheckStatus.Passed : XmlCheckStatus.Failed, report.Checks.Last(static c => c.Rule == "manifest-digest").Status);
    }

    [Fact]
    public void AManifestNoSignedReferenceNamesIsLeftAlone()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        List<string> asked = [];
        XmlSignatureReport report = SignAndVerify(id, new XmlReferenceSpec { Uri = "#payload", Transforms = [XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] },
            ["<ds:Object xmlns:ds=\"" + Ds + "\" Id=\"payload\">hi</ds:Object>", Object(Manifest("loose", Reference("one.bin", "one")))],
            uri =>
            {
                asked.Add(uri);
                return null;
            });
        Assert.True(report.IsValid);
        Assert.Empty(asked);
        Assert.DoesNotContain(report.Checks, static c => c.Rule.StartsWith("manifest", StringComparison.Ordinal));
    }

    [Fact]
    public void ManifestEntriesHaveTheirOwnLimit()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        int asked = 0;
        int limit = XmlLimits.Default.MaxManifestEntries;
        XmlSignatureReport report = SignAndVerify(id, ToManifest("#many"), [Object(Manifest("many", [.. Enumerable.Range(0, limit + 1).Select(static i => Reference("p" + i, "x"))]))],
            _ =>
            {
                asked++;
                return "x"u8.ToArray();
            });
        Assert.False(report.IsValid);
        Assert.Equal(limit, asked);
        XmlCheck failed = Assert.Single(report.Checks, static c => c.Status == XmlCheckStatus.Failed);
        Assert.Equal("manifest-resolved", failed.Rule);
        Assert.Contains("XmlLimits.MaxManifestEntries", failed.Reason, StringComparison.Ordinal);
    }

    // The shape of a large Office package: parts listed by name, and relationship parts listed through the relationships transform.
    private static (string Manifest, Dictionary<string, byte[]> Parts) Package(int count)
    {
        const string Relationships = "http://schemas.openxmlformats.org/package/2006/relationships";
        Dictionary<string, byte[]> parts = new(StringComparer.Ordinal);
        List<string> references = [];
        for (int i = 0; i < count; i++)
        {
            if (i % 2 == 0)
            {
                string name = "/ppt/slides/slide" + i + ".xml";
                string content = "<slide n=\"" + i + "\">" + new string('s', 2000) + "</slide>";
                parts[name] = Encoding.UTF8.GetBytes(content);
                references.Add(Reference(name, content));
            }
            else
            {
                string name = "/ppt/slides/_rels/slide" + i + ".xml.rels";
                parts[name] = Encoding.UTF8.GetBytes("<Relationships xmlns=\"" + Relationships + "\"><Relationship Id=\"rId1\" Type=\"urn:t/layout\" Target=\"l" + i + ".xml\"/></Relationships>");
                string selected = "<Relationships xmlns=\"" + Relationships + "\"><Relationship Id=\"rId1\" Target=\"l" + i + ".xml\" TargetMode=\"Internal\" Type=\"urn:t/layout\"></Relationship></Relationships>";
                references.Add(Reference(name, selected).Replace("<ds:DigestMethod", "<ds:Transforms><ds:Transform Algorithm=\"" + Relationships.Replace("relationships", "RelationshipTransform", StringComparison.Ordinal)
                    + "\"><m:RelationshipReference xmlns:m=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" SourceId=\"rId1\"/></ds:Transform>"
                    + "<ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></ds:Transforms><ds:DigestMethod", StringComparison.Ordinal));
            }
        }

        return (Manifest("package", [.. references]), parts);
    }

    [Theory]
    [InlineData(Outcome.Good)]
    [InlineData(Outcome.Failed)]
    [InlineData(Outcome.Unchecked)]
    public void APackageOfTwoThousandPartsIsCheckedByEveryVerifier(Outcome expected)
    {
        const int Count = 2000;
        using TestIdentity id = s_kit.Signer();
        (string manifest, Dictionary<string, byte[]> parts) = Package(Count);
        byte[] signed = SignXades(id, manifest);
        if (expected == Outcome.Failed)
        {
            parts["/ppt/slides/slide1000.xml"] = "<slide/>"u8.ToArray();
        }

        // One entry fewer than the package lists.
        XmlLimits? limits = expected == Outcome.Unchecked ? new XmlLimits { MaxManifestEntries = Count - 1 } : null;
        XmlReferenceResolver resolver = uri => parts.TryGetValue(uri, out byte[]? part) ? part : (ReadOnlyMemory<byte>?)null;
        System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
        XmlSignatureReport xml = XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = s_kit.Now, Certificates = [id.Certificate], Resolver = resolver }, limits).Single();
        TimeSpan xmlTime = watch.Elapsed;
        XadesReport xades = XadesVerifier.VerifyAll(signed, VerifyOptions(resolver), limits).Single();
        TimeSpan xadesTime = watch.Elapsed - xmlTime;
        AdesValidation.SignatureValidationResult etsi = XadesValidator.ValidateAll(signed, Policy(), s_kit.Now.AddHours(2), resolver, limits: limits).Single();
        TestContext.Current.TestOutputHelper!.WriteLine($"{expected}: XML {xmlTime.TotalMilliseconds:F0} ms, XAdES {xadesTime.TotalMilliseconds:F0} ms, ETSI {(watch.Elapsed - xmlTime - xadesTime).TotalMilliseconds:F0} ms");

        Assert.Equal(expected == Outcome.Good, xml.IsValid);
        Assert.Equal(expected switch { Outcome.Good => XadesStatus.Valid, Outcome.Failed => XadesStatus.Invalid, _ => XadesStatus.Indeterminate }, xades.Status);
        AssertProcess(expected, etsi);
        Assert.Equal(expected == Outcome.Good ? Count : Count - 1, xml.Checks.Count(static c => c.Rule == "manifest-digest" && c.Status == XmlCheckStatus.Passed));
    }

    // Signatures added one after another to a document, each signing the manifest its index names.
    private static IReadOnlyList<XmlSignatureReport> SignManyAndVerify(TestIdentity id, string content, int count, Func<int, string> manifest)
    {
        byte[] document = Encoding.UTF8.GetBytes("<r>" + content + "</r>");
        for (int i = 0; i < count; i++)
        {
            document = XmlSigner.Sign(new XmlSignRequest { Document = XmlTree.Parse(document), References = [ToManifest("#" + manifest(i))], SignatureId = "s" + i }, id.Key, null, TestPki.Now);
        }

        return XmlSignatureVerifier.VerifyAll(document, new XmlVerifyOptions { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = _ => "x"u8.ToArray() });
    }

    private static string Listing(string id, int entries) => Manifest(id, [.. Enumerable.Range(0, entries).Select(static i => Reference("p" + i, "x"))]);

    [Fact]
    public void SeveralSignersOfALargePackageFit()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        IReadOnlyList<XmlSignatureReport> reports = SignManyAndVerify(id, string.Concat(Enumerable.Range(0, 5).Select(static i => Listing("m" + i, 2000))), 5, static i => "m" + i);
        Assert.Equal(5, reports.Count);
        Assert.All(reports, static r => Assert.True(r.IsValid));
    }

    [Fact]
    public void TheManifestEntriesOfADocumentAreBounded()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        IReadOnlyList<XmlSignatureReport> reports = SignManyAndVerify(id, Listing("shared", XmlLimits.Default.MaxManifestEntries), 10, static _ => "shared");
        Assert.Equal(XmlDigestBudget.MaxDocumentManifestEntries, reports.Sum(static r => r.Checks.Count(static c => c.Rule == "manifest-digest")));
        Assert.All(reports.Take(8), static r => Assert.True(r.IsValid));
        Assert.All(reports.Skip(8), static r =>
        {
            Assert.False(r.IsValid);
            XmlCheck failed = Assert.Single(r.Checks, static c => c.Status == XmlCheckStatus.Failed);
            Assert.Equal("manifest-resolved", failed.Rule);
            Assert.Contains("all the signatures of a document", failed.Reason, StringComparison.Ordinal);
        });
    }

    private static bool VerifyWithBudget(byte[] signed, TestIdentity id, XmlReferenceResolver? resolver, long budget)
    {
        XmlTree tree = XmlTree.Parse(signed);
        XmlVerifyOptions options = new() { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = resolver };
        return XmlSignatureVerifier.Verify(tree, XmlSignature.FindAll(tree).Single(), options, new XmlDigestBudget(budget)).IsValid;
    }

    [Fact]
    public void TheSamePartUnderAnotherUriIsCountedAgain()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        string big = new('x', 4000);
        byte[] signed = XmlSigner.Sign(new XmlSignRequest { References = [ToManifest("#m")], Objects = [Object(Manifest("m", Reference("big?a", big), Reference("big?b", big), Reference("big?c", big)))] }, id.Key, null, TestPki.Now);

        Assert.True(VerifyWithBudget(signed, id, _ => Encoding.UTF8.GetBytes(big), 10_000));
        Assert.False(VerifyWithBudget(signed, id, _ => Encoding.UTF8.GetBytes(big), 6_000));
    }

    [Fact]
    public void NodesThatAreNotWrittenAreCounted()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        string canonical = "<t xmlns=\"urn:t\" xmlns:ds=\"" + Ds + "\" Id=\"t\"></t>";
        string target = "<t xmlns=\"urn:t\" Id=\"t\">" + string.Concat(Enumerable.Repeat("<!---->", 1000)) + "</t>";
        byte[] signed = XmlSigner.Sign(new XmlSignRequest { References = [ToManifest("#m")], Objects = [Object(Manifest("m", Reference("#t", canonical), Reference("#t", canonical), Reference("#t", canonical))), Object(target)] }, id.Key, null, TestPki.Now);

        Assert.True(VerifyWithBudget(signed, id, null, 10_000));
        Assert.False(VerifyWithBudget(signed, id, null, 2_500));
    }

    [Fact]
    public void TheDigestBudgetStopsRepeatedDataButNotTheFirstReadOfADetachedPart()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        string big = new('x', 4000);
        byte[] signed = XmlSigner.Sign(new XmlSignRequest { References = [ToManifest("#m")], Objects = [Object(Manifest("m", Reference("big", big), Reference("big", big)))] }, id.Key, null, TestPki.Now);
        XmlTree tree = XmlTree.Parse(signed);
        XmlVerifyOptions options = new() { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = _ => Encoding.UTF8.GetBytes(big) };
        XmlSignature signature = XmlSignature.FindAll(tree).Single();

        Assert.True(XmlSignatureVerifier.Verify(tree, signature, options, new XmlDigestBudget(8000)).IsValid);
        XmlSignatureReport report = XmlSignatureVerifier.Verify(tree, signature, options, new XmlDigestBudget(2000));
        Assert.False(report.IsValid);
        Assert.Equal("manifest-resolved", Assert.Single(report.Checks, static c => c.Status == XmlCheckStatus.Failed).Rule);
    }
}
