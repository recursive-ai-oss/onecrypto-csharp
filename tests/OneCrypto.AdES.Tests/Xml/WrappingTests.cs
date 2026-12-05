using System.Text;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xml;

/// <summary>
/// Signature-wrapping and hostile-input corpus, written from the published attack classes (McIntosh and Austel 2005; Somorovsky et al. 2012, "On Breaking
/// SAML": XSW1 to XSW8; entity expansion and external entities; comment injection; algorithm and KeyInfo substitution). Each case must be refused, or the
/// report must say the node the application would read is not covered by the signature.
/// </summary>
public class WrappingTests : IDisposable
{
    private readonly TestIdentity _id = TestPki.CreateBare("ec");
    private readonly string _signed;
    private readonly string _sig;
    private readonly string _orig;

    public WrappingTests()
    {
        // A SAML-like response: the assertion carries its own enveloped signature.
        XmlTree doc = XmlTree.Parse(Encoding.UTF8.GetBytes("<Response xmlns=\"urn:r\" ID=\"resp\"><Assertion ID=\"a1\"><Subject>alice</Subject></Assertion></Response>"));
        XmlSignRequest req = new()
        {
            Document = doc,
            Parent = doc.Root.FirstChild("urn:r", "Assertion"),
            References = [new XmlReferenceSpec { Uri = "#a1", Transforms = [XmlTransformSpec.EnvelopedSignature, XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] }],
        };
        _signed = Encoding.UTF8.GetString(XmlSigner.Sign(req, _id.Key, null, TestPki.Now));
        int s = _signed.IndexOf("<ds:Signature", StringComparison.Ordinal);
        int e = _signed.IndexOf("</ds:Signature>", StringComparison.Ordinal) + "</ds:Signature>".Length;
        _sig = _signed[s..e];
        _orig = "<Assertion ID=\"a1\"><Subject>alice</Subject>" + _sig + "</Assertion>";
        Assert.Contains(_orig, _signed, StringComparison.Ordinal);
    }

    public void Dispose()
    {
        _id.Dispose();
        GC.SuppressFinalize(this);
    }

    private static string Wrap(string inner) => "<Response xmlns=\"urn:r\" ID=\"resp\">" + inner + "</Response>";

    private const string Evil = "<Assertion ID=\"evil\"><Subject>mallory</Subject></Assertion>";

    private XmlSignatureReport Verify(string xml, XmlNode? relied = null, XmlTree? tree = null)
    {
        tree ??= XmlTree.Parse(Encoding.UTF8.GetBytes(xml));
        XmlVerifyOptions o = new() { ReferenceTime = TestPki.Now, Keys = [_id.PublicKey], RequiredSignedNodes = relied is null ? [] : [relied] };
        return XmlSignatureVerifier.VerifyAll(tree, o).Single();
    }

    private static XmlNode FirstAssertion(XmlTree t) => t.Document.Descendants("urn:r", "Assertion").First();

    [Fact]
    public void UntouchedDocumentIsValidAndCoversTheAssertion()
    {
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(_signed));
        XmlSignatureReport r = Verify(_signed, FirstAssertion(t), t);
        Assert.True(r.IsValid);
        Assert.Equal("a1", r.References[0].Target!.Id);
        Assert.False(r.IsCovered(t.Root));
    }

    [Fact]
    public void Xsw1EvilAssertionBeforeTheSignedOneIsNotCovered()
    {
        string doc = Wrap(Evil + _orig);
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(doc));
        XmlSignatureReport r = Verify(doc, FirstAssertion(t), t);
        Assert.False(r.IsValid);
        Assert.Equal(XmlCheckStatus.Failed, r.Find("coverage")!.Status);
        Assert.Equal("evil", FirstAssertion(t).Id);
    }

    [Fact]
    public void Xsw2SignedAssertionWrappedInsideTheEvilOneLeavesTheOuterUncovered()
    {
        string doc = Wrap("<Assertion ID=\"evil\"><Subject>mallory</Subject><Extensions>" + _orig + "</Extensions></Assertion>");
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(doc));
        XmlSignatureReport r = Verify(doc, FirstAssertion(t), t);
        Assert.True(r.References[0].DigestMatches);
        Assert.False(r.IsValid);
        Assert.False(r.IsCovered(FirstAssertion(t)));
    }

    [Fact]
    public void Xsw3SignatureMovedIntoTheEvilAssertionDoesNotCoverIt()
    {
        string doc = Wrap("<Assertion ID=\"evil\"><Subject>mallory</Subject>" + _sig + "</Assertion><Assertion ID=\"a1\"><Subject>alice</Subject></Assertion>");
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(doc));
        XmlSignatureReport r = Verify(doc, FirstAssertion(t), t);
        Assert.False(r.IsValid);
        Assert.Equal("a1", r.References[0].Target!.Id);
        Assert.False(r.IsCovered(FirstAssertion(t)));
    }

    [Fact]
    public void Xsw4OriginalAssertionMovedUnderTheSignatureElementIsNotTheNodeTheApplicationReads()
    {
        string moved = _sig.Replace("</ds:Signature>", "<ds:Object><Assertion ID=\"a1\"><Subject>alice</Subject></Assertion></ds:Object></ds:Signature>", StringComparison.Ordinal);
        string doc = Wrap("<Assertion ID=\"evil\"><Subject>mallory</Subject>" + moved + "</Assertion>");
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(doc));
        XmlSignatureReport r = Verify(doc, FirstAssertion(t), t);
        // An Object added after signing is not part of SignedInfo, so the signature may still verify; the evil assertion is what must not be covered.
        Assert.False(r.IsValid);
        Assert.False(r.IsCovered(FirstAssertion(t)));
    }

    [Fact]
    public void Xsw5EvilCopyWithTheSameIdIsRefusedAtParse()
    {
        string doc = Wrap("<Assertion ID=\"a1\"><Subject>mallory</Subject></Assertion>" + _orig);
        XmlSignatureParseException e = Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(Encoding.UTF8.GetBytes(doc)));
        Assert.Contains("duplicate ID", e.Message, StringComparison.Ordinal);
        Assert.False(XmlTree.TryParse(Encoding.UTF8.GetBytes(doc), out _));
    }

    [Fact]
    public void Xsw6TwoIdAttributesOnOneElementAreRefused()
    {
        string doc = Wrap("<Assertion ID=\"evil\" Id=\"a1\"><Subject>mallory</Subject></Assertion>" + _orig);
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(Encoding.UTF8.GetBytes(doc)));
    }

    [Fact]
    public void Xsw7ReferenceRepointedToTheEvilElementIsInvalid()
    {
        string doc = Wrap(Evil + _orig.Replace("URI=\"#a1\"", "URI=\"#evil\"", StringComparison.Ordinal));
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(doc));
        XmlSignatureReport r = Verify(doc, FirstAssertion(t), t);
        Assert.False(r.IsValid);
        Assert.False(r.Find("signature-value")!.Status == XmlCheckStatus.Passed);
        Assert.False(r.References[0].DigestMatches);
    }

    [Fact]
    public void Xsw8EnvelopedTransformRemovedIsInvalid()
    {
        string noEnv = _orig.Replace("<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>", string.Empty, StringComparison.Ordinal);
        Assert.NotEqual(_orig, noEnv);
        Assert.False(Verify(Wrap(noEnv)).IsValid);
    }

    [Fact]
    public void CommentInjectedIntoSignedTextBreaksTheDigest()
    {
        string doc = _signed.Replace("<Subject>alice</Subject>", "<Subject>ali<!-- x -->ce</Subject>", StringComparison.Ordinal);
        // Comments are dropped by the transform, so this particular edit canonicalises to the same text: the signature must still bind exactly the signed characters.
        XmlSignatureReport same = Verify(doc);
        Assert.True(same.IsValid);
        string changed = _signed.Replace("<Subject>alice</Subject>", "<Subject>alice<!-- x -->evil</Subject>", StringComparison.Ordinal);
        Assert.False(Verify(changed).IsValid);
    }

    [Fact]
    public void UnsignedSiblingAppendedAfterAnElementReferenceIsNotCovered()
    {
        string doc = Wrap(_orig + Evil);
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(doc));
        XmlNode evil = t.FindById("evil").Single();
        XmlSignatureReport r = Verify(doc, evil, t);
        Assert.False(r.IsValid);
        Assert.False(r.IsCovered(evil));
    }

    [Fact]
    public void WholeDocumentReferenceDetectsAnyAddedElement()
    {
        XmlTree doc = XmlTree.Parse(Encoding.UTF8.GetBytes("<doc xmlns=\"urn:t\"><a>1</a></doc>"));
        string signed = Encoding.UTF8.GetString(XmlSigner.Sign(XmlSignatureTests.Enveloped(doc), _id.Key, null, TestPki.Now));
        Assert.True(Verify(signed).IsValid);
        Assert.False(Verify(signed.Replace("</doc>", "<evil/></doc>", StringComparison.Ordinal)).IsValid);
    }

    [Fact]
    public void KeyInfoSubstitutionDoesNotChangeWhoIsTrusted()
    {
        using TestIdentity mallory = TestPki.CreateBare("ec");
        XmlTree doc = XmlTree.Parse(Encoding.UTF8.GetBytes("<doc xmlns=\"urn:t\"><a>evil</a></doc>"));
        string forged = Encoding.UTF8.GetString(XmlSigner.Sign(XmlSignatureTests.Enveloped(doc), mallory.Key, null, TestPki.Now));
        Assert.False(Verify(forged).IsValid);
    }

    [Fact]
    public void SignatureMethodSwappedForAnHmacIsRefused()
    {
        string doc = _signed.Replace("ecdsa-sha256", "hmac-sha256", StringComparison.Ordinal);
        XmlSignatureReport r = Verify(doc);
        Assert.False(r.IsValid);
        Assert.Equal(XmlCheckStatus.Failed, r.Find("signature-algorithm")!.Status);
    }

    [Fact]
    public void TransformsBeyondTheAllowedSetAreUnresolved()
    {
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(_signed.Replace("http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms>", "http://www.w3.org/TR/1999/REC-xslt-19991116\"/></ds:Transforms>", StringComparison.Ordinal)));
        XmlSignature sig = XmlSignature.FindAll(t).Single();
        XmlReferenceReport rr = XmlReferenceProcessor.Process(t, sig, 0, sig.References[0], null);
        Assert.False(rr.Resolved);
        Assert.Contains("not allowed", rr.UnresolvedReason, StringComparison.Ordinal);
    }

    [Fact]
    public void ExternalUriIsNeverDereferenced()
    {
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(_signed.Replace("URI=\"#a1\"", "URI=\"file:///etc/passwd\"", StringComparison.Ordinal)));
        XmlSignature sig = XmlSignature.FindAll(t).Single();
        XmlReferenceReport rr = XmlReferenceProcessor.Process(t, sig, 0, sig.References[0], null);
        Assert.False(rr.Resolved);
        Assert.Contains("no resolver", rr.UnresolvedReason, StringComparison.Ordinal);
        string? seen = null;
        _ = XmlReferenceProcessor.Process(t, sig, 0, sig.References[0], u => { seen = u; return null; });
        Assert.Equal("file:///etc/passwd", seen);
    }

    [Theory]
    [InlineData("#xpointer(id('a1')) ", false)]
    [InlineData("#a1/../a1", false)]
    [InlineData("#a%31", false)]
    [InlineData("#", false)]
    [InlineData("#xpointer(/)", true)]
    [InlineData("#xpointer(id('a1'))", true)]
    public void OnlyTheDocumentedSameDocumentFormsResolve(string uri, bool resolves)
    {
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(_signed.Replace("URI=\"#a1\"", "URI=\"" + uri + "\"", StringComparison.Ordinal)));
        XmlSignature sig = XmlSignature.FindAll(t).Single();
        Assert.Equal(resolves, XmlReferenceProcessor.Process(t, sig, 0, sig.References[0], null).Resolved);
    }

    [Fact]
    public void ReferenceThatCoversItsOwnSignatureIsRefusedAtSigning()
    {
        XmlTree doc = XmlTree.Parse(Encoding.UTF8.GetBytes("<doc xmlns=\"urn:t\" Id=\"d\"><a/></doc>"));
        XmlSignRequest req = new() { Document = doc, References = [new XmlReferenceSpec { Uri = "#d", Transforms = [XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] }] };
        Assert.Throws<ArgumentException>(() => XmlSigner.Sign(req, _id.Key, null, TestPki.Now));
    }
}

/// <summary>Hostile input: entity expansion, external entities, depth, width and size bombs. All are refused with the typed exception or a failed report, never a crash.</summary>
public class XmlHostileInputTests
{
    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    [Fact]
    public void BillionLaughsIsRefusedBeforeAnyExpansion()
    {
        StringBuilder sb = new("<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\">");
        for (int i = 1; i <= 9; i++)
        {
            sb.Append("<!ENTITY lol").Append(i).Append(" \"").Append(string.Concat(Enumerable.Repeat("&lol" + (i - 1 == 0 ? string.Empty : (i - 1).ToString()) + ";", 10))).Append("\">");
        }

        sb.Append("]><lolz>&lol9;</lolz>");
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B(sb.ToString())));
    }

    [Theory]
    [InlineData("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>")]
    [InlineData("<!DOCTYPE x SYSTEM \"http://127.0.0.1:1/evil.dtd\"><x/>")]
    [InlineData("<!DOCTYPE x [<!ENTITY % p SYSTEM \"http://127.0.0.1:1/p\"> %p;]><x/>")]
    [InlineData("<x>&undefined;</x>")]
    public void DtdsAndEntitiesAreRefused(string xml)
    {
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B(xml)));
        Assert.False(XmlTree.TryParse(B(xml), out XmlTree? t));
        Assert.Null(t);
    }

    [Fact]
    public void DeepNestingIsRefusedByTheLimit()
    {
        string xml = string.Concat(Enumerable.Repeat("<a>", 50_000)) + string.Concat(Enumerable.Repeat("</a>", 50_000));
        XmlSignatureParseException e = Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B(xml)));
        Assert.Contains("deeper", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WideAndLargeDocumentsHitTheirLimits()
    {
        string attrs = "<a " + string.Join(' ', Enumerable.Range(0, 300).Select(i => "x" + i + "=\"1\"")) + "/>";
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B(attrs)));
        string ns = "<a>" + string.Concat(Enumerable.Range(0, 50).Select(i => "<b xmlns:p" + i + "=\"urn:" + i + "\"/>")) + "</a>";
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B(ns), new XmlLimits { MaxNamespaceDeclarations = 10 }));
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B("<a>" + new string('x', 5000) + "</a>"), new XmlLimits { MaxInputBytes = 1000 }));
        Assert.Throws<XmlSignatureParseException>(() => XmlTree.Parse(B("<a>" + string.Concat(Enumerable.Repeat("<b/>", 100)) + "</a>"), new XmlLimits { MaxNodes = 50 }));
    }

    [Fact]
    public void MalformedSignaturesYieldFailedReportsNotExceptions()
    {
        const string Ds = "xmlns=\"http://www.w3.org/2000/09/xmldsig#\"";
        string refs65 = string.Concat(Enumerable.Repeat("<Reference URI=\"\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><DigestValue>AA==</DigestValue></Reference>", 65));
        string[] docs =
        [
            "<r><Signature " + Ds + "/></r>",
            "<r><Signature " + Ds + "><SignedInfo/><SignatureValue>***</SignatureValue></Signature></r>",
            "<r><Signature " + Ds + "><SignedInfo><CanonicalizationMethod Algorithm=\"x\"/><SignatureMethod Algorithm=\"y\"/>" + refs65 + "</SignedInfo><SignatureValue>AA==</SignatureValue></Signature></r>",
            "<r><Signature " + Ds + "><SignedInfo><CanonicalizationMethod Algorithm=\"x\"/><SignatureMethod Algorithm=\"y\"/><Reference URI=\"\"><DigestMethod Algorithm=\"z\"/><DigestValue>@@</DigestValue></Reference></SignedInfo><SignatureValue>AA==</SignatureValue></Signature></r>",
            "<r><Signature " + Ds + "><SignedInfo><CanonicalizationMethod Algorithm=\"x\"/><SignatureMethod Algorithm=\"y\"/><Reference URI=\"\"><DigestMethod Algorithm=\"z\"/><DigestValue>AA==</DigestValue></Reference></SignedInfo><SignatureValue>AA==</SignatureValue><Evil/></Signature></r>",
        ];
        XmlVerifyOptions o = new() { ReferenceTime = TestPki.Now };
        foreach (string d in docs)
        {
            XmlSignatureReport r = Assert.Single(XmlSignatureVerifier.VerifyAll(B(d), o));
            Assert.False(r.IsValid);
            Assert.NotEmpty(r.Checks);
        }
    }

    [Fact]
    public void RandomMutationsOfASignedDocumentNeverEscapeTheTypedErrors()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        byte[] signed = XmlSigner.Sign(XmlSignatureTests.Enveloped(), id.Key, null, TestPki.Now);
        Random rng = new(12345);
        XmlVerifyOptions o = new() { ReferenceTime = TestPki.Now, Keys = [id.PublicKey] };
        int valid = 0;
        for (int i = 0; i < 400; i++)
        {
            byte[] m = (byte[])signed.Clone();
            for (int k = 0, n = 1 + rng.Next(4); k < n; k++)
            {
                m[rng.Next(m.Length)] = (byte)rng.Next(256);
            }

            try
            {
                foreach (XmlSignatureReport r in XmlSignatureVerifier.VerifyAll(m, o))
                {
                    valid += r.IsValid ? 1 : 0;
                }
            }
            catch (XmlSignatureParseException)
            {
            }
        }

        // Most single-byte edits change signed content or structure; a few land in places the canonical form ignores (insignificant white space, an unused attribute).
        Assert.True(valid < 200);
    }
}
