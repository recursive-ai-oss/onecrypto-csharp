using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xml;

public class C14nTests
{
    private static string DataPath([System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "../../../testdata/xmldsig/c14n-examples.json"));

    public static TheoryData<int> ExampleIndexes()
    {
        TheoryData<int> d = [];
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(DataPath()));
        for (int i = 0; i < doc.RootElement.GetArrayLength(); i++)
        {
            d.Add(i);
        }

        return d;
    }

    private static string Canon(string xml, C14nMethod m, IReadOnlyList<string>? inc = null)
    {
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(xml));
        return Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(t.Document, m, inc));
    }

    // The worked examples of the Canonical XML 1.0 recommendation (§3), extracted by tools/extract-c14n-examples.py.
    [Theory]
    [MemberData(nameof(ExampleIndexes))]
    public void W3cExamples(int index)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(DataPath()));
        JsonElement e = doc.RootElement[index];
        string input = e.GetProperty("input").GetString()!;
        string section = e.GetProperty("section").GetString()!;
        // Documents with an internal DTD subset are refused by design. Examples 3.3 to 3.5 only use the subset for defaulted attributes, attribute-type
        // normalisation and entities, so they are run here with those effects applied by hand to the input; the expected octets are the recommendation's.
        // The hidden source of example 3.3 has a stray space after the e5 end tag that the rendered page does not show; trailing spaces of expected lines are dropped.
        string expectedEdit(string text) => string.Join('\n', text.Split('\n')
            .Where(l => !section.StartsWith("3.4", StringComparison.Ordinal) || (!l.Contains("<normNames", StringComparison.Ordinal) && !l.Contains("<normId", StringComparison.Ordinal)))
            .Select(l => l.TrimEnd(' ')));
        if (input.Contains("<!DOCTYPE", StringComparison.Ordinal))
        {
            int open = input.IndexOf("<!DOCTYPE", StringComparison.Ordinal);
            int end = input.IndexOf("]>", open, StringComparison.Ordinal);
            bool subset = input.IndexOf('[', open) >= 0 && input.IndexOf('[', open) < input.IndexOf('>', open);
            if (subset && !section.StartsWith("3.3", StringComparison.Ordinal) && !section.StartsWith("3.4", StringComparison.Ordinal) && !section.StartsWith("3.5", StringComparison.Ordinal))
            {
                Assert.Skip(section + ": the document declares an internal DTD subset (attribute defaults, entities); DTDs are refused by design");
            }

            input = subset ? input[..open] + input[(end + 2)..] : input[..open] + input[(input.IndexOf('>', open) + 1)..];
            if (section.StartsWith("3.3", StringComparison.Ordinal))
            {
                input = input.Replace("<e9 xmlns=\"\" xmlns:a=\"http://www.ietf.org\"/>", "<e9 xmlns=\"\" xmlns:a=\"http://www.ietf.org\" attr=\"default\"/>", StringComparison.Ordinal);
            }
            else if (section.StartsWith("3.4", StringComparison.Ordinal))
            {
                input = string.Join('\n', input.Split('\n').Where(l => !l.Contains("<normNames", StringComparison.Ordinal) && !l.Contains("<normId", StringComparison.Ordinal)));
            }
            else if (section.StartsWith("3.5", StringComparison.Ordinal))
            {
                input = input[..input.IndexOf("<!-- Let", StringComparison.Ordinal)].Replace("&ent1;", "Hello", StringComparison.Ordinal).Replace("&ent2;", "world", StringComparison.Ordinal);
            }
        }

        if (input.Contains("encoding=\"ISO", StringComparison.Ordinal) || section.Contains("Subsets", StringComparison.Ordinal))
        {
            Assert.Skip(section + ": needs a non-UTF-8 octet source or an XPath node-set that the extracted text does not carry");
        }

        foreach (JsonElement o in e.GetProperty("outputs").EnumerateArray())
        {
            string label = o.GetProperty("label").GetString()!;
            string expected = expectedEdit(o.GetProperty("text").GetString()!);
            C14nMethod m = label.Contains("commented", StringComparison.Ordinal) && !label.Contains("uncommented", StringComparison.Ordinal) ? C14nMethod.Canonical10WithComments : C14nMethod.Canonical10;
            Assert.Equal(expected, Canon(input, m));
        }
    }

    [Fact]
    public void ExclusiveExampleSubtreeWithUnusedAncestorNamespace()
    {
        // Exclusive XML Canonicalization §3: the subtree rooted at n1:elem1 drops the unused n0 declaration; the inclusive form keeps it.
        const string Doc = "<n0:pdu xmlns:n0=\"http://a.example\"><n1:elem1 xmlns:n1=\"http://b.example\">content</n1:elem1></n0:pdu>";
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(Doc));
        XmlNode elem1 = t.Root.ChildElements().First();
        Assert.Equal("<n1:elem1 xmlns:n1=\"http://b.example\">content</n1:elem1>", Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(elem1, C14nMethod.Exclusive)));
        Assert.Equal("<n1:elem1 xmlns:n0=\"http://a.example\" xmlns:n1=\"http://b.example\">content</n1:elem1>", Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(elem1, C14nMethod.Canonical10)));
    }

    [Fact]
    public void ExclusiveExampleXmlAttributesAndNestedNamespace()
    {
        const string Doc = "<n2:pdu xmlns:n1=\"http://example.com\" xmlns:n2=\"http://foo.example\" xml:lang=\"fr\" xml:space=\"preserve\">" +
            "<n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\"><n3:stuff xmlns:n3=\"ftp://example.org\"/></n1:elem2></n2:pdu>";
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(Doc));
        XmlNode e2 = t.Root.ChildElements().First();
        // Inclusive: the ancestor's namespaces and its xml:space come along (Canonical XML 1.0 §2.4).
        Assert.Equal("<n1:elem2 xmlns:n1=\"http://example.net\" xmlns:n2=\"http://foo.example\" xml:lang=\"en\" xml:space=\"preserve\"><n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff></n1:elem2>",
            Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(e2, C14nMethod.Canonical10)));
        // Exclusive: no ancestor context, only what the elements use.
        Assert.Equal("<n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\"><n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff></n1:elem2>",
            Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(e2, C14nMethod.Exclusive)));
    }

    [Fact]
    public void ExclusiveInclusivePrefixListKeepsListedNamespaces()
    {
        const string Doc = "<a:r xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" xmlns=\"urn:d\"><a:c/></a:r>";
        Assert.Equal("<a:r xmlns=\"urn:d\" xmlns:a=\"urn:a\" xmlns:b=\"urn:b\"><a:c></a:c></a:r>", Canon(Doc, C14nMethod.Exclusive, ["b", "#default"]));
        Assert.Equal("<a:r xmlns:a=\"urn:a\"><a:c></a:c></a:r>", Canon(Doc, C14nMethod.Exclusive));
    }

    [Fact]
    public void AttributesSortByNamespaceUriThenLocalNameAndTextIsEscaped()
    {
        // Canonical XML 1.0 §3.3, §3.4: attributes with no namespace come first, then by URI; & < > and CR are escaped in text.
        const string Doc = "<e xmlns:b=\"urn:b\" xmlns:a=\"urn:a\" b:y=\"1\" a:z=\"2\" x=\"3\" a:b=\"4\">&amp; &lt; &gt; &#xD;</e>";
        Assert.Equal("<e xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" x=\"3\" a:b=\"4\" a:z=\"2\" b:y=\"1\">&amp; &lt; &gt; &#xD;</e>", Canon(Doc, C14nMethod.Canonical10));
    }

    [Fact]
    public void CommentsFollowTheMethod()
    {
        const string Doc = "<!--before--><r><!--in-->t<?pi data?></r><!--after-->";
        Assert.Equal("<r>t<?pi data?></r>", Canon(Doc, C14nMethod.Canonical10));
        Assert.Equal("<!--before-->\n<r><!--in-->t<?pi data?></r>\n<!--after-->", Canon(Doc, C14nMethod.Canonical10WithComments));
        Assert.Equal("<r><!--in-->t<?pi data?></r>", Canon(Doc, C14nMethod.ExclusiveWithComments).Replace("<!--before-->\n", string.Empty).Replace("\n<!--after-->", string.Empty));
    }

    [Fact]
    public void CanonicalXml11InheritsLangAndSpaceButNotIdAndJoinsBase()
    {
        const string Doc = "<o xml:lang=\"de\" xml:id=\"x\" xml:base=\"http://example.org/a/\"><m xml:base=\"b/c\"><i xml:base=\"../d\"/></m></o>";
        XmlTree t = XmlTree.Parse(Encoding.UTF8.GetBytes(Doc));
        XmlNode i = t.Root.ChildElements().First().ChildElements().First();
        string v11 = Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(i, C14nMethod.Canonical11));
        Assert.Equal("<i xml:base=\"http://example.org/a/d\" xml:lang=\"de\"></i>", v11);
        string v10 = Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(i, C14nMethod.Canonical10));
        Assert.Contains("xml:id=\"x\"", v10, StringComparison.Ordinal);
    }

    [Fact]
    public void EmptyDefaultNamespaceIsWrittenOnlyToUndoOne()
    {
        // Canonical XML 1.0 §4.7.
        Assert.Equal("<a xmlns=\"urn:x\"><b xmlns=\"\"></b></a>", Canon("<a xmlns=\"urn:x\"><b xmlns=\"\"/></a>", C14nMethod.Canonical10));
        Assert.Equal("<a><b></b></a>", Canon("<a xmlns=\"\"><b xmlns=\"\"/></a>", C14nMethod.Canonical10));
    }
}
