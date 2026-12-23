using System.Text;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xml;

public class XmlLimitTests
{
    private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    private static string Declarations(int first, int count) => string.Concat(Enumerable.Range(first, count).Select(i => $" xmlns:p{i}=\"urn:{i}\""));

    [Fact]
    public void TheNumberOfPrefixesInScopeIsBounded()
    {
        Assert.True(XmlTree.TryParse(Utf8("<r" + Declarations(0, 200) + "><a" + Declarations(200, 56) + "/></r>"), out _));
        Assert.False(XmlTree.TryParse(Utf8("<r" + Declarations(0, 200) + "><a" + Declarations(200, 57) + "/></r>"), out _));

        // A prefix leaves scope with its element, and declaring one again adds nothing.
        Assert.True(XmlTree.TryParse(Utf8("<r" + Declarations(0, 200) + "><a" + Declarations(200, 56) + "/><b" + Declarations(300, 56) + "><c" + Declarations(0, 100) + "/></b></r>"), out _));
    }

    [Fact]
    public void ANamespaceNameIsBounded() =>
        Assert.False(XmlTree.TryParse(Utf8("<r xmlns:p=\"urn:" + new string('x', 4096) + "\"/>"), out _));

    [Fact]
    public void TheCanonicalFormIsBounded()
    {
        XmlTree tree = XmlTree.Parse(Utf8("<r xmlns:p=\"urn:" + new string('x', 4000) + "\">" + string.Concat(Enumerable.Repeat("<p:a/>", 40_000)) + "</r>"));
        Assert.Throws<XmlSignatureParseException>(() => XmlCanonicalizer.Canonicalize(tree.Root, C14nMethod.Exclusive));
        Assert.Contains(new string('x', 4000), Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(tree.Root, C14nMethod.Canonical10)), StringComparison.Ordinal);
    }

    [Fact]
    public void ADeclarationIsWrittenWhereItChanges()
    {
        XmlTree tree = XmlTree.Parse(Utf8("<r xmlns=\"urn:d\" xmlns:p=\"urn:1\"><a><b xmlns=\"\" xmlns:p=\"urn:1\"><c xmlns:p=\"urn:2\"/></b></a></r>"));
        Assert.Equal(
            "<r xmlns=\"urn:d\" xmlns:p=\"urn:1\"><a><b xmlns=\"\"><c xmlns:p=\"urn:2\"></c></b></a></r>",
            Encoding.UTF8.GetString(XmlCanonicalizer.Canonicalize(tree.Root, C14nMethod.Canonical10)));
    }
}
