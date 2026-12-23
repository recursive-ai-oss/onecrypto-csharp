using System.Text;
using System.Xml;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>What an <see cref="XmlNode"/> is.</summary>
public enum XmlNodeKind
{
    /// <summary>The document node, parent of the root element and of any comments and processing instructions around it.</summary>
    Document,
    /// <summary>An element.</summary>
    Element,
    /// <summary>Character data (CDATA sections are merged into text, as the canonical form does).</summary>
    Text,
    /// <summary>A comment.</summary>
    Comment,
    /// <summary>A processing instruction.</summary>
    ProcessingInstruction,
}

/// <summary>An attribute (not a namespace declaration) of an element.</summary>
/// <param name="Prefix">The prefix as written, empty for none.</param>
/// <param name="LocalName">The local name.</param>
/// <param name="NamespaceUri">The namespace the prefix is bound to, empty for none.</param>
/// <param name="Value">The normalised value (XML 1.0 §3.3.3).</param>
public sealed record XmlAttr(string Prefix, string LocalName, string NamespaceUri, string Value)
{
    /// <summary>The name as written, <c>prefix:local</c> or <c>local</c>.</summary>
    public string QualifiedName => Prefix.Length == 0 ? LocalName : Prefix + ":" + LocalName;
}

/// <summary>A namespace declaration (<c>xmlns</c> or <c>xmlns:prefix</c>) on an element.</summary>
/// <param name="Prefix">The declared prefix, empty for the default namespace.</param>
/// <param name="Uri">The namespace, empty when the declaration undeclares the default namespace.</param>
public sealed record XmlNamespaceDeclaration(string Prefix, string Uri);

/// <summary>
/// A node of a parsed XML document. The tree is built by <see cref="XmlTree.Parse(ReadOnlyMemory{byte}, XmlLimits?)"/> with DTDs and entities refused; it is read-only to
/// callers. It keeps what canonicalisation needs: prefixes as written, namespace declarations apart from attributes, comments and processing instructions.
/// </summary>
public sealed class XmlNode
{
    private readonly List<XmlNode> _children = [];
    private List<XmlAttr> _attributes = [];
    private List<XmlNamespaceDeclaration> _declarations = [];
    private Dictionary<string, string>? _inScope;

    internal XmlNode(XmlNodeKind kind) => Kind = kind;

    /// <summary>The kind of node.</summary>
    public XmlNodeKind Kind { get; }

    /// <summary>The parent, or null for the document node.</summary>
    public XmlNode? Parent { get; private set; }

    /// <summary>The children in document order.</summary>
    public IReadOnlyList<XmlNode> Children => _children;

    /// <summary>For an element, the prefix as written (empty for none).</summary>
    public string Prefix { get; internal set; } = string.Empty;

    /// <summary>For an element, the local name; for a processing instruction, its target.</summary>
    public string LocalName { get; internal set; } = string.Empty;

    /// <summary>For an element, its namespace (empty for none).</summary>
    public string NamespaceUri { get; internal set; } = string.Empty;

    /// <summary>For text, comments and processing instructions, the content (for a processing instruction, the data after the target).</summary>
    public string Value { get; internal set; } = string.Empty;

    /// <summary>The attributes of an element, in document order, without namespace declarations.</summary>
    public IReadOnlyList<XmlAttr> Attributes => _attributes;

    /// <summary>The namespace declarations of an element, in document order.</summary>
    public IReadOnlyList<XmlNamespaceDeclaration> NamespaceDeclarations => _declarations;

    /// <summary>For an element, the name as written.</summary>
    public string QualifiedName => Prefix.Length == 0 ? LocalName : Prefix + ":" + LocalName;

    /// <summary>The depth: the document node is 0, the root element 1.</summary>
    public int Depth { get; private set; }

    internal void Add(XmlNode child)
    {
        child.Parent = this;
        child.Depth = Depth + 1;
        _children.Add(child);
    }

    internal void Insert(int index, XmlNode child)
    {
        child.Parent = this;
        child.Depth = Depth + 1;
        _children.Insert(index, child);
    }

    internal bool Remove(XmlNode child)
    {
        if (_children.Remove(child))
        {
            child.Parent = null;
            return true;
        }

        return false;
    }

    internal void SetText(string text)
    {
        foreach (XmlNode c in _children)
        {
            c.Parent = null;
        }

        _children.Clear();
        if (text.Length > 0)
        {
            Add(new XmlNode(XmlNodeKind.Text) { Value = text });
        }
    }

    internal void SetAttributes(List<XmlAttr> attributes) => _attributes = attributes;

    internal void SetDeclarations(List<XmlNamespaceDeclaration> declarations) => _declarations = declarations;

    /// <summary>True for an element with the given namespace and local name.</summary>
    public bool Is(string namespaceUri, string localName) => Kind == XmlNodeKind.Element && LocalName == localName && NamespaceUri == namespaceUri;

    /// <summary>The value of the attribute with no namespace and this local name, or null.</summary>
    public string? GetAttribute(string localName)
    {
        foreach (XmlAttr a in _attributes)
        {
            if (a.NamespaceUri.Length == 0 && a.LocalName == localName)
            {
                return a.Value;
            }
        }

        return null;
    }

    /// <summary>The child elements, in order.</summary>
    public IEnumerable<XmlNode> ChildElements()
    {
        foreach (XmlNode c in _children)
        {
            if (c.Kind == XmlNodeKind.Element)
            {
                yield return c;
            }
        }
    }

    /// <summary>The child elements with this name, in order.</summary>
    public IEnumerable<XmlNode> ChildElements(string namespaceUri, string localName)
    {
        foreach (XmlNode c in _children)
        {
            if (c.Is(namespaceUri, localName))
            {
                yield return c;
            }
        }
    }

    /// <summary>The first child element with this name, or null.</summary>
    public XmlNode? FirstChild(string namespaceUri, string localName)
    {
        foreach (XmlNode c in _children)
        {
            if (c.Is(namespaceUri, localName))
            {
                return c;
            }
        }

        return null;
    }

    /// <summary>All descendant elements with this name, in document order.</summary>
    public IEnumerable<XmlNode> Descendants(string namespaceUri, string localName)
    {
        foreach (XmlNode c in _children)
        {
            if (c.Kind != XmlNodeKind.Element)
            {
                continue;
            }

            if (c.Is(namespaceUri, localName))
            {
                yield return c;
            }

            foreach (XmlNode d in c.Descendants(namespaceUri, localName))
            {
                yield return d;
            }
        }
    }

    /// <summary>The concatenated text of the descendant text nodes.</summary>
    public string TextContent
    {
        get
        {
            if (Kind == XmlNodeKind.Text)
            {
                return Value;
            }

            StringBuilder sb = new();
            AppendText(sb);
            return sb.ToString();
        }
    }

    private void AppendText(StringBuilder sb)
    {
        foreach (XmlNode c in _children)
        {
            if (c.Kind == XmlNodeKind.Text)
            {
                sb.Append(c.Value);
            }
            else if (c.Kind == XmlNodeKind.Element)
            {
                c.AppendText(sb);
            }
        }
    }

    /// <summary>True when this node is <paramref name="ancestor"/> or lies below it.</summary>
    public bool IsSelfOrDescendantOf(XmlNode ancestor)
    {
        for (XmlNode? n = this; n is not null; n = n.Parent)
        {
            if (ReferenceEquals(n, ancestor))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The element's ID: the value of an attribute named Id, ID or id with no namespace, or of xml:id; null when it has none.</summary>
    public string? Id
    {
        get
        {
            foreach (XmlAttr a in _attributes)
            {
                if (XmlTree.IsIdAttribute(a))
                {
                    return a.Value;
                }
            }

            return null;
        }
    }

    /// <summary>A path such as <c>/Envelope[1]/Body[1]</c> naming the element by position, for reports.</summary>
    public string Path
    {
        get
        {
            if (Parent is null)
            {
                return "/";
            }

            StringBuilder sb = new();
            Build(this, sb);
            return sb.ToString();

            static void Build(XmlNode n, StringBuilder sb)
            {
                if (n.Parent is null)
                {
                    return;
                }

                Build(n.Parent, sb);
                if (n.Kind == XmlNodeKind.Element)
                {
                    int index = 1;
                    foreach (XmlNode s in n.Parent._children)
                    {
                        if (ReferenceEquals(s, n))
                        {
                            break;
                        }

                        if (s.Kind == XmlNodeKind.Element && s.LocalName == n.LocalName && s.NamespaceUri == n.NamespaceUri)
                        {
                            index++;
                        }
                    }

                    sb.Append('/').Append(n.QualifiedName).Append('[').Append(index).Append(']');
                }
                else
                {
                    sb.Append("/#").Append(n.Kind.ToString().ToLowerInvariant());
                }
            }
        }
    }

    /// <summary>The prefix-to-namespace bindings in scope at this element (the default namespace under the empty prefix); the implicit xml prefix is not listed.</summary>
    internal Dictionary<string, string> InScopeNamespaces()
    {
        if (_inScope is not null)
        {
            return _inScope;
        }

        // Maps are never changed once built, so an element that declares nothing shares its parent's.
        if (_declarations.Count == 0 && Parent is { Kind: XmlNodeKind.Element } parent)
        {
            return _inScope = parent.InScopeNamespaces();
        }

        Dictionary<string, string> map = Parent is { Kind: XmlNodeKind.Element } p ? new Dictionary<string, string>(p.InScopeNamespaces(), StringComparer.Ordinal) : new(StringComparer.Ordinal);
        foreach (XmlNamespaceDeclaration d in _declarations)
        {
            map[d.Prefix] = d.Uri;
        }

        _inScope = map;
        return map;
    }

    internal void ResetCaches()
    {
        _inScope = null;
        foreach (XmlNode c in _children)
        {
            c.ResetCaches();
        }
    }

    /// <inheritdoc />
    public override string ToString() => Kind switch
    {
        XmlNodeKind.Element => "<" + QualifiedName + ">",
        XmlNodeKind.Document => "#document",
        _ => "#" + Kind.ToString().ToLowerInvariant(),
    };
}

/// <summary>Limits applied while parsing untrusted XML. The defaults suit signed documents of a few megabytes.</summary>
public sealed class XmlLimits
{
    /// <summary>The default limits.</summary>
    public static XmlLimits Default { get; } = new();

    /// <summary>The largest input in bytes. Default 32 MiB.</summary>
    public int MaxInputBytes { get; init; } = 32 << 20;

    /// <summary>The deepest element nesting. Default 128.</summary>
    public int MaxDepth { get; init; } = 128;

    /// <summary>The most nodes of any kind. Default 2,000,000.</summary>
    public int MaxNodes { get; init; } = 2_000_000;

    /// <summary>The most attributes on one element. Default 256.</summary>
    public int MaxAttributesPerElement { get; init; } = 256;

    /// <summary>The most namespace declarations in the document. Default 10,000.</summary>
    public int MaxNamespaceDeclarations { get; init; } = 10_000;

    /// <summary>The longest attribute value or text node in characters. Default 32 Mi.</summary>
    public int MaxValueLength { get; init; } = 32 << 20;

    /// <summary>Whether two elements with the same ID value refuse the document. Default true: a duplicate ID is the usual way to make a signature cover one element while the application reads another.</summary>
    public bool RejectDuplicateIds { get; init; } = true;

    /// <summary>The most references in the SignedInfo of one signature. Default 64.</summary>
    public int MaxReferences { get; init; } = 64;

    /// <summary>
    /// The most entries checked in the signed <c>ds:Manifest</c> elements of one signature, further manifests included. Default 4096: an Office signature lists
    /// every signed part of its package. Entries past it are not checked, so the signature is not valid.
    /// All the signatures of one document together have 32,768 entries checked, whatever this is set to.
    /// </summary>
    public int MaxManifestEntries { get; init; } = 4096;

    /// <summary>The most transforms in one reference. Default 8.</summary>
    public int MaxTransforms { get; init; } = 8;

    /// <summary>The most signatures looked at in one document. Default 64.</summary>
    public int MaxSignatures { get; init; } = 64;

    /// <summary>The most prefixes in an InclusiveNamespaces list. Default 64.</summary>
    public int MaxInclusivePrefixes { get; init; } = 64;
}

/// <summary>The input is not well-formed XML, or it breaks a limit or a hardening rule (a DTD, an entity, a duplicate ID).</summary>
public sealed class XmlSignatureParseException : FormatException
{
    /// <summary>Creates the exception.</summary>
    public XmlSignatureParseException()
        : this("XML", "The XML is not acceptable.")
    {
    }

    /// <summary>Creates the exception with a message.</summary>
    public XmlSignatureParseException(string message)
        : this("XML", message)
    {
    }

    /// <summary>Creates the exception with a message and a cause.</summary>
    public XmlSignatureParseException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Creates the exception naming the structure that failed.</summary>
    public XmlSignatureParseException(string structure, string message)
        : base(structure + ": " + message)
    {
        Structure = structure;
    }

    /// <summary>The structure that failed to parse (for example <c>XML</c> or <c>ds:Signature</c>).</summary>
    public string Structure { get; } = "XML";
}

/// <summary>
/// A parsed XML document: the tree plus the original bytes. DTDs and entities are refused (a document type declaration raises
/// <see cref="XmlSignatureParseException"/>), nothing is fetched, and duplicate ID values are refused by default.
/// </summary>
public sealed class XmlTree
{
    /// <summary>The XML namespace's URI, bound to the prefix <c>xml</c> without a declaration.</summary>
    public const string XmlNamespace = "http://www.w3.org/XML/1998/namespace";

    private readonly Dictionary<string, List<XmlNode>> _ids;

    private XmlTree(XmlNode document, ReadOnlyMemory<byte> source, XmlLimits limits, Dictionary<string, List<XmlNode>> ids)
    {
        Document = document;
        Source = source;
        Limits = limits;
        _ids = ids;
    }

    /// <summary>The document node.</summary>
    public XmlNode Document { get; }

    /// <summary>The root element.</summary>
    public XmlNode Root => Document.ChildElements().First();

    /// <summary>The bytes the tree was parsed from, kept as received.</summary>
    public ReadOnlyMemory<byte> Source { get; }

    /// <summary>The limits the tree was parsed under.</summary>
    public XmlLimits Limits { get; }

    // Canonicalisation may write every binding in scope at an element, so both the number of bindings and their length are bounded.
    private const int MaxPrefixesInScope = 256;
    private const int MaxNamespaceUriLength = 4096;

    /// <summary>Parses a document.</summary>
    /// <param name="xml">The document bytes (UTF-8 or UTF-16, detected as XML does).</param>
    /// <param name="limits">The limits, or null for <see cref="XmlLimits.Default"/>.</param>
    /// <exception cref="XmlSignatureParseException">The input is not well-formed, declares a DTD, or breaks a limit: those of <paramref name="limits"/>, 256 namespace prefixes in scope at one element, or a namespace name of more than 4096 characters.</exception>
    public static XmlTree Parse(ReadOnlyMemory<byte> xml, XmlLimits? limits = null)
    {
        limits ??= XmlLimits.Default;
        if (xml.Length > limits.MaxInputBytes)
        {
            throw new XmlSignatureParseException("XML", "the input is larger than the limit");
        }

        XmlReaderSettings settings = new()
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreWhitespace = false,
            IgnoreComments = false,
            IgnoreProcessingInstructions = false,
            CheckCharacters = true,
            MaxCharactersFromEntities = 0,
            MaxCharactersInDocument = Math.Max(1024, (long)limits.MaxInputBytes * 2),
        };
        try
        {
            using MemoryStream ms = new(xml.ToArray(), writable: false);
            using XmlReader reader = XmlReader.Create(ms, settings);
            return Build(reader, xml, limits);
        }
        catch (XmlException e)
        {
            throw new XmlSignatureParseException("XML", e.Message + (e.Message.Contains("DTD", StringComparison.OrdinalIgnoreCase) ? " (DTDs are refused)" : string.Empty));
        }
        catch (ArgumentException e)
        {
            throw new XmlSignatureParseException("XML", e.Message);
        }
        catch (InvalidOperationException e)
        {
            throw new XmlSignatureParseException("XML", e.Message);
        }
    }

    /// <summary>Parses a document, reporting failure by return value.</summary>
    public static bool TryParse(ReadOnlyMemory<byte> xml, out XmlTree? tree, XmlLimits? limits = null)
    {
        try
        {
            tree = Parse(xml, limits);
            return true;
        }
        catch (XmlSignatureParseException)
        {
            tree = null;
            return false;
        }
    }

    internal static bool IsIdAttribute(XmlAttr a) =>
        (a.NamespaceUri.Length == 0 && a.LocalName is "Id" or "ID" or "id") || (a.NamespaceUri == XmlNamespace && a.LocalName == "id");

    private static XmlTree Build(XmlReader r, ReadOnlyMemory<byte> source, XmlLimits limits)
    {
        XmlNode doc = new(XmlNodeKind.Document);
        XmlNode current = doc;
        int nodes = 0;
        int declarations = 0;
        bool haveRoot = false;
        Dictionary<string, List<XmlNode>> ids = new(StringComparer.Ordinal);
        HashSet<string> boundPrefixes = new(StringComparer.Ordinal);
        Stack<(XmlNode Owner, string Prefix)> bindings = new();

        while (r.Read())
        {
            if (++nodes > limits.MaxNodes)
            {
                throw new XmlSignatureParseException("XML", "too many nodes");
            }

            switch (r.NodeType)
            {
                case XmlNodeType.Element:
                    if (current.Depth + 1 > limits.MaxDepth)
                    {
                        throw new XmlSignatureParseException("XML", "elements nest deeper than the limit");
                    }

                    if (current.Kind == XmlNodeKind.Document)
                    {
                        if (haveRoot)
                        {
                            throw new XmlSignatureParseException("XML", "more than one root element");
                        }

                        haveRoot = true;
                    }

                    XmlNode e = new(XmlNodeKind.Element) { Prefix = r.Prefix, LocalName = r.LocalName, NamespaceUri = r.NamespaceURI };
                    bool empty = r.IsEmptyElement;
                    List<XmlAttr> attrs = [];
                    List<XmlNamespaceDeclaration> decls = [];
                    if (r.MoveToFirstAttribute())
                    {
                        do
                        {
                            if (r.Prefix == "xmlns")
                            {
                                decls.Add(new XmlNamespaceDeclaration(r.LocalName, r.Value));
                            }
                            else if (r.Prefix.Length == 0 && r.LocalName == "xmlns")
                            {
                                decls.Add(new XmlNamespaceDeclaration(string.Empty, r.Value));
                            }
                            else
                            {
                                if (r.Value.Length > limits.MaxValueLength)
                                {
                                    throw new XmlSignatureParseException("XML", "an attribute value is longer than the limit");
                                }

                                attrs.Add(new XmlAttr(r.Prefix, r.LocalName, r.NamespaceURI, r.Value));
                            }

                            if (attrs.Count + decls.Count > limits.MaxAttributesPerElement)
                            {
                                throw new XmlSignatureParseException("XML", "an element has more attributes than the limit");
                            }
                        }
                        while (r.MoveToNextAttribute());
                        r.MoveToElement();
                    }

                    declarations += decls.Count;
                    if (declarations > limits.MaxNamespaceDeclarations)
                    {
                        throw new XmlSignatureParseException("XML", "more namespace declarations than the limit");
                    }

                    foreach (XmlNamespaceDeclaration d in decls)
                    {
                        if (d.Uri.Length > MaxNamespaceUriLength)
                        {
                            throw new XmlSignatureParseException("XML", "a namespace name is longer than the limit");
                        }

                        if (boundPrefixes.Add(d.Prefix))
                        {
                            bindings.Push((e, d.Prefix));
                        }
                    }

                    if (boundPrefixes.Count > MaxPrefixesInScope)
                    {
                        throw new XmlSignatureParseException("XML", "more namespace prefixes are in scope than the limit");
                    }

                    e.SetAttributes(attrs);
                    e.SetDeclarations(decls);
                    current.Add(e);
                    string? id = null;
                    foreach (XmlAttr a in attrs)
                    {
                        if (IsIdAttribute(a))
                        {
                            if (id is not null && id != a.Value)
                            {
                                // Two different ID attributes on one element leave it unclear which one a reference means.
                                throw new XmlSignatureParseException("XML", "an element carries two different ID values");
                            }

                            id = a.Value;
                        }
                    }

                    if (id is not null)
                    {
                        if (!ids.TryGetValue(id, out List<XmlNode>? list))
                        {
                            ids[id] = list = [];
                        }

                        list.Add(e);
                        if (list.Count > 1 && limits.RejectDuplicateIds)
                        {
                            throw new XmlSignatureParseException("XML", "duplicate ID value '" + Truncate(id) + "'");
                        }
                    }

                    if (!empty)
                    {
                        current = e;
                    }
                    else
                    {
                        Unbind(e, bindings, boundPrefixes);
                    }

                    break;
                case XmlNodeType.EndElement:
                    Unbind(current, bindings, boundPrefixes);
                    current = current.Parent ?? doc;
                    break;
                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    if (current.Kind == XmlNodeKind.Document)
                    {
                        break;
                    }

                    if (r.Value.Length > limits.MaxValueLength)
                    {
                        throw new XmlSignatureParseException("XML", "a text node is longer than the limit");
                    }

                    if (current.Children.Count > 0 && current.Children[^1].Kind == XmlNodeKind.Text)
                    {
                        current.Children[^1].Value += r.Value;
                    }
                    else
                    {
                        current.Add(new XmlNode(XmlNodeKind.Text) { Value = r.Value });
                    }

                    break;
                case XmlNodeType.Comment:
                    current.Add(new XmlNode(XmlNodeKind.Comment) { Value = r.Value });
                    break;
                case XmlNodeType.ProcessingInstruction:
                    current.Add(new XmlNode(XmlNodeKind.ProcessingInstruction) { LocalName = r.Name, Value = r.Value });
                    break;
                case XmlNodeType.XmlDeclaration:
                    break;
                default:
                    throw new XmlSignatureParseException("XML", "unsupported construct " + r.NodeType);
            }
        }

        if (!haveRoot)
        {
            throw new XmlSignatureParseException("XML", "no root element");
        }

        return new XmlTree(doc, source, limits, ids);
    }

    private static void Unbind(XmlNode owner, Stack<(XmlNode Owner, string Prefix)> bindings, HashSet<string> boundPrefixes)
    {
        while (bindings.TryPeek(out (XmlNode Owner, string Prefix) top) && top.Owner == owner)
        {
            boundPrefixes.Remove(bindings.Pop().Prefix);
        }
    }

    private static string Truncate(string s) => s.Length <= 40 ? s : s[..40] + "...";

    /// <summary>The elements whose ID is exactly <paramref name="id"/> (one in a tree parsed with the default limits; more only when duplicates were allowed).</summary>
    public IReadOnlyList<XmlNode> FindById(string id) => _ids.TryGetValue(id, out List<XmlNode>? l) ? l : [];

    /// <summary>Every element with an ID, in no particular order.</summary>
    public IEnumerable<XmlNode> ElementsWithIds => _ids.Values.SelectMany(static l => l);

    /// <summary>Writes the tree as UTF-8 without an XML declaration. Canonical forms of the output and of the source are equal.</summary>
    public byte[] Serialize()
    {
        StringBuilder sb = new();
        XmlWriterLite.Write(Document, sb);
        return new UTF8Encoding(false).GetBytes(sb.ToString());
    }

    /// <summary>Parses the serialisation of a tree built or changed in memory, so that its ID index and caches are fresh.</summary>
    internal XmlTree Reparse() => Parse(Serialize(), Limits);
}

internal static class XmlWriterLite
{
    public static void Write(XmlNode node, StringBuilder sb)
    {
        switch (node.Kind)
        {
            case XmlNodeKind.Document:
                foreach (XmlNode c in node.Children)
                {
                    Write(c, sb);
                }

                break;
            case XmlNodeKind.Element:
                sb.Append('<').Append(node.QualifiedName);
                foreach (XmlNamespaceDeclaration d in node.NamespaceDeclarations)
                {
                    sb.Append(' ').Append(d.Prefix.Length == 0 ? "xmlns" : "xmlns:" + d.Prefix).Append("=\"");
                    EscapeAttribute(d.Uri, sb);
                    sb.Append('"');
                }

                foreach (XmlAttr a in node.Attributes)
                {
                    sb.Append(' ').Append(a.QualifiedName).Append("=\"");
                    EscapeAttribute(a.Value, sb);
                    sb.Append('"');
                }

                if (node.Children.Count == 0)
                {
                    sb.Append("/>");
                    break;
                }

                sb.Append('>');
                foreach (XmlNode c in node.Children)
                {
                    Write(c, sb);
                }

                sb.Append("</").Append(node.QualifiedName).Append('>');
                break;
            case XmlNodeKind.Text:
                foreach (char ch in node.Value)
                {
                    sb.Append(ch switch { '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '\r' => "&#xD;", _ => ch.ToString() });
                }

                break;
            case XmlNodeKind.Comment:
                sb.Append("<!--").Append(node.Value).Append("-->");
                break;
            case XmlNodeKind.ProcessingInstruction:
                sb.Append("<?").Append(node.LocalName);
                if (node.Value.Length > 0)
                {
                    sb.Append(' ').Append(node.Value);
                }

                sb.Append("?>");
                break;
        }
    }

    private static void EscapeAttribute(string value, StringBuilder sb)
    {
        foreach (char ch in value)
        {
            sb.Append(ch switch { '&' => "&amp;", '<' => "&lt;", '"' => "&quot;", '\t' => "&#x9;", '\n' => "&#xA;", '\r' => "&#xD;", _ => ch.ToString() });
        }
    }
}
