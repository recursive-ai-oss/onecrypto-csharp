using System.Text;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>The canonicalisation algorithms of the XML signature specification (Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization 1.0).</summary>
public enum C14nMethod
{
    /// <summary>Canonical XML 1.0 without comments.</summary>
    Canonical10 = 0,
    /// <summary>Canonical XML 1.0 with comments.</summary>
    Canonical10WithComments = 1,
    /// <summary>Canonical XML 1.1 without comments.</summary>
    Canonical11 = 2,
    /// <summary>Canonical XML 1.1 with comments.</summary>
    Canonical11WithComments = 3,
    /// <summary>Exclusive XML Canonicalization 1.0 without comments.</summary>
    Exclusive = 4,
    /// <summary>Exclusive XML Canonicalization 1.0 with comments.</summary>
    ExclusiveWithComments = 5,
}

/// <summary>A part of a document: everything below <see cref="Root"/> except the excluded subtrees. This is the node-set the XML signature transforms pass along.</summary>
internal sealed class XmlNodeSet
{
    public XmlNodeSet(XmlNode root, bool includesComments, IReadOnlyCollection<XmlNode>? excluded = null)
    {
        Root = root;
        IncludesComments = includesComments;
        Excluded = excluded ?? [];
    }

    public XmlNode Root { get; }

    /// <summary>Whether comments are part of the set. The same-document references <c>""</c> and <c>#id</c> leave them out (XML Signature §4.4.3.3).</summary>
    public bool IncludesComments { get; }

    public IReadOnlyCollection<XmlNode> Excluded { get; }

    public XmlNodeSet Excluding(XmlNode subtree) => new(Root, IncludesComments, [.. Excluded, subtree]);
}

/// <summary>Canonical XML 1.0, 1.1 and Exclusive XML Canonicalization over a parsed document.</summary>
public static class XmlCanonicalizer
{
    /// <summary>The algorithm identifier of a method.</summary>
    public static string Uri(C14nMethod method) => method switch
    {
        C14nMethod.Canonical10 => XmlAlgorithms.C14n10,
        C14nMethod.Canonical10WithComments => XmlAlgorithms.C14n10Comments,
        C14nMethod.Canonical11 => XmlAlgorithms.C14n11,
        C14nMethod.Canonical11WithComments => XmlAlgorithms.C14n11Comments,
        C14nMethod.Exclusive => XmlAlgorithms.ExcC14n,
        _ => XmlAlgorithms.ExcC14nComments,
    };

    /// <summary>Maps an algorithm identifier to a method.</summary>
    /// <returns>False for an identifier that is not a canonicalisation algorithm (including the obsolete or unknown ones).</returns>
    public static bool TryFromUri(string uri, out C14nMethod method)
    {
        switch (uri)
        {
            case XmlAlgorithms.C14n10: method = C14nMethod.Canonical10; return true;
            case XmlAlgorithms.C14n10Comments: method = C14nMethod.Canonical10WithComments; return true;
            case XmlAlgorithms.C14n11: method = C14nMethod.Canonical11; return true;
            case XmlAlgorithms.C14n11Comments: method = C14nMethod.Canonical11WithComments; return true;
            case XmlAlgorithms.ExcC14n: method = C14nMethod.Exclusive; return true;
            case XmlAlgorithms.ExcC14nComments: method = C14nMethod.ExclusiveWithComments; return true;
            default: method = default; return false;
        }
    }

    /// <summary>
    /// Canonicalises an element with everything below it, or a whole document (pass <see cref="XmlTree.Document"/>), in its document context: the ancestors'
    /// namespace declarations and, for the inclusive methods, their <c>xml:</c> attributes are carried onto the element as the specifications say.
    /// </summary>
    /// <param name="node">The element or document node.</param>
    /// <param name="method">The algorithm.</param>
    /// <param name="inclusiveNamespaces">For the exclusive methods, the InclusiveNamespaces PrefixList as a list of prefixes (<c>#default</c> for the default namespace); ignored by the others.</param>
    /// <param name="includeComments">Whether comments are in the node-set; they are written only if the method is a with-comments one too. A document is canonicalised with comments in the set for the with-comments methods.</param>
    /// <exception cref="XmlSignatureParseException">The canonical form would be longer than 128 Mi characters.</exception>
    public static byte[] Canonicalize(XmlNode node, C14nMethod method, IReadOnlyList<string>? inclusiveNamespaces = null, bool includeComments = true)
    {
        ArgumentNullException.ThrowIfNull(node);
        return Canonicalize(new XmlNodeSet(node, includeComments), method, inclusiveNamespaces);
    }

    internal static byte[] Canonicalize(XmlNodeSet set, C14nMethod method, IReadOnlyList<string>? inclusiveNamespaces)
    {
        C14nWriter w = new(set, method, inclusiveNamespaces);
        w.Run();
        return new UTF8Encoding(false).GetBytes(w.Output.ToString());
    }
}

internal sealed class C14nWriter
{
    // Exclusive canonicalisation can repeat a declaration on many elements, so the canonical form is bounded too.
    internal const int MaxOutputLength = 128 << 20;

    private readonly XmlNodeSet _set;
    private readonly bool _exclusive;
    private readonly bool _v11;
    private readonly bool _comments;
    private readonly HashSet<string> _inclusivePrefixes = new(StringComparer.Ordinal);
    private readonly HashSet<XmlNode> _excluded;

    public C14nWriter(XmlNodeSet set, C14nMethod method, IReadOnlyList<string>? inclusive)
    {
        _set = set;
        _excluded = [.. set.Excluded];
        _exclusive = method is C14nMethod.Exclusive or C14nMethod.ExclusiveWithComments;
        _v11 = method is C14nMethod.Canonical11 or C14nMethod.Canonical11WithComments;
        _comments = set.IncludesComments && method is C14nMethod.Canonical10WithComments or C14nMethod.Canonical11WithComments or C14nMethod.ExclusiveWithComments;
        if (_exclusive && inclusive is not null)
        {
            foreach (string p in inclusive)
            {
                _inclusivePrefixes.Add(p == "#default" ? string.Empty : p);
            }
        }
    }

    public StringBuilder Output { get; } = new();

    /// <summary>The child nodes looked at, written or not.</summary>
    public long Visited { get; private set; }

    public void Run()
    {
        XmlNode root = _set.Root;
        if (root.Kind == XmlNodeKind.Element)
        {
            Element(root, new Dictionary<string, string>(StringComparer.Ordinal), isApex: true);
            return;
        }

        // Canonical XML §2.2: comments and processing instructions outside the root element are separated from it by a line feed.
        bool afterRoot = false;
        foreach (XmlNode c in root.Children)
        {
            Visited++;
            switch (c.Kind)
            {
                case XmlNodeKind.Element:
                    if (!_excluded.Contains(c))
                    {
                        Element(c, new Dictionary<string, string>(StringComparer.Ordinal), isApex: false);
                    }

                    afterRoot = true;
                    break;
                case XmlNodeKind.Comment when _comments:
                case XmlNodeKind.ProcessingInstruction:
                    if (afterRoot)
                    {
                        Output.Append('\n');
                    }

                    Leaf(c);
                    if (!afterRoot)
                    {
                        Output.Append('\n');
                    }

                    break;
            }
        }
    }

    private void Leaf(XmlNode c)
    {
        if (c.Kind == XmlNodeKind.Comment)
        {
            Output.Append("<!--").Append(c.Value).Append("-->");
        }
        else
        {
            Output.Append("<?").Append(c.LocalName);
            if (c.Value.Length > 0)
            {
                Output.Append(' ').Append(c.Value);
            }

            Output.Append("?>");
        }
    }

    private void Element(XmlNode e, Dictionary<string, string> parentRendered, bool isApex)
    {
        if (Output.Length > MaxOutputLength)
        {
            throw new XmlSignatureParseException("XML", "the canonical form is larger than the limit");
        }

        Dictionary<string, string> inScope = e.InScopeNamespaces();
        List<string> prefixes = [];
        if (_exclusive)
        {
            // Exclusive C14N §3: a declaration is written where its prefix is visibly utilised (element or attribute name) or listed.
            HashSet<string> used = new(StringComparer.Ordinal) { e.Prefix };
            foreach (XmlAttr a in e.Attributes)
            {
                if (a.Prefix.Length > 0 && a.Prefix != "xml")
                {
                    used.Add(a.Prefix);
                }
            }

            foreach (string p in _inclusivePrefixes)
            {
                if (inScope.ContainsKey(p))
                {
                    used.Add(p);
                }
            }

            prefixes.AddRange(used);
        }
        else if (isApex || e.Parent is not { Kind: XmlNodeKind.Element })
        {
            prefixes.AddRange(inScope.Keys);
        }
        else
        {
            // The parent is written with every binding it has in scope, so only this element's own declarations can differ.
            prefixes.AddRange(e.NamespaceDeclarations.Select(static d => d.Prefix));
        }

        prefixes.Sort(StringComparer.Ordinal);
        Dictionary<string, string> rendered = parentRendered;
        List<(string Prefix, string Uri)> decls = [];
        foreach (string p in prefixes)
        {
            if (!inScope.TryGetValue(p, out string? uri))
            {
                if (p.Length != 0)
                {
                    continue;
                }

                uri = string.Empty;
            }

            if (p.Length == 0 && uri.Length == 0)
            {
                // An empty default namespace is written only to undo a non-empty one written above (Canonical XML §2.3).
                if (!(parentRendered.TryGetValue(string.Empty, out string? above) && above.Length > 0))
                {
                    continue;
                }
            }
            else if (parentRendered.TryGetValue(p, out string? same) && same == uri)
            {
                continue;
            }

            decls.Add((p, uri));
        }

        if (decls.Count > 0)
        {
            rendered = new Dictionary<string, string>(parentRendered, StringComparer.Ordinal);
            foreach ((string p, string uri) in decls)
            {
                rendered[p] = uri;
            }
        }

        Output.Append('<').Append(e.QualifiedName);
        foreach ((string p, string uri) in decls)
        {
            Output.Append(p.Length == 0 ? " xmlns=\"" : " xmlns:" + p + "=\"");
            EscapeAttribute(uri);
            Output.Append('"');
        }

        List<(string Ns, string Local, string QName, string Value)> attrs = [];
        foreach (XmlAttr a in e.Attributes)
        {
            attrs.Add((a.NamespaceUri, a.LocalName, a.QualifiedName, a.Value));
        }

        if (isApex && !_exclusive)
        {
            AddInheritedXmlAttributes(e, attrs);
        }

        attrs.Sort(static (x, y) => { int c = string.CompareOrdinal(x.Ns, y.Ns); return c != 0 ? c : string.CompareOrdinal(x.Local, y.Local); });
        foreach ((_, _, string qn, string value) in attrs)
        {
            Output.Append(' ').Append(qn).Append("=\"");
            EscapeAttribute(value);
            Output.Append('"');
        }

        Output.Append('>');
        foreach (XmlNode c in e.Children)
        {
            Visited++;
            switch (c.Kind)
            {
                case XmlNodeKind.Element:
                    if (!_excluded.Contains(c))
                    {
                        Element(c, rendered, isApex: false);
                    }

                    break;
                case XmlNodeKind.Text:
                    EscapeText(c.Value);
                    break;
                case XmlNodeKind.Comment when _comments:
                case XmlNodeKind.ProcessingInstruction:
                    Leaf(c);
                    break;
            }
        }

        Output.Append("</").Append(e.QualifiedName).Append('>');
    }

    // Canonical XML 1.0 §2.4 (and 1.1 §2.4): an element whose parent is not in the node-set takes the nearest xml: attributes of its ancestors that it
    // does not carry itself. 1.1 inherits only xml:lang and xml:space, never xml:id, and joins xml:base values into one URI.
    private void AddInheritedXmlAttributes(XmlNode e, List<(string Ns, string Local, string QName, string Value)> attrs)
    {
        HashSet<string> have = new(StringComparer.Ordinal);
        foreach (XmlAttr a in e.Attributes)
        {
            if (a.NamespaceUri == XmlTree.XmlNamespace)
            {
                have.Add(a.LocalName);
            }
        }

        List<string> bases = [];
        if (_v11 && e.Attributes.FirstOrDefault(static a => a.NamespaceUri == XmlTree.XmlNamespace && a.LocalName == "base") is { } own)
        {
            bases.Add(own.Value);
        }

        for (XmlNode? p = e.Parent; p is not null && p.Kind == XmlNodeKind.Element; p = p.Parent)
        {
            foreach (XmlAttr a in p.Attributes)
            {
                if (a.NamespaceUri != XmlTree.XmlNamespace)
                {
                    continue;
                }

                if (_v11 && a.LocalName == "base")
                {
                    bases.Add(a.Value);
                    continue;
                }

                if (_v11 && a.LocalName != "lang" && a.LocalName != "space")
                {
                    continue;
                }

                if (have.Add(a.LocalName))
                {
                    attrs.Add((a.NamespaceUri, a.LocalName, a.QualifiedName, a.Value));
                }
            }
        }

        if (_v11 && bases.Count > 0)
        {
            attrs.RemoveAll(static a => a.Ns == XmlTree.XmlNamespace && a.Local == "base");
            string joined = bases[^1];
            for (int i = bases.Count - 2; i >= 0; i--)
            {
                joined = UriJoin.Resolve(joined, bases[i]);
            }

            if (joined.Length > 0)
            {
                attrs.Add((XmlTree.XmlNamespace, "base", "xml:base", joined));
            }
        }
    }

    private void EscapeText(string s)
    {
        foreach (char ch in s)
        {
            switch (ch)
            {
                case '&': Output.Append("&amp;"); break;
                case '<': Output.Append("&lt;"); break;
                case '>': Output.Append("&gt;"); break;
                case '\r': Output.Append("&#xD;"); break;
                default: Output.Append(ch); break;
            }
        }
    }

    private void EscapeAttribute(string s) => AppendAttributeValue(Output, s);

    // Canonical XML 1.0 §2.3: how an attribute value is written.
    internal static void AppendAttributeValue(StringBuilder output, string s)
    {
        foreach (char ch in s)
        {
            switch (ch)
            {
                case '&': output.Append("&amp;"); break;
                case '<': output.Append("&lt;"); break;
                case '"': output.Append("&quot;"); break;
                case '\t': output.Append("&#x9;"); break;
                case '\n': output.Append("&#xA;"); break;
                case '\r': output.Append("&#xD;"); break;
                default: output.Append(ch); break;
            }
        }
    }
}

/// <summary>Reference resolution of RFC 3986 §5.2, enough for Canonical XML 1.1's xml:base joining (§2.4).</summary>
internal static class UriJoin
{
    public static string Resolve(string baseUri, string reference)
    {
        (string? rs, string? ra, string rp, string? rq) = Split(reference);
        if (rs is not null)
        {
            return Build(rs, ra, RemoveDots(rp), rq);
        }

        (string? bs, string? ba, string bp, string? bq) = Split(baseUri);
        if (ra is not null)
        {
            return Build(bs, ra, RemoveDots(rp), rq);
        }

        if (rp.Length == 0)
        {
            return Build(bs, ba, bp, rq ?? bq);
        }

        string path = rp[0] == '/' ? RemoveDots(rp) : RemoveDots(Merge(ba, bp, rp));
        return Build(bs, ba, path, rq);
    }

    private static string Merge(string? authority, string basePath, string rp)
    {
        if (authority is not null && basePath.Length == 0)
        {
            return "/" + rp;
        }

        int i = basePath.LastIndexOf('/');
        return i < 0 ? rp : basePath[..(i + 1)] + rp;
    }

    private static (string? Scheme, string? Authority, string Path, string? Query) Split(string u)
    {
        string? scheme = null;
        string? authority = null;
        string? query = null;
        int hash = u.IndexOf('#', StringComparison.Ordinal);
        if (hash >= 0)
        {
            u = u[..hash];
        }

        int q = u.IndexOf('?', StringComparison.Ordinal);
        if (q >= 0)
        {
            query = u[(q + 1)..];
            u = u[..q];
        }

        int colon = u.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0 && u[..colon].All(static c => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.') && char.IsAsciiLetter(u[0]))
        {
            scheme = u[..colon];
            u = u[(colon + 1)..];
        }

        if (u.StartsWith("//", StringComparison.Ordinal))
        {
            int slash = u.IndexOf('/', 2);
            authority = slash < 0 ? u[2..] : u[2..slash];
            u = slash < 0 ? string.Empty : u[slash..];
        }

        return (scheme, authority, u, query);
    }

    private static string Build(string? scheme, string? authority, string path, string? query) =>
        (scheme is null ? string.Empty : scheme + ":") + (authority is null ? string.Empty : "//" + authority) + path + (query is null ? string.Empty : "?" + query);

    private static string RemoveDots(string path)
    {
        List<string> output = [];
        string[] segs = path.Split('/');
        for (int i = 0; i < segs.Length; i++)
        {
            string s = segs[i];
            bool last = i == segs.Length - 1;
            if (s == ".")
            {
                if (last)
                {
                    output.Add(string.Empty);
                }
            }
            else if (s == "..")
            {
                if (output.Count > 1)
                {
                    output.RemoveAt(output.Count - 1);
                }

                if (last)
                {
                    output.Add(string.Empty);
                }
            }
            else
            {
                output.Add(s);
            }
        }

        return string.Join('/', output);
    }
}
