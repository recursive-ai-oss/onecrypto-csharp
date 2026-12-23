using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>A <c>ds:Transform</c> of a reference.</summary>
/// <param name="Algorithm">The algorithm identifier.</param>
/// <param name="InclusiveNamespaces">For the exclusive canonicalisation methods, the PrefixList of the InclusiveNamespaces child, else empty.</param>
/// <param name="Element">The element.</param>
public sealed record XmlTransform(string Algorithm, IReadOnlyList<string> InclusiveNamespaces, XmlNode Element);

/// <summary>A <c>ds:Reference</c> as written: its URI, transforms, digest method and the digest value the signer committed to.</summary>
public sealed class XmlReference
{
    internal XmlReference(XmlNode element, string? id, string? uri, string? type, IReadOnlyList<XmlTransform> transforms, string digestMethod, byte[] digestValue)
    {
        Element = element;
        Id = id;
        Uri = uri;
        Type = type;
        Transforms = transforms;
        DigestMethod = digestMethod;
        DigestValue = digestValue;
    }

    /// <summary>The element.</summary>
    public XmlNode Element { get; }

    /// <summary>The Id attribute, if any.</summary>
    public string? Id { get; }

    /// <summary>The URI attribute; null when absent.</summary>
    public string? Uri { get; }

    /// <summary>The Type attribute, if any (for XAdES, the signed properties carry <c>http://uri.etsi.org/01903#SignedProperties</c>).</summary>
    public string? Type { get; }

    /// <summary>The transforms, in order.</summary>
    public IReadOnlyList<XmlTransform> Transforms { get; }

    /// <summary>The digest algorithm identifier.</summary>
    public string DigestMethod { get; }

    /// <summary>The digest value the signature commits to.</summary>
    public byte[] DigestValue { get; }
}

/// <summary>
/// A <c>ds:Signature</c> element read strictly (XML Signature §4): <c>SignedInfo</c> and <c>SignatureValue</c> exactly once and in order, then at most one
/// <c>KeyInfo</c>, then <c>Object</c> elements. Anything else is refused. Nothing in it is trusted: the key comes from the caller.
/// </summary>
public sealed class XmlSignature
{
    internal XmlSignature(XmlNode element, XmlNode signedInfo, string canonicalizationMethod, IReadOnlyList<string> c14nPrefixes, XmlNode signatureMethodElement, string signatureMethod,
        IReadOnlyList<XmlReference> references, XmlNode signatureValueElement, byte[] signatureValue, XmlNode? keyInfo, IReadOnlyList<XmlNode> objects, IReadOnlyList<Certificate> keyInfoCertificates)
    {
        Element = element;
        SignedInfo = signedInfo;
        CanonicalizationMethod = canonicalizationMethod;
        CanonicalizationPrefixes = c14nPrefixes;
        SignatureMethodElement = signatureMethodElement;
        SignatureMethod = signatureMethod;
        References = references;
        SignatureValueElement = signatureValueElement;
        SignatureValue = signatureValue;
        KeyInfo = keyInfo;
        Objects = objects;
        KeyInfoCertificates = keyInfoCertificates;
    }

    /// <summary>The <c>ds:Signature</c> element.</summary>
    public XmlNode Element { get; }

    /// <summary>The Id attribute of the signature, if any.</summary>
    public string? Id => Element.GetAttribute("Id");

    /// <summary>The <c>ds:SignedInfo</c> element.</summary>
    public XmlNode SignedInfo { get; }

    /// <summary>The CanonicalizationMethod identifier.</summary>
    public string CanonicalizationMethod { get; }

    /// <summary>The InclusiveNamespaces prefixes of the CanonicalizationMethod, if any.</summary>
    public IReadOnlyList<string> CanonicalizationPrefixes { get; }

    /// <summary>The SignatureMethod element.</summary>
    public XmlNode SignatureMethodElement { get; }

    /// <summary>The SignatureMethod identifier.</summary>
    public string SignatureMethod { get; }

    /// <summary>The references, in order.</summary>
    public IReadOnlyList<XmlReference> References { get; }

    /// <summary>The <c>ds:SignatureValue</c> element.</summary>
    public XmlNode SignatureValueElement { get; }

    /// <summary>The decoded signature value, in the form the algorithm defines (raw r||s for ECDSA).</summary>
    public byte[] SignatureValue { get; }

    /// <summary>The <c>ds:KeyInfo</c> element, if present.</summary>
    public XmlNode? KeyInfo { get; }

    /// <summary>The <c>ds:Object</c> elements.</summary>
    public IReadOnlyList<XmlNode> Objects { get; }

    /// <summary>The certificates in KeyInfo's X509Data, in order. They are candidates the caller may choose from, never evidence of who signed.</summary>
    public IReadOnlyList<Certificate> KeyInfoCertificates { get; }

    /// <summary>Every <c>ds:Signature</c> element in the document, in document order, read strictly.</summary>
    /// <exception cref="XmlSignatureParseException">A signature is malformed, or the document holds more than <see cref="XmlLimits.MaxSignatures"/>.</exception>
    public static IReadOnlyList<XmlSignature> FindAll(XmlTree tree)
    {
        ArgumentNullException.ThrowIfNull(tree);
        List<XmlSignature> list = [];
        foreach (XmlNode s in tree.Document.Descendants(XmlAlgorithms.Ds, "Signature"))
        {
            if (list.Count >= tree.Limits.MaxSignatures)
            {
                throw new XmlSignatureParseException("ds:Signature", "more signatures than the limit");
            }

            list.Add(Parse(s, tree.Limits));
        }

        return list;
    }

    /// <summary>Reads one <c>ds:Signature</c> element strictly.</summary>
    /// <exception cref="XmlSignatureParseException">The element is not a well-formed signature.</exception>
    public static XmlSignature Parse(XmlNode element, XmlLimits? limits = null)
    {
        ArgumentNullException.ThrowIfNull(element);
        limits ??= XmlLimits.Default;
        const string S = "ds:Signature";
        if (!element.Is(XmlAlgorithms.Ds, "Signature"))
        {
            throw new XmlSignatureParseException(S, "not a ds:Signature element");
        }

        List<XmlNode> kids = [.. element.ChildElements()];
        int i = 0;
        XmlNode signedInfo = Take(kids, ref i, "SignedInfo", S);
        XmlNode svEl = Take(kids, ref i, "SignatureValue", S);
        XmlNode? keyInfo = i < kids.Count && kids[i].Is(XmlAlgorithms.Ds, "KeyInfo") ? kids[i++] : null;
        List<XmlNode> objects = [];
        while (i < kids.Count && kids[i].Is(XmlAlgorithms.Ds, "Object"))
        {
            objects.Add(kids[i++]);
        }

        if (i != kids.Count)
        {
            throw new XmlSignatureParseException(S, "unexpected element " + kids[i].QualifiedName + " (the structure is SignedInfo, SignatureValue, KeyInfo?, Object*)");
        }

        // SignedInfo (§4.3): CanonicalizationMethod, SignatureMethod, Reference+
        List<XmlNode> si = [.. signedInfo.ChildElements()];
        int j = 0;
        XmlNode cm = Take(si, ref j, "CanonicalizationMethod", "ds:SignedInfo");
        XmlNode sm = Take(si, ref j, "SignatureMethod", "ds:SignedInfo");
        List<XmlReference> refs = [];
        while (j < si.Count && si[j].Is(XmlAlgorithms.Ds, "Reference"))
        {
            if (refs.Count >= limits.MaxReferences)
            {
                throw new XmlSignatureParseException("ds:SignedInfo", "more references than the limit");
            }

            refs.Add(ParseReference(si[j++], limits));
        }

        if (j != si.Count || refs.Count == 0)
        {
            throw new XmlSignatureParseException("ds:SignedInfo", "expected CanonicalizationMethod, SignatureMethod and at least one Reference, nothing else");
        }

        string cmAlg = cm.GetAttribute("Algorithm") ?? throw new XmlSignatureParseException("ds:CanonicalizationMethod", "no Algorithm");
        string smAlg = sm.GetAttribute("Algorithm") ?? throw new XmlSignatureParseException("ds:SignatureMethod", "no Algorithm");
        byte[] sv = DecodeBase64(svEl.TextContent, "ds:SignatureValue");

        List<Certificate> certs = [];
        if (keyInfo is not null)
        {
            foreach (XmlNode x in keyInfo.Descendants(XmlAlgorithms.Ds, "X509Certificate"))
            {
                if (certs.Count < 64 && Certificate.TryParse(DecodeBase64(x.TextContent, "ds:X509Certificate"), out Certificate? c) && c is not null)
                {
                    certs.Add(c);
                }
            }
        }

        return new XmlSignature(element, signedInfo, cmAlg, InclusivePrefixes(cm, limits), sm, smAlg, refs, svEl, sv, keyInfo, objects, certs);
    }

    private static XmlNode Take(List<XmlNode> kids, ref int i, string name, string structure)
    {
        if (i < kids.Count && kids[i].Is(XmlAlgorithms.Ds, name))
        {
            return kids[i++];
        }

        throw new XmlSignatureParseException(structure, "expected " + name + " here");
    }

    internal static XmlReference ParseReference(XmlNode r, XmlLimits limits)
    {
        const string S = "ds:Reference";
        List<XmlNode> kids = [.. r.ChildElements()];
        int i = 0;
        List<XmlTransform> transforms = [];
        if (i < kids.Count && kids[i].Is(XmlAlgorithms.Ds, "Transforms"))
        {
            foreach (XmlNode t in kids[i++].ChildElements())
            {
                if (!t.Is(XmlAlgorithms.Ds, "Transform"))
                {
                    throw new XmlSignatureParseException(S, "Transforms holds only Transform elements");
                }

                if (transforms.Count >= limits.MaxTransforms)
                {
                    throw new XmlSignatureParseException(S, "more transforms than the limit");
                }

                transforms.Add(new XmlTransform(t.GetAttribute("Algorithm") ?? throw new XmlSignatureParseException(S, "a Transform has no Algorithm"), InclusivePrefixes(t, limits), t));
            }
        }

        XmlNode dm = Take(kids, ref i, "DigestMethod", S);
        XmlNode dv = Take(kids, ref i, "DigestValue", S);
        if (i != kids.Count)
        {
            throw new XmlSignatureParseException(S, "unexpected element " + kids[i].QualifiedName);
        }

        return new XmlReference(r, r.GetAttribute("Id"), r.GetAttribute("URI"), r.GetAttribute("Type"), transforms,
            dm.GetAttribute("Algorithm") ?? throw new XmlSignatureParseException(S, "DigestMethod has no Algorithm"), DecodeBase64(dv.TextContent, "ds:DigestValue"));
    }

    private static string[] InclusivePrefixes(XmlNode owner, XmlLimits limits)
    {
        XmlNode? inc = owner.FirstChild(XmlAlgorithms.ExcNs, "InclusiveNamespaces");
        if (inc is null)
        {
            return [];
        }

        string[] parts = (inc.GetAttribute("PrefixList") ?? string.Empty).Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > limits.MaxInclusivePrefixes)
        {
            throw new XmlSignatureParseException("ec:InclusiveNamespaces", "more prefixes than the limit");
        }

        return parts;
    }

    internal static byte[] DecodeBase64(string text, string structure)
    {
        // XML Signature allows white space inside base64 text (§4.0.1 base64Binary).
        char[] buf = new char[text.Length];
        int n = 0;
        foreach (char c in text)
        {
            if (c is ' ' or '\t' or '\r' or '\n')
            {
                continue;
            }

            buf[n++] = c;
        }

        byte[] output = new byte[(n / 4 * 3) + 3];
        if (!Convert.TryFromBase64Chars(buf.AsSpan(0, n), output, out int written))
        {
            throw new XmlSignatureParseException(structure, "not base64");
        }

        return output[..written];
    }
}
