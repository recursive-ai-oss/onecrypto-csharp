using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>A transform to write into a reference: an algorithm identifier and, for exclusive canonicalisation, the InclusiveNamespaces prefixes.</summary>
/// <param name="Algorithm">The transform identifier.</param>
/// <param name="InclusiveNamespaces">The PrefixList prefixes (<c>#default</c> for the default namespace), or empty.</param>
public sealed record XmlTransformSpec(string Algorithm, IReadOnlyList<string> InclusiveNamespaces)
{
    /// <summary>The enveloped-signature transform.</summary>
    public static XmlTransformSpec EnvelopedSignature { get; } = new(XmlAlgorithms.Enveloped, []);

    /// <summary>A canonicalisation transform.</summary>
    public static XmlTransformSpec Canonicalization(C14nMethod method, IReadOnlyList<string>? inclusiveNamespaces = null) => new(XmlCanonicalizer.Uri(method), inclusiveNamespaces ?? []);
}

/// <summary>A reference to write into SignedInfo.</summary>
public sealed class XmlReferenceSpec
{
    /// <summary>The URI attribute: <c>""</c> for the whole document, <c>#id</c> for an element, anything else for a detached object.</summary>
    public required string Uri { get; init; }

    /// <summary>The Id attribute, if wanted.</summary>
    public string? Id { get; init; }

    /// <summary>The Type attribute, if wanted.</summary>
    public string? Type { get; init; }

    /// <summary>The transforms in order. Default none (the node-set is then canonicalised with Canonical XML 1.0).</summary>
    public IReadOnlyList<XmlTransformSpec> Transforms { get; init; } = [];

    /// <summary>The digest algorithm. Default SHA-256.</summary>
    public HashAlgorithmName Digest { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>For a detached reference, the octets the signature covers.</summary>
    public ReadOnlyMemory<byte> DetachedData { get; init; }
}

/// <summary>What to sign and where to put the signature.</summary>
public sealed class XmlSignRequest
{
    /// <summary>
    /// The document the signature goes into (an enveloped signature), or null to make a new document whose root is the signature (enveloping and
    /// detached signatures). The tree is not changed.
    /// </summary>
    public XmlTree? Document { get; init; }

    /// <summary>For an enveloped signature, the element the signature is appended to. Default: the root element.</summary>
    public XmlNode? Parent { get; init; }

    /// <summary>The references to sign.</summary>
    public required IReadOnlyList<XmlReferenceSpec> References { get; init; }

    /// <summary>
    /// Complete <c>ds:Object</c> elements as XML text, written after KeyInfo. The text is parsed inside the signature, where the <c>ds</c> prefix is declared;
    /// it may declare its own prefixes. An enveloping signature references its data here, and XAdES puts its qualifying properties here.
    /// </summary>
    public IReadOnlyList<string> Objects { get; init; } = [];

    /// <summary>The canonicalisation method for SignedInfo. Default Exclusive XML Canonicalization.</summary>
    public C14nMethod SignedInfoMethod { get; init; } = C14nMethod.Exclusive;

    /// <summary>The signing certificate and any chain to put into KeyInfo as X509Data, signing certificate first.</summary>
    public IReadOnlyList<Certificate> KeyInfoCertificates { get; init; } = [];

    /// <summary>The Id of the signature element. Default a fresh random one.</summary>
    public string? SignatureId { get; init; }

    /// <summary>The scheme. Default: chosen from the key (RSA PKCS#1 v1.5, RSA-PSS, ECDSA over the curve's usual hash, Ed25519, Ed448) with SHA-256 for RSA.</summary>
    public SignatureSpec? Spec { get; init; }
}

/// <summary>
/// A signature prepared but not finished: the document with every digest in place and the signature value still empty, and the SignedInfo octets to sign. It
/// serialises, so the signing step can run elsewhere or later.
/// </summary>
public sealed class XmlPreparedSignature
{
    private const int Version = 1;
    private readonly byte[] _document;

    internal XmlPreparedSignature(byte[] document, string signatureId, PreparedSignature signature)
    {
        _document = document;
        SignatureId = signatureId;
        Signature = signature;
    }

    /// <summary>The Id of the signature element in the document.</summary>
    public string SignatureId { get; }

    /// <summary>The signing step: sign <see cref="PreparedSignature.ToSign"/> anywhere, then <see cref="Complete"/>.</summary>
    public PreparedSignature Signature { get; }

    /// <summary>The document as it stands, with an empty SignatureValue.</summary>
    public ReadOnlyMemory<byte> Document => _document;

    /// <summary>Puts a signature value into the document. The value must verify against the prepared SignedInfo and the recorded key.</summary>
    /// <param name="signature">The signature, in the form the scheme defines (raw r||s for ECDSA).</param>
    /// <returns>The signed document.</returns>
    /// <exception cref="InvalidSignatureException">The signature does not verify.</exception>
    public byte[] Complete(ReadOnlySpan<byte> signature)
    {
        byte[] value = Signature.Complete(signature);
        XmlTree tree = XmlTree.Parse(_document);
        XmlNode sigEl = XmlSigner.FindSignature(tree, SignatureId);
        XmlSignature parsed = XmlSignature.Parse(sigEl, tree.Limits);
        if (!XmlCanonicalizer.TryFromUri(parsed.CanonicalizationMethod, out C14nMethod m)
            || !XmlCanonicalizer.Canonicalize(new XmlNodeSet(parsed.SignedInfo, includesComments: true), m, parsed.CanonicalizationPrefixes).AsSpan().SequenceEqual(Signature.Data.Span))
        {
            throw new FormatException("The prepared document no longer canonicalises to the SignedInfo that was prepared for signing.");
        }

        parsed.SignatureValueElement.SetText(Convert.ToBase64String(value));
        return tree.Serialize();
    }

    /// <summary>The serialised state: <c>SEQUENCE { version, purpose, signatureId UTF8String, document OCTET STRING, prepared OCTET STRING }</c>.</summary>
    public byte[] Encode() => DerWriter.Sequence(DerWriter.SignedInteger(Version), DerWriter.Utf8String("xml-signature"), DerWriter.Utf8String(SignatureId), DerWriter.OctetString(_document), DerWriter.OctetString(Signature.Encode()));

    /// <summary>Reads a serialised state.</summary>
    /// <exception cref="FormatException">The octets are not a state this version reads.</exception>
    public static XmlPreparedSignature Decode(ReadOnlySpan<byte> encoded)
    {
        try
        {
            Asn1Reader r = new(encoded, Asn1Rules.Der);
            Asn1Reader s = r.ReadSequence();
            r.ThrowIfNotEmpty();
            if (s.ReadInt32() != Version || s.ReadCharacterString(12) != "xml-signature")
            {
                throw new FormatException("Not an XML signature state of this version.");
            }

            string id = s.ReadCharacterString(12);
            byte[] doc = s.ReadOctetStringBytes();
            byte[] prepared = s.ReadOctetStringBytes();
            s.ThrowIfNotEmpty();
            return new XmlPreparedSignature(doc, id, PreparedSignature.Decode(prepared));
        }
        catch (Asn1ParseException e)
        {
            throw new FormatException("The prepared XML signature is damaged: " + e.Message, e);
        }
    }
}

/// <summary>Creates XML signatures (XML Signature §3.1) with keys behind <see cref="ISigningKey"/>, in one step or two.</summary>
public static class XmlSigner
{
    /// <summary>The signature scheme this library uses for a key when the request names none.</summary>
    /// <exception cref="NotSupportedException">No XML Signature identifier exists for the key's algorithm (for example ML-DSA).</exception>
    public static SignatureSpec DefaultSpec(PublicKeyInfo key)
    {
        ArgumentNullException.ThrowIfNull(key);
        SignatureSpec spec = SignatureSpec.DefaultFor(key);
        if (spec.Kind == SignatureKind.Ecdsa)
        {
            spec = SignatureSpec.Ecdsa(spec.Hash, EcdsaSignatureFormat.Rfc4754);
        }

        return XmlAlgorithms.SignatureUri(spec) is null
            ? throw new NotSupportedException("No XML Signature algorithm identifier is registered for " + key.Algorithm.Name + " keys.")
            : spec;
    }

    /// <summary>Phase one: builds the signature, computes every digest over the original document and returns the SignedInfo to be signed.</summary>
    /// <param name="request">What to sign.</param>
    /// <param name="signerKey">The public key of the key that will sign.</param>
    /// <param name="policy">The policy that decides whether this signature may be made, or null for <see cref="CryptoPolicy.Standard"/>.</param>
    /// <param name="at">The signing time the policy judges at.</param>
    /// <exception cref="PolicyViolationException">The policy refuses an algorithm.</exception>
    /// <exception cref="NotSupportedException">The scheme has no XML Signature identifier.</exception>
    /// <exception cref="ArgumentException">A reference cannot be resolved or digested.</exception>
    public static XmlPreparedSignature Prepare(XmlSignRequest request, PublicKeyInfo signerKey, CryptoPolicy? policy, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(signerKey);
        policy ??= CryptoPolicy.Standard;
        SignatureSpec spec = request.Spec ?? DefaultSpec(signerKey);
        if (spec.Kind == SignatureKind.Ecdsa && spec.Format != EcdsaSignatureFormat.Rfc4754)
        {
            spec = SignatureSpec.Ecdsa(spec.Hash, EcdsaSignatureFormat.Rfc4754);
        }

        string sigUri = XmlAlgorithms.SignatureUri(spec) ?? throw new NotSupportedException("No XML Signature algorithm identifier is registered for " + spec + ".");
        string sigId = request.SignatureId ?? "xmldsig-" + RandomNumberGenerator.GetHexString(16, lowercase: true);
        string fragment = BuildFragment(request, sigUri, sigId);

        XmlTree frag = XmlTree.Parse(Encoding.UTF8.GetBytes(fragment), request.Document?.Limits);
        XmlTree tree;
        if (request.Document is null)
        {
            tree = frag;
        }
        else
        {
            // The caller's tree stays as it was: the signature is grafted into a parse of its serialisation.
            tree = XmlTree.Parse(request.Document.Source, request.Document.Limits);
            XmlNode parent = request.Parent is null ? tree.Root : LocateSame(request.Document, tree, request.Parent);
            parent.Add(frag.Root);
            tree = tree.Reparse();
        }

        XmlNode sigEl = FindSignature(tree, sigId);
        XmlSignature parsed = XmlSignature.Parse(sigEl, tree.Limits);
        Dictionary<string, ReadOnlyMemory<byte>> detached = [];
        foreach (XmlReferenceSpec r in request.References)
        {
            if (!r.Uri.StartsWith('#') && r.Uri.Length > 0)
            {
                detached[r.Uri] = r.DetachedData;
            }
        }

        for (int i = 0; i < parsed.References.Count; i++)
        {
            XmlReferenceReport rr = XmlReferenceProcessor.Process(tree, parsed, i, parsed.References[i], u => detached.TryGetValue(u, out ReadOnlyMemory<byte> d) ? d : null);
            if (!rr.Resolved)
            {
                throw new ArgumentException("Reference " + i + " cannot be signed: " + rr.UnresolvedReason, nameof(request));
            }

            // A reference whose node contains the signature must remove it (enveloped-signature transform); otherwise the digest would cover the
            // signature value that is only filled in later, and the finished signature could never verify.
            if (rr.Target is { } target && parsed.Element.IsSelfOrDescendantOf(target) && !rr.Excluded.Contains(parsed.Element))
            {
                throw new ArgumentException("Reference " + i + " covers the signature itself; add the enveloped-signature transform.", nameof(request));
            }

            PolicyDecision dec = policy.CheckHash(rr.Hash!.Value, CryptoUse.SignatureHash, at);
            if (dec.Verdict == PolicyVerdict.Rejected)
            {
                throw new PolicyViolationException(new PolicyReport([dec]));
            }

            parsed.References[i].Element.FirstChild(XmlAlgorithms.Ds, "DigestValue")!.SetText(Convert.ToBase64String(rr.ComputedDigest.Span));
        }

        XmlSignature ready = XmlSignature.Parse(sigEl, tree.Limits);
        _ = XmlCanonicalizer.TryFromUri(ready.CanonicalizationMethod, out C14nMethod method);
        byte[] signedInfo = XmlCanonicalizer.Canonicalize(new XmlNodeSet(ready.SignedInfo, includesComments: true), method, ready.CanonicalizationPrefixes);
        PreparedSignature prepared = PreparedSignature.Prepare(signerKey, spec, signedInfo, policy, at, "xml-signature");
        return new XmlPreparedSignature(tree.Serialize(), sigId, prepared);
    }

    /// <summary>Signs in one step with a key behind <see cref="ISigningKey"/>.</summary>
    /// <returns>The signed document.</returns>
    public static byte[] Sign(XmlSignRequest request, ISigningKey key, CryptoPolicy? policy, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(key);
        XmlPreparedSignature p = Prepare(WithSpec(request, key), key.PublicKey, policy, at);
        return p.Complete(p.Signature.SignWith(key));
    }

    /// <summary>Signs in one step, asynchronously, for keys that sign remotely.</summary>
    public static async ValueTask<byte[]> SignAsync(XmlSignRequest request, ISigningKey key, CryptoPolicy? policy, DateTimeOffset at, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        XmlPreparedSignature p = Prepare(WithSpec(request, key), key.PublicKey, policy, at);
        byte[] sig = await p.Signature.SignWithAsync(key, cancellationToken).ConfigureAwait(false);
        return p.Complete(sig);
    }

    private static XmlSignRequest WithSpec(XmlSignRequest request, ISigningKey key)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Spec is not null)
        {
            return request;
        }

        SignatureSpec spec = key.Supports(DefaultSpec(key.PublicKey)) ? DefaultSpec(key.PublicKey) : key.DefaultSpec;
        return new XmlSignRequest
        {
            Document = request.Document,
            Parent = request.Parent,
            References = request.References,
            Objects = request.Objects,
            SignedInfoMethod = request.SignedInfoMethod,
            KeyInfoCertificates = request.KeyInfoCertificates,
            SignatureId = request.SignatureId,
            Spec = spec,
        };
    }

    internal static XmlNode FindSignature(XmlTree tree, string id)
    {
        IReadOnlyList<XmlNode> hits = tree.FindById(id);
        return hits.Count == 1 && hits[0].Is(XmlAlgorithms.Ds, "Signature") ? hits[0] : throw new FormatException("The signature element " + id + " is not in the document exactly once.");
    }

    // The same position in the copy of the tree: the caller's parent node is found again by its path of child indexes.
    private static XmlNode LocateSame(XmlTree original, XmlTree copy, XmlNode node)
    {
        List<int> path = [];
        for (XmlNode n = node; n.Parent is not null; n = n.Parent)
        {
            path.Add(n.Parent.Children.ToList().IndexOf(n));
        }

        if (!node.IsSelfOrDescendantOf(original.Document))
        {
            throw new ArgumentException("The parent is not a node of the document.");
        }

        XmlNode cur = copy.Document;
        for (int i = path.Count - 1; i >= 0; i--)
        {
            cur = cur.Children[path[i]];
        }

        return cur;
    }

    private static string BuildFragment(XmlSignRequest request, string sigUri, string sigId)
    {
        StringBuilder sb = new();
        sb.Append("<ds:Signature xmlns:ds=\"").Append(XmlAlgorithms.Ds).Append("\" Id=\"").Append(Esc(sigId)).Append("\"><ds:SignedInfo>");
        sb.Append("<ds:CanonicalizationMethod Algorithm=\"").Append(XmlCanonicalizer.Uri(request.SignedInfoMethod)).Append("\"/>");
        sb.Append("<ds:SignatureMethod Algorithm=\"").Append(sigUri).Append("\"/>");
        foreach (XmlReferenceSpec r in request.References)
        {
            string digest = XmlAlgorithms.DigestUri(r.Digest) ?? throw new NotSupportedException("No XML Signature digest identifier is registered for " + r.Digest.Name + ".");
            sb.Append("<ds:Reference");
            if (r.Id is not null)
            {
                sb.Append(" Id=\"").Append(Esc(r.Id)).Append('"');
            }

            sb.Append(" URI=\"").Append(Esc(r.Uri)).Append('"');
            if (r.Type is not null)
            {
                sb.Append(" Type=\"").Append(Esc(r.Type)).Append('"');
            }

            sb.Append('>');
            if (r.Transforms.Count > 0)
            {
                sb.Append("<ds:Transforms>");
                foreach (XmlTransformSpec t in r.Transforms)
                {
                    sb.Append("<ds:Transform Algorithm=\"").Append(Esc(t.Algorithm)).Append('"');
                    if (t.InclusiveNamespaces.Count > 0)
                    {
                        sb.Append("><ec:InclusiveNamespaces xmlns:ec=\"").Append(XmlAlgorithms.ExcNs).Append("\" PrefixList=\"").Append(Esc(string.Join(' ', t.InclusiveNamespaces))).Append("\"/></ds:Transform>");
                    }
                    else
                    {
                        sb.Append("/>");
                    }
                }

                sb.Append("</ds:Transforms>");
            }

            sb.Append("<ds:DigestMethod Algorithm=\"").Append(digest).Append("\"/><ds:DigestValue></ds:DigestValue></ds:Reference>");
        }

        sb.Append("</ds:SignedInfo><ds:SignatureValue Id=\"").Append(Esc(sigId)).Append("-value\"></ds:SignatureValue>");
        if (request.KeyInfoCertificates.Count > 0)
        {
            sb.Append("<ds:KeyInfo><ds:X509Data>");
            foreach (Certificate c in request.KeyInfoCertificates)
            {
                sb.Append("<ds:X509Certificate>").Append(Convert.ToBase64String(c.Encoded.Span)).Append("</ds:X509Certificate>");
            }

            sb.Append("</ds:X509Data></ds:KeyInfo>");
        }

        foreach (string o in request.Objects)
        {
            sb.Append(o);
        }

        sb.Append("</ds:Signature>");
        return sb.ToString();
    }

    internal static string Esc(string s)
    {
        StringBuilder sb = new(s.Length);
        foreach (char c in s)
        {
            sb.Append(c switch { '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", _ => c.ToString() });
        }

        return sb.ToString();
    }
}
