using System.Linq;
using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>
/// Resolves a detached reference. The verifier never dereferences a URI itself: every URI that is not a same-document reference goes to this callback, which
/// returns the octets the signer signed, or null when it has none (a null <c>byte[]</c> converts to empty octets, not to null). It is also asked for the parts that signed manifests list. The callback is the only place a file, a stream or a URL is ever read.
/// </summary>
/// <param name="uri">The URI attribute of the reference, as written.</param>
public delegate ReadOnlyMemory<byte>? XmlReferenceResolver(string uri);

/// <summary>What verifying one <c>ds:Reference</c> found.</summary>
public sealed class XmlReferenceReport
{
    internal XmlReferenceReport(int index, XmlReference reference)
    {
        Index = index;
        Reference = reference;
    }

    /// <summary>The position of the reference in SignedInfo, from 0.</summary>
    public int Index { get; }

    /// <summary>The reference as written.</summary>
    public XmlReference Reference { get; }

    /// <summary>True when the data object was found and its transforms ran, so that a digest was computed over the original bytes.</summary>
    public bool Resolved { get; internal set; }

    /// <summary>When not <see cref="Resolved"/>, why (an unsupported transform, an ID matching no or several elements, a detached URI with no resolver).</summary>
    public string? UnresolvedReason { get; internal set; }

    /// <summary>True for a reference outside the document (resolved through the caller's callback).</summary>
    public bool IsDetached { get; internal set; }

    /// <summary>
    /// For a same-document reference, the node the digest covers: the document node for <c>""</c> and <c>#xpointer(/)</c>, else the one element the ID names.
    /// Check that the application reads this node, and not a look-alike elsewhere, before trusting the content (signature-wrapping defence).
    /// </summary>
    public XmlNode? Target { get; internal set; }

    /// <summary>The subtrees the transforms removed from the covered node-set (the signature itself under the enveloped transform).</summary>
    public IReadOnlyList<XmlNode> Excluded { get; internal set; } = [];

    /// <summary>The transform algorithms that ran, in order, ending with the canonicalisation applied implicitly when the last transform left a node-set.</summary>
    public IReadOnlyList<string> TransformsApplied { get; internal set; } = [];

    /// <summary>The octets that were hashed (after the transforms).</summary>
    public ReadOnlyMemory<byte> DigestInput { get; internal set; }

    /// <summary>The digest computed over <see cref="DigestInput"/>, empty when not resolved.</summary>
    public ReadOnlyMemory<byte> ComputedDigest { get; internal set; }

    /// <summary>True when <see cref="ComputedDigest"/> equals the digest value in the reference.</summary>
    public bool DigestMatches { get; internal set; }

    /// <summary>The digest algorithm, when this library knows it.</summary>
    public HashAlgorithmName? Hash { get; internal set; }
}

/// <summary>
/// The work one verification of a document may spend on references, shared by every reference of every signature in it, so that it stays bounded however
/// often they name the same data. It is counted in bytes: what each transform writes (or, if more, the nodes it visits), and every detached part read again.
/// The first read of each distinct part is not counted: the caller supplied those octets.
/// </summary>
internal sealed class XmlDigestBudget(long bytes = XmlDigestBudget.DefaultBytes)
{
    public const long DefaultBytes = 1L << 30;

    // Eight signatures at the default per-signature limit: room for several signers of one large package, and it bounds the report a document can cause.
    public const int MaxDocumentManifestEntries = 8 * 4096;
    public const string Reason = "the references of the document ask for more data to be digested than the limit";

    // By content, not by URI: a resolver may give the same part under any number of URIs.
    private readonly HashSet<string> _parts = new(StringComparer.Ordinal);
    private XmlTree? _tree;
    private XmlNode[] _signatures = [];
    private long _remaining = bytes;

    public bool IsSpent => _remaining < 0;

    /// <summary>The manifest entries the signatures of the document may still list.</summary>
    public int ManifestEntriesLeft { get; private set; } = MaxDocumentManifestEntries;

    public void TakeManifestEntry() => ManifestEntriesLeft--;

    public void Charge(long cost) => _remaining -= cost;

    public void ChargePart(ReadOnlySpan<byte> part)
    {
        if (!_parts.Add(Convert.ToHexString(SHA256.HashData(part))))
        {
            Charge(part.Length);
        }
    }

    /// <summary>Every <c>ds:Signature</c> of the document, found once however many references ask.</summary>
    public XmlNode[] Signatures(XmlTree tree)
    {
        if (!ReferenceEquals(tree, _tree))
        {
            _tree = tree;
            _signatures = [.. tree.Document.Descendants(XmlAlgorithms.Ds, "Signature")];
        }

        return _signatures;
    }
}

internal static class XmlReferenceProcessor
{
    public static XmlReferenceReport Process(XmlTree tree, XmlSignature signature, int index, XmlReference reference, XmlReferenceResolver? resolver, XmlDigestBudget? budget = null)
    {
        XmlReferenceReport report = new(index, reference);
        List<string> applied = [];
        try
        {
            if (!XmlAlgorithms.TryDigest(reference.DigestMethod, out HashAlgorithmName hash))
            {
                report.UnresolvedReason = "the digest method " + reference.DigestMethod + " is not supported";
                return report;
            }

            report.Hash = hash;
            if (budget is { IsSpent: true })
            {
                report.UnresolvedReason = XmlDigestBudget.Reason;
                return report;
            }

            XmlNodeSet? set = null;
            byte[]? octets = null;
            string? uri = reference.Uri;
            if (uri is null)
            {
                report.UnresolvedReason = "the reference has no URI attribute";
                return report;
            }

            if (uri.Length == 0)
            {
                // XML Signature §4.4.3.3: the empty URI is the whole document, without comments.
                set = new XmlNodeSet(tree.Document, includesComments: false);
                report.Target = tree.Document;
            }
            else if (uri == "#xpointer(/)")
            {
                set = new XmlNodeSet(tree.Document, includesComments: true);
                report.Target = tree.Document;
            }
            else if (uri[0] == '#')
            {
                bool comments = false;
                string id;
                if (TryXPointerId(uri, out string xid))
                {
                    id = xid;
                    comments = true;
                }
                else if (uri.Length > 1 && uri.IndexOfAny(['(', ')', '%', '/', ' ']) < 0)
                {
                    id = uri[1..];
                }
                else
                {
                    report.UnresolvedReason = "the same-document reference " + Trim(uri) + " is not a bare ID, #xpointer(/) or #xpointer(id('..'))";
                    return report;
                }

                IReadOnlyList<XmlNode> hits = tree.FindById(id);
                if (hits.Count != 1)
                {
                    report.UnresolvedReason = hits.Count == 0 ? "no element has the ID " + Trim(id) : "the ID " + Trim(id) + " names " + hits.Count + " elements";
                    return report;
                }

                set = new XmlNodeSet(hits[0], comments);
                report.Target = hits[0];
            }
            else
            {
                report.IsDetached = true;
                ReadOnlyMemory<byte>? data = resolver?.Invoke(uri);
                if (data is null)
                {
                    report.UnresolvedReason = resolver is null ? "the reference is detached and no resolver was supplied" : "the resolver has no data for " + Trim(uri);
                    return report;
                }

                budget?.ChargePart(data.Value.Span);
                if (budget is { IsSpent: true })
                {
                    report.UnresolvedReason = XmlDigestBudget.Reason;
                    return report;
                }

                octets = data.Value.ToArray();
            }

            if (reference.Transforms.Count > tree.Limits.MaxTransforms)
            {
                report.UnresolvedReason = "more transforms than the limit";
                return report;
            }

            // ECMA-376-2 §10.6: the relationships transform and the canonicalisation after it are one step over the part's octets.
            IReadOnlyList<XmlTransform> transforms = reference.Transforms;
            if (transforms.Any(static t => t.Algorithm == XmlAlgorithms.RelationshipTransform))
            {
                if (!XmlRelationshipsTransform.TryApply(reference, octets, tree.Limits, out byte[] selected, out string refused))
                {
                    report.UnresolvedReason = refused;
                    return report;
                }

                applied.AddRange(transforms.Select(static t => t.Algorithm));
                budget?.Charge(selected.Length);
                octets = selected;
                transforms = [];
            }

            foreach (XmlTransform t in transforms)
            {
                applied.Add(t.Algorithm);
                switch (t.Algorithm)
                {
                    case XmlAlgorithms.Enveloped:
                        if (set is null)
                        {
                            report.UnresolvedReason = "the enveloped-signature transform needs a node-set";
                            return report;
                        }

                        // XML Signature §6.6.4: the signature that contains this reference is removed from the node-set.
                        set = set.Excluding(signature.Element);
                        break;
                    case XmlAlgorithms.XPathFilter2:
                        if (set is null || !TryReadSubtractSignatures(t.Element))
                        {
                            report.UnresolvedReason = "the XPath Filter 2.0 transform is accepted only as a single subtract of every ds:Signature (the form that stands in for the enveloped-signature transform)";
                            return report;
                        }

                        // XML Signature 1.1 §6.6.4 / XPath Filter 2.0 §4: subtracting /descendant::ds:Signature removes every signature element and what is inside it.
                        XmlNode[] others = budget?.Signatures(tree) ?? [.. tree.Document.Descendants(XmlAlgorithms.Ds, "Signature")];
                        // Each excluded element is kept in two collections, whether or not anything is written for it.
                        budget?.Charge(32L * others.Length);
                        set = new XmlNodeSet(set.Root, set.IncludesComments, [.. set.Excluded, .. others]);

                        break;
                    case XmlAlgorithms.Base64:
                        octets = Base64Transform(set, octets, budget);
                        set = null;
                        break;
                    default:
                        if (XmlCanonicalizer.TryFromUri(t.Algorithm, out C14nMethod method))
                        {
                            if (set is null)
                            {
                                // XML Signature §4.3.3.2: octets given to a canonicalisation are parsed as XML first.
                                XmlTree parsed = XmlTree.Parse(octets ?? [], tree.Limits);
                                set = new XmlNodeSet(parsed.Document, includesComments: true);
                            }

                            octets = Canonical(set, method, t.InclusiveNamespaces, budget);
                            set = null;
                        }
                        else
                        {
                            report.UnresolvedReason = "the transform " + Trim(t.Algorithm) + " is not allowed (only enveloped-signature, base64 and the canonicalisations are)";
                            return report;
                        }

                        break;
                }
            }

            if (set is not null)
            {
                // XML Signature §4.3.3.2: a node-set that reaches the digest is canonicalised with Canonical XML 1.0 without comments.
                applied.Add(XmlAlgorithms.C14n10);
                octets = Canonical(set, C14nMethod.Canonical10, null, budget);
                report.Excluded = [.. set.Excluded];
            }
            else
            {
                report.Excluded = [];
            }

            if (budget is { IsSpent: true })
            {
                report.UnresolvedReason = XmlDigestBudget.Reason;
                return report;
            }

            byte[]? digest = XmlAlgorithms.Hash(hash, octets!);
            if (digest is null)
            {
                report.UnresolvedReason = "the digest algorithm is not available on this platform";
                return report;
            }

            report.DigestInput = octets;
            report.ComputedDigest = digest;
            report.DigestMatches = CryptographicOperations.FixedTimeEquals(digest, reference.DigestValue);
            report.Resolved = true;
            return report;
        }
        catch (XmlSignatureParseException e)
        {
            report.UnresolvedReason = e.Message;
            return report;
        }
        catch (FormatException e)
        {
            report.UnresolvedReason = "a base64 transform failed: " + e.Message;
            return report;
        }
        finally
        {
            report.TransformsApplied = applied;
            if (report.Excluded.Count == 0 && (applied.Contains(XmlAlgorithms.Enveloped) || applied.Contains(XmlAlgorithms.XPathFilter2)))
            {
                report.Excluded = [signature.Element];
            }
        }
    }

    /// <summary>
    /// True for exactly one <c>XPath</c> child in the Filter 2.0 namespace with <c>Filter="subtract"</c> whose expression selects every <c>ds:Signature</c>.
    /// Nothing else of XPath is evaluated: an arbitrary expression is a way to hide what was signed.
    /// </summary>
    private static bool TryReadSubtractSignatures(XmlNode transform)
    {
        List<XmlNode> kids = [.. transform.Children.Where(static c => c.Kind == XmlNodeKind.Element)];
        if (kids.Count != 1 || !kids[0].Is(XmlAlgorithms.XPathFilter2, "XPath") || kids[0].GetAttribute("Filter") != "subtract" || kids[0].Children.Any(static c => c.Kind == XmlNodeKind.Element))
        {
            return false;
        }

        string text = string.Concat(kids[0].Children.Where(static c => c.Kind == XmlNodeKind.Text).Select(static c => c.Value)).Trim();
        string name;
        if (text.StartsWith("/descendant::", StringComparison.Ordinal))
        {
            name = text["/descendant::".Length..];
        }
        else if (text.StartsWith("//", StringComparison.Ordinal))
        {
            name = text[2..];
        }
        else
        {
            return false;
        }

        int colon = name.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0 || name[(colon + 1)..] != "Signature")
        {
            return false;
        }

        return kids[0].InScopeNamespaces().TryGetValue(name[..colon], out string? uri) && uri == XmlAlgorithms.Ds;
    }

    // A canonicalisation is paid for also when it stops at its own limit.
    private static byte[] Canonical(XmlNodeSet set, C14nMethod method, IReadOnlyList<string>? inclusiveNamespaces, XmlDigestBudget? budget)
    {
        C14nWriter writer = new(set, method, inclusiveNamespaces);
        try
        {
            writer.Run();
        }
        finally
        {
            budget?.Charge(Math.Max(writer.Output.Length, writer.Visited));
        }

        return new System.Text.UTF8Encoding(false).GetBytes(writer.Output.ToString());
    }

    private static byte[] Base64Transform(XmlNodeSet? set, byte[]? octets, XmlDigestBudget? budget)
    {
        string text;
        if (set is not null)
        {
            System.Text.StringBuilder sb = new();
            long visited = 0;
            Collect(set.Root, set, sb, ref visited);
            budget?.Charge(Math.Max(sb.Length, visited));
            text = sb.ToString();
        }
        else
        {
            text = new System.Text.UTF8Encoding(false, true).GetString(octets ?? []);
        }

        return XmlSignature.DecodeBase64(text, "base64 transform");

        static void Collect(XmlNode n, XmlNodeSet set, System.Text.StringBuilder sb, ref long visited)
        {
            foreach (XmlNode c in n.Children)
            {
                visited++;
                if (c.Kind == XmlNodeKind.Text)
                {
                    sb.Append(c.Value);
                }
                else if (c.Kind == XmlNodeKind.Element && !set.Excluded.Contains(c))
                {
                    Collect(c, set, sb, ref visited);
                }
            }
        }
    }

    // XML Signature §4.4.3.3: #xpointer(id('x')) selects the element with ID x, comments included.
    internal static bool TryXPointerId(string uri, out string id)
    {
        id = string.Empty;
        const string Head = "#xpointer(id(";
        if (!uri.StartsWith(Head, StringComparison.Ordinal) || !uri.EndsWith("))", StringComparison.Ordinal) || uri.Length < Head.Length + 4)
        {
            return false;
        }

        string inner = uri[Head.Length..^2];
        if (inner.Length < 2 || inner[0] != inner[^1] || inner[0] is not ('\'' or '"') || inner[1..^1].Contains(inner[0], StringComparison.Ordinal))
        {
            return false;
        }

        id = inner[1..^1];
        return true;
    }

    private static string Trim(string s) => s.Length <= 60 ? s : s[..60] + "...";
}
