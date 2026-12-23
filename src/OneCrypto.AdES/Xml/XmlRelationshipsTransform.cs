using System.Text;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>
/// The relationships transform of the Open Packaging Conventions (ECMA-376-2 §10.6) and the canonicalisation that follows it (§10.5.8.2), for verifying.
/// It takes a Relationships part and writes the canonical form of the relationships the signature selects. Whatever it does not recognise, in the transform
/// or in the part, leaves the reference unresolved: a digest is never computed over a reading of the part that might differ from the signer's.
/// </summary>
internal static class XmlRelationshipsTransform
{
    private const string Relationships = "http://schemas.openxmlformats.org/package/2006/relationships";
    private const string DigitalSignature = "http://schemas.openxmlformats.org/package/2006/digital-signature";

    private sealed record Relationship(string Id, string Target, string TargetMode, string Type);

    public static bool TryApply(XmlReference reference, byte[]? part, XmlLimits limits, out byte[] octets, out string reason)
    {
        octets = [];
        IReadOnlyList<XmlTransform> transforms = reference.Transforms;
        if (reference.Element.Parent?.Is(XmlAlgorithms.Ds, "Manifest") != true)
        {
            reason = "the relationships transform is only allowed in a manifest (ECMA-376-2 §10.5.8.2)";
            return false;
        }

        // Canonical XML 1.0 is the only canonicalisation a package may name, and with comments or without gives the same octets once step 3 removed them.
        if (transforms.Count != 2 || transforms[0].Algorithm != XmlAlgorithms.RelationshipTransform
            || transforms[1].Algorithm is not (XmlAlgorithms.C14n10 or XmlAlgorithms.C14n10Comments) || !IsBare(transforms[1].Element))
        {
            reason = "the relationships transform must be the first of two transforms, followed by Canonical XML 1.0 (ECMA-376-2 §10.5.8.2)";
            return false;
        }

        if (part is null)
        {
            reason = "the relationships transform needs the octets of a Relationships part";
            return false;
        }

        HashSet<string> ids = new(StringComparer.Ordinal);
        HashSet<string> types = new(StringComparer.Ordinal);
        if (!TryReadSelection(transforms[0].Element, ids, types))
        {
            reason = "the relationships transform holds something other than RelationshipReference SourceId and RelationshipsGroupReference SourceType elements";
            return false;
        }

        XmlTree tree = XmlTree.Parse(part, limits);
        if (!TryReadRelationships(tree, out List<Relationship> all))
        {
            reason = "the part is not a Relationships part that holds only what ECMA-376-2 §6.5.3 defines";
            return false;
        }

        // §10.6 step 2: by Id, case-sensitive; an Id or a Type selects, ASCII case-insensitively. Step 3: no text, and TargetMode always written.
        StringBuilder output = new("<Relationships xmlns=\"" + Relationships + "\">");
        foreach (Relationship r in all.Where(r => ids.Contains(Fold(r.Id)) || types.Contains(Fold(r.Type))).OrderBy(static r => r.Id, StringComparer.Ordinal))
        {
            output.Append("<Relationship");
            Append(output, "Id", r.Id);
            Append(output, "Target", r.Target);
            Append(output, "TargetMode", r.TargetMode);
            Append(output, "Type", r.Type);
            output.Append("></Relationship>");
            if (output.Length > C14nWriter.MaxOutputLength)
            {
                throw new XmlSignatureParseException("Relationships", "the canonical form is larger than the limit");
            }
        }

        output.Append("</Relationships>");
        octets = Encoding.UTF8.GetBytes(output.ToString());
        reason = string.Empty;
        return true;
    }

    private static void Append(StringBuilder output, string name, string value)
    {
        output.Append(' ').Append(name).Append("=\"");
        C14nWriter.AppendAttributeValue(output, value);
        output.Append('"');
    }

    // Only the Algorithm attribute, and no content but white space and comments.
    private static bool IsBare(XmlNode transform) => OnlyAttribute(transform, "Algorithm") is not null && transform.Children.All(IsIgnorable);

    private static bool TryReadSelection(XmlNode transform, HashSet<string> ids, HashSet<string> types)
    {
        if (OnlyAttribute(transform, "Algorithm") is null)
        {
            return false;
        }

        foreach (XmlNode child in transform.Children)
        {
            if (IsIgnorable(child))
            {
                continue;
            }

            (HashSet<string> set, string attribute) = child.Is(DigitalSignature, "RelationshipReference") ? (ids, "SourceId")
                : child.Is(DigitalSignature, "RelationshipsGroupReference") ? (types, "SourceType")
                : (ids, string.Empty);
            if (attribute.Length == 0 || OnlyAttribute(child, attribute) is not { } value || !child.Children.All(IsIgnorable))
            {
                return false;
            }

            set.Add(Fold(value));
        }

        // §10.5.8.2: the transform contains one or more of the two.
        return ids.Count + types.Count > 0;
    }

    private static bool TryReadRelationships(XmlTree tree, out List<Relationship> relationships)
    {
        relationships = [];
        XmlNode root = tree.Root;
        if (!tree.Document.Children.All(c => ReferenceEquals(c, root) || IsIgnorable(c)) || !root.Is(Relationships, "Relationships") || root.Attributes.Count != 0)
        {
            return false;
        }

        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (XmlNode child in root.Children)
        {
            if (IsIgnorable(child))
            {
                continue;
            }

            if (!child.Is(Relationships, "Relationship") || !child.Children.All(static c => c.Kind is XmlNodeKind.Text or XmlNodeKind.Comment))
            {
                return false;
            }

            string? id = null, target = null, mode = null, type = null;
            foreach (XmlAttr a in child.Attributes)
            {
                switch (a.NamespaceUri.Length == 0 ? a.LocalName : string.Empty)
                {
                    case "Id":
                        id = a.Value;
                        break;
                    case "Target":
                        target = a.Value;
                        break;
                    case "TargetMode":
                        mode = a.Value;
                        break;
                    case "Type":
                        type = a.Value;
                        break;
                    default:
                        return false;
                }
            }

            if (id is null || target is null || type is null || mode is not (null or "Internal" or "External") || !seen.Add(id))
            {
                return false;
            }

            relationships.Add(new Relationship(id, target, mode ?? "Internal", type));
        }

        return true;
    }

    private static string? OnlyAttribute(XmlNode element, string name) =>
        element.Attributes is [{ NamespaceUri.Length: 0 } a] && a.LocalName == name ? a.Value : null;

    private static bool IsIgnorable(XmlNode node) =>
        node.Kind == XmlNodeKind.Comment || (node.Kind == XmlNodeKind.Text && node.Value.AsSpan().IndexOfAnyExcept(" \t\r\n") < 0);

    private static string Fold(string s) => string.Create(s.Length, s, static (chars, source) =>
    {
        for (int i = 0; i < chars.Length; i++)
        {
            chars[i] = char.IsAsciiLetterUpper(source[i]) ? (char)(source[i] | 0x20) : source[i];
        }
    });
}
