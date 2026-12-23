using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Wire.Xml;

/// <summary>One entry of a signed <c>ds:Manifest</c>, or a manifest that cannot be read.</summary>
/// <param name="Name">The URI or ID of the part, or of the manifest.</param>
/// <param name="Description">Which manifest and which entry, for reasons shown to the caller.</param>
/// <param name="Hash">The entry's digest algorithm, when known.</param>
/// <param name="DeclaredDigest">The digest the manifest carries.</param>
/// <param name="ComputedDigest">The digest of the part, empty when it was not checked.</param>
/// <param name="UncheckedReason">Why the part was not checked, or null when it was.</param>
internal sealed record XmlManifestEntry(string Name, string Description, HashAlgorithmName? Hash, ReadOnlyMemory<byte> DeclaredDigest, ReadOnlyMemory<byte> ComputedDigest, string? UncheckedReason)
{
    public bool DigestMatches => UncheckedReason is null && CryptographicOperations.FixedTimeEquals(DeclaredDigest.Span, ComputedDigest.Span);
}

/// <summary>
/// Checks the parts listed in the manifests a signature signs. XML Signature 1.1 §5.1 leaves those references to the application; this library is that
/// application, so that a signature is not reported good while a part it lists is changed or was never looked at.
/// </summary>
internal static class XmlManifestProcessor
{
    public const string ResolvedRule = "manifest-resolved";
    public const string DigestRule = "manifest-digest";
    public const string Clause = "XML Signature §5.1";
    private const string ManifestType = XmlAlgorithms.Ds + "Manifest";

    /// <summary>
    /// A signed reference names a manifest when its target is a <c>ds:Manifest</c> or a <c>ds:Object</c> holding one; an entry that names a further manifest
    /// is followed the same way. A signature's entries have their own limit, <see cref="XmlLimits.MaxManifestEntries"/>, and those of all the signatures of a document
    /// another, <see cref="XmlDigestBudget.MaxDocumentManifestEntries"/>.
    /// </summary>
    public static IReadOnlyList<XmlManifestEntry> Process(XmlTree tree, XmlSignature signature, IReadOnlyList<XmlReferenceReport> signedInfo,
        XmlReferenceResolver? resolver, XmlDigestBudget budget)
    {
        List<XmlManifestEntry> entries = [];
        Queue<XmlReferenceReport> signed = new(signedInfo);
        HashSet<XmlNode> targets = new(ReferenceEqualityComparer.Instance);
        HashSet<XmlNode> done = new(ReferenceEqualityComparer.Instance);
        int room = tree.Limits.MaxManifestEntries;
        string past = "past the limit of " + room + " manifest entries per signature (XmlLimits.MaxManifestEntries)";
        while (signed.TryDequeue(out XmlReferenceReport? report))
        {
            // A reference that does not resolve or match has already failed: what it names is not signed.
            if (!report.Resolved || !report.DigestMatches)
            {
                continue;
            }

            string name = report.Reference.Uri ?? string.Empty;
            List<XmlNode> manifests = report.Target is { } target ? Manifests(target) : [];
            if (manifests.Count == 0)
            {
                if (report.Reference.Type == ManifestType && !Add(Unchecked(name, "the reference " + Trim(name), "it has the Manifest type, but there is no ds:Manifest there to check")))
                {
                    break;
                }

                continue;
            }

            if (!targets.Add(report.Target!))
            {
                continue;
            }

            HashSet<XmlNode> excluded = new(report.Excluded, ReferenceEqualityComparer.Instance);

            foreach (XmlNode manifest in manifests)
            {
                if (!done.Add(manifest))
                {
                    continue;
                }

                string label = "manifest " + Trim(manifest.Id ?? name);
                if (report.TransformsApplied.Contains(XmlAlgorithms.Base64) || IsUnder(manifest, excluded))
                {
                    if (!Add(Unchecked(manifest.Id ?? name, label, "the reference's transforms leave the manifest itself out of its digest")))
                    {
                        return entries;
                    }

                    continue;
                }

                List<XmlNode> listed = [.. manifest.ChildElements()];
                if (listed.Count == 0 && !Add(Unchecked(manifest.Id ?? name, label, "it lists no ds:Reference")))
                {
                    return entries;
                }

                for (int i = 0; i < listed.Count; i++)
                {
                    XmlNode element = listed[i];
                    string part = element.GetAttribute("URI") ?? element.GetAttribute("Id") ?? manifest.Id ?? name;
                    string where = label + ", reference " + i + " (" + Trim(part) + ")";
                    if (Full() is { } full)
                    {
                        // The last word on a signature that lists more than the limit: whatever follows was not looked at.
                        entries.Add(Unchecked(part, where, "it and any later entry are " + full));
                        return entries;
                    }

                    XmlReference reference;
                    try
                    {
                        reference = element.Is(XmlAlgorithms.Ds, "Reference")
                            ? XmlSignature.ParseReference(element, tree.Limits)
                            : throw new XmlSignatureParseException("ds:Manifest", "it holds something other than ds:Reference");
                    }
                    catch (XmlSignatureParseException e)
                    {
                        Add(Unchecked(part, where, e.Message));
                        continue;
                    }

                    XmlReferenceReport r = XmlReferenceProcessor.Process(tree, signature, i, reference, resolver, budget);
                    Add(new XmlManifestEntry(part, where, r.Hash, reference.DigestValue, r.Resolved ? r.ComputedDigest : default, r.Resolved ? null : r.UnresolvedReason));
                    // Only what a further manifest needs is kept, not the octets.
                    r.DigestInput = default;
                    signed.Enqueue(r);
                }
            }
        }

        return entries;

        bool Add(XmlManifestEntry entry)
        {
            if (Full() is { } full)
            {
                entries.Add(entry with { ComputedDigest = default, UncheckedReason = "it is " + full });
                return false;
            }

            room--;
            budget.TakeManifestEntry();
            entries.Add(entry);
            return true;
        }

        // Why no further entry may be checked, or null.
        string? Full() => room <= 0 ? past
            : budget.ManifestEntriesLeft <= 0 ? "past the limit of " + XmlDigestBudget.MaxDocumentManifestEntries + " manifest entries for all the signatures of a document"
            : null;
    }

    private static bool IsUnder(XmlNode node, HashSet<XmlNode> subtrees)
    {
        for (XmlNode? n = node; n is not null; n = n.Parent)
        {
            if (subtrees.Contains(n))
            {
                return true;
            }
        }

        return false;
    }

    private static List<XmlNode> Manifests(XmlNode target)
    {
        if (target.Is(XmlAlgorithms.Ds, "Manifest"))
        {
            return [target];
        }

        // A manifest inside a signature nested in the object belongs to that signature.
        return target.Is(XmlAlgorithms.Ds, "Object")
            ? [.. target.Descendants(XmlAlgorithms.Ds, "Manifest").Where(m => !InNestedSignature(m, target))]
            : [];
    }

    private static bool InNestedSignature(XmlNode node, XmlNode top)
    {
        for (XmlNode? n = node.Parent; n is not null && !ReferenceEquals(n, top); n = n.Parent)
        {
            if (n.Is(XmlAlgorithms.Ds, "Signature"))
            {
                return true;
            }
        }

        return false;
    }

    private static XmlManifestEntry Unchecked(string name, string description, string reason) => new(name, description, null, default, default, reason);

    private static string Trim(string s) => s.Length <= 120 ? s : s[..120] + "...";
}
