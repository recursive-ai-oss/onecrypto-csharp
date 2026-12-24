using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Reads the XAdES signatures of an ASiC container (EN 319 162-1 §6.2.2, §6.3.2): each <c>META-INF/signatures*.xml</c> file holds one or more
/// <c>ds:Signature</c> elements, and their references name the container's own entries, which is where the signed octets come from. Nothing outside the
/// container is read.
/// </summary>
public static class AsicXades
{
    /// <summary>Turns the signatures of one signature file into validation inputs, in document order. Use it as <see cref="AsicVerifyOptions.XadesReader"/> (it is also the default).</summary>
    /// <param name="container">The container; its entries resolve the signatures' references.</param>
    /// <param name="signatureFile">The <c>META-INF/signatures*.xml</c> entry.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>One view per signature. A file that is not acceptable XML (a DTD, a limit broken) gives one view with a fatal format finding, never an exception.</returns>
    public static ValueTask<IReadOnlyList<SignatureValidationInput>> ReadAsync(AsicContainer container, AsicEntry signatureFile, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(signatureFile);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Read(container, signatureFile, null, null));
    }

    // With `covered` and `coverage`: the data files the signatures of the file cover, and what each signature covers, in the order of the views.
    internal static IReadOnlyList<SignatureValidationInput> Read(AsicContainer container, AsicEntry signatureFile, HashSet<string>? covered, List<AsicXadesCoverage>? coverage)
    {
        XmlTree tree;
        IReadOnlyList<XmlSignature> signatures;
        try
        {
            tree = XmlTree.Parse(signatureFile.Content);
            signatures = XmlSignature.FindAll(tree);
        }
        catch (XmlSignatureParseException e)
        {
            return
            [
                new SignatureValidationInput
                {
                    Format = SignatureFormat.XAdES,
                    Id = signatureFile.Name,
                    References = [],
                    Signature = new SignatureCrypto { SignedBytes = default, Algorithm = AlgorithmIdentifier.Create(KnownOids.Sha256), Value = default },
                    FormatFindings = [new FormatFinding("structure", signatureFile.Name + " is not acceptable XML: " + e.Message, "ETSI EN 319 162-1 §6.2.2")],
                },
            ];
        }

        // A reference is a relative URI naming a container entry (EN 319 162-1 §6.2.2 point 4); the percent-encoding is undone to find the entry, and nothing else is resolved.
        // A file the container does not hold is null, so the signed data is not found (EN 319 102-1 §5.2.7.4): never the empty octets of a file that is there and empty.
        XmlReferenceResolver resolver = uri =>
        {
            string name;
            try
            {
                name = Uri.UnescapeDataString(uri);
            }
            catch (UriFormatException)
            {
                return null;
            }

            return container.Find(name) is { IsDirectory: false } entry ? entry.Content : (ReadOnlyMemory<byte>?)null;
        };

        var inputs = new List<SignatureValidationInput>();
        var dataFiles = new HashSet<string>(container.DataFiles.Select(static e => e.Name), StringComparer.Ordinal);
        XmlDigestBudget budget = new();
        foreach (XmlSignature signature in signatures)
        {
            SignatureValidationInput input = XadesValidationInput.Create(tree, signature.Element, resolver, null, budget, resolver);
            inputs.Add(input);
            if (coverage is null)
            {
                continue;
            }

            // A signature that could not be read has a fatal finding of its own.
            if (input.References.Count < signature.References.Count || input.FormatFindings.Any(static f => f.Fatal))
            {
                coverage.Add(new AsicXadesCoverage(AsicCoverage.Rejected));
                continue;
            }

            // A data file counts as covered only when a reference to it resolved and its digest matched; the process still judges the signature as a whole.
            bool files = false;
            bool namesOther = false;
            bool transformed = false;
            for (int i = 0; i < signature.References.Count; i++)
            {
                string? uri = signature.References[i].Uri;
                if (string.IsNullOrEmpty(uri) || uri[0] == '#')
                {
                    continue;
                }

                string name = Uri.UnescapeDataString(uri);
                if (Matches(input.References[i]) && dataFiles.Contains(name))
                {
                    if (SignsTheFile(signature.References[i], name))
                    {
                        files = true;
                        covered?.Add(name);
                    }
                    else
                    {
                        transformed = true;
                    }
                }
                else if (!Matches(input.References[i]) && name != "mimetype" && !name.StartsWith("META-INF/", StringComparison.Ordinal))
                {
                    // A file that is changed or not there: the process does not pass the signature.
                    namesOther = true;
                }
            }

            coverage.Add(new AsicXadesCoverage(files ? AsicCoverage.Files
                : transformed ? AsicCoverage.Transformed
                : input.References.Any(static r => r.Kind == SignedDataReferenceKind.Manifest) ? AsicCoverage.Unknown
                : namesOther ? AsicCoverage.Rejected
                : AsicCoverage.None));
        }

        if (coverage is not null)
        {
            Countersignatures(tree, signatures, inputs, coverage);
        }

        return inputs;
    }

    // EN 319 132-1 §5.2.7: a countersignature signs the ds:SignatureValue of another signature, not the files. That is enough only when the one it signs covers some.
    private static void Countersignatures(XmlTree tree, IReadOnlyList<XmlSignature> signatures, List<SignatureValidationInput> inputs, List<AsicXadesCoverage> coverage)
    {
        AsicCoverage[] own = [.. coverage.Select(static c => c.State)];
        var byValue = new Dictionary<XmlNode, AsicCoverage>(ReferenceEqualityComparer.Instance);
        for (int k = 0; k < signatures.Count; k++)
        {
            byValue[signatures[k].SignatureValueElement] = own[k];
        }

        for (int k = 0; k < signatures.Count; k++)
        {
            if (own[k] != AsicCoverage.None)
            {
                continue;
            }

            for (int i = 0; i < signatures[k].References.Count; i++)
            {
                string? uri = signatures[k].References[i].Uri;
                if (uri is not ['#', ..] || !Matches(inputs[k].References[i]))
                {
                    continue;
                }

                string id = XmlReferenceProcessor.TryXPointerId(uri, out string pointed) ? pointed : uri[1..];
                if (tree.FindById(id) is [{ } target] && byValue.TryGetValue(target, out AsicCoverage countersigned) && countersigned != AsicCoverage.None)
                {
                    coverage[k] = new AsicXadesCoverage(countersigned == AsicCoverage.Files ? AsicCoverage.Countersignature : AsicCoverage.Unknown);
                    break;
                }
            }
        }
    }

    // XML Signature §4.4.3.4: what is digested is the result of the transforms. Canonicalisation keeps what an XML document says; after any other transform,
    // or for a file that is not XML by its name, what was signed is not the stored file.
    private static bool SignsTheFile(XmlReference reference, string name) => reference.Transforms.Count == 0
        || (MediaTypes.IsXml(name) && reference.Transforms.All(static t => XmlCanonicalizer.TryFromUri(t.Algorithm, out _)));

    private static bool Matches(SignedDataReference r) => r.UnresolvedReason is null && r.ComputedDigest.Span.SequenceEqual(r.DeclaredDigest.Span);
}

/// <summary>What one signature of an ASiC container covers.</summary>
internal enum AsicCoverage
{
    /// <summary>At least one data file.</summary>
    Files,

    /// <summary>No data file, but it countersigns a signature that covers one.</summary>
    Countersignature,

    /// <summary>A data file is referenced only through transforms that leave the stored octets unsigned.</summary>
    Transformed,

    /// <summary>It cannot be told.</summary>
    Unknown,

    /// <summary>The signature does not pass as it is (unreadable, or a named file is changed or missing), so nothing is added.</summary>
    Rejected,

    /// <summary>Certainly no data file.</summary>
    None,
}

internal readonly record struct AsicXadesCoverage(AsicCoverage State);
