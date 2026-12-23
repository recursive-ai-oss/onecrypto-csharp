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
        return ValueTask.FromResult(Read(container, signatureFile, null));
    }

    internal static IReadOnlyList<SignatureValidationInput> Read(AsicContainer container, AsicEntry signatureFile, HashSet<string>? covered)
    {
        XmlTree tree;
        try
        {
            tree = XmlTree.Parse(signatureFile.Content);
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
        XmlDigestBudget budget = new();
        foreach (XmlSignature signature in XmlSignature.FindAll(tree))
        {
            SignatureValidationInput input = XadesValidationInput.Create(tree, signature.Element, resolver, null, budget, resolver);
            inputs.Add(input);
            if (covered is null || input.References.Count < signature.References.Count)
            {
                continue;
            }

            // A data file counts as covered only when a reference to it resolved and its digest matched; the process still judges the signature as a whole.
            for (int i = 0; i < signature.References.Count; i++)
            {
                string? uri = signature.References[i].Uri;
                SignedDataReference r = input.References[i];
                if (!string.IsNullOrEmpty(uri) && uri[0] != '#' && r.UnresolvedReason is null && r.ComputedDigest.Span.SequenceEqual(r.DeclaredDigest.Span))
                {
                    covered.Add(Uri.UnescapeDataString(uri));
                }
            }
        }

        return inputs;
    }
}
