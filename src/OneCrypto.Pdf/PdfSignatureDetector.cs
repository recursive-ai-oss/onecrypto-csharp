using System.Linq;
using OnePdf;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Pdf;

/// <summary>
/// Inventories the signatures of a PDF file: for each signature or document time-stamp, the signing algorithm and hash, the signer's certificate chain as the
/// signature embeds it, the time-stamp, and the PAdES baseline level the bridge assigns. Encrypted PDFs and files OnePDF cannot open are reported as issues.
/// Add it to <see cref="ScanOptions.Detectors"/>.
/// </summary>
public sealed class PdfSignatureDetector : IAssetDetector
{
    /// <inheritdoc/>
    public string Name => "pdf-signatures";

    /// <inheritdoc/>
    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        if (!item.Head.Span.StartsWith("%PDF-"u8))
        {
            return DetectResult.NotMine;
        }

        if (!item.TryRead(context.Options.MaxReadBytes, out byte[] data))
        {
            context.Issue(item.Location, ScanIssueKind.LimitExceeded, $"The PDF is larger than the {context.Options.MaxReadBytes}-byte read limit.");
            return DetectResult.Handled;
        }

        try
        {
            using PdfDocument doc = PdfDocument.Open(data);
            IReadOnlyList<PdfSignature> signatures = doc.GetSignatures();
            if (signatures.Count == 0)
            {
                return DetectResult.Handled;
            }

            PadesReport report = PadesVerifier.Verify(doc, new PadesVerifyOptions { ReferenceTime = context.ReferenceTime, AnalyzeModifications = false }, context.CancellationToken);
            int i = 0;
            foreach (PdfSignature sig in signatures)
            {
                ScanLocation at = item.Location.Child("signature[" + (sig.FieldName ?? i.ToString(System.Globalization.CultureInfo.InvariantCulture)) + "]");
                i++;
                PadesSignatureReport? r = report.Signatures.FirstOrDefault(x => x.FieldName == sig.FieldName);
                if (sig.Contents.IsEmpty)
                {
                    context.Issue(at, ScanIssueKind.Malformed, "A signature field with no /Contents.");
                    continue;
                }

                int first = context.Assets.Count;
                CmsInventory.Inspect(context, sig.Contents, at, "pdf-signature", UseContext.Signing);
                for (int k = first; k < context.Assets.Count; k++)
                {
                    CryptoAsset a = context.Assets[k];
                    if (a.Kind is AssetKind.Signature or AssetKind.Timestamp && r is not null)
                    {
                        // EN 319 142-1 §6: the highest PAdES baseline level the signature reaches.
                        a.With("padesLevel", r.Level.ToString()).With("pdfSignatureKind", r.Kind.ToString()).With("field", sig.FieldName);
                    }
                }
            }
        }
        catch (PdfPasswordException)
        {
            context.Issue(item.Location, ScanIssueKind.Encrypted, "The PDF is encrypted and needs a password; its signatures were not read.");
        }
        catch (PdfException e)
        {
            context.Issue(item.Location, ScanIssueKind.Malformed, "PDF that cannot be read: " + e.Message);
        }

        return DetectResult.Handled;
    }
}
