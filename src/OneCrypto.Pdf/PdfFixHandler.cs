using System.Linq;
using OnePdf;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Scanning;

using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.Pdf;

/// <summary>
/// The re-sign fix for PDF files: verifies the existing signatures, then adds a PAdES signature with the new key as an incremental update (ISO 32000-2 §12.8). The old signatures
/// stay in the file and still verify, because an incremental update does not change the bytes they cover.
/// </summary>
public sealed class PdfFixHandler : IFixHandler
{
    // The rules that say the signature is intact. Trust in the signer's chain is judged against anchors the fix does not have, so it is reported but does not stop a re-sign.
    private static readonly HashSet<string> s_integrity = ["byte-range", "subfilter", "contents", "cms", "cms-signature", "single-signer", "detached", "message-imprint", "token"];

    private readonly PadesTimestampFunction? _timestamp;

    /// <summary>Creates the handler.</summary>
    /// <param name="timestamp">Asks a time-stamping authority for a token (the PAdES B-T level); null signs at B-B.</param>
    public PdfFixHandler(PadesTimestampFunction? timestamp = null)
    {
        _timestamp = timestamp;
    }

    /// <inheritdoc/>
    public bool TryFix(FixRequest request, out FixResult? result)
    {
        ArgumentNullException.ThrowIfNull(request);
        result = null;
        if (request.Verb != FixVerb.ReSign)
        {
            return false;
        }

        byte[] pdf = File.ReadAllBytes(request.Path);
        if (pdf.Length < 8 || !pdf.AsSpan(0, 5).SequenceEqual("%PDF-"u8))
        {
            return false;
        }

        var res = new FixResult("re-sign");
        PadesReport before = PadesVerifier.Verify(pdf, new PadesVerifyOptions { ReferenceTime = request.Now, Policy = request.Policy ?? Policy.CryptoPolicy.Standard });
        if (!before.HasSignatures)
        {
            throw new FixException(FixFailure.UnsupportedInput, "The PDF carries no signature to re-sign. Sign it with the PAdES API instead.");
        }

        List<string> broken = Broken(before);
        if (broken.Count > 0)
        {
            if (!request.Force)
            {
                throw new FixException(FixFailure.InvalidOriginal, "A signature in the PDF does not verify, so it is not re-signed: " + string.Join("; ", broken.Take(4)));
            }

            if (string.IsNullOrWhiteSpace(request.ForceReason))
            {
                throw new FixException(FixFailure.MissingInput, "Re-signing an original that does not verify needs a stated reason.");
            }

            res.Add(FixAction.Skipped, "original-check", $"Forced. The original did not verify ({string.Join("; ", broken.Take(4))}). Reason given: {request.ForceReason}");
        }

        FixTarget target = request.Target is { IsSignature: true } t ? t : FixTarget.DefaultSignature(request.Policy ?? CryptoPolicy.Standard);
        Certificate? prior = before.Signatures.Select(static s => (s.Cms is { Signers.Count: > 0 } c0 ? c0.Signers[0].Certificate : null)).FirstOrDefault(static c => c is not null);
        using FixSignerIdentity identity = FixSignerIdentity.Resolve(request, target, prior);

        byte[] output;
        using (PdfDocument doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true }))
        using (var ms = new MemoryStream())
        {
            var options = new PadesSignOptions
            {
                Level = _timestamp is null ? PadesLevel.Basic : PadesLevel.Timestamped,
                Timestamp = _timestamp,
                ReferenceTime = request.Now,
                Policy = request.Policy ?? Policy.CryptoPolicy.Standard,
            };
            doc.SignPades(ms, identity.Key, identity.Certificate, chain: null, options);
            output = ms.ToArray();
        }

        // Fail closed: the file we hand back must verify, old signatures included, with nothing broken.
        PadesReport after = PadesVerifier.Verify(output, new PadesVerifyOptions { ReferenceTime = request.Now, Policy = request.Policy ?? Policy.CryptoPolicy.Standard });
        List<string> afterBroken = Broken(after);
        if (after.Signatures.Count != before.Signatures.Count + 1 || (afterBroken.Count > 0 && broken.Count == 0))
        {
            throw new FixException(FixFailure.InvalidOriginal, "The re-signed PDF did not verify: " + string.Join("; ", afterBroken.Take(4)));
        }

        if (request.Replace)
        {
            res.Add(FixAction.Skipped, "replace", "A signed PDF cannot lose a signature without breaking the ones before it, so the old signatures stay (--replace does not apply to PDF).");
        }

        res.AddFile("message", output, $"The PDF with one more signature ({identity.Key.PublicKey.KeyAlgorithm}, PAdES {(_timestamp is null ? "B-B" : "B-T")}) by '{identity.Certificate.Subject}', added as an incremental update.");
        res.Add(FixAction.Kept, "old-signatures", $"The {before.Signatures.Count} existing signature(s) are unchanged and still cover the same bytes.");
        identity.AddTo(res);
        result = res;
        return true;
    }

    private static List<string> Broken(PadesReport r)
    {
        var broken = new List<string>();
        foreach (PadesSignatureReport s in r.Signatures)
        {
            foreach (CmsCheck c in s.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported && s_integrity.Contains(c.Rule)))
            {
                broken.Add($"{s.FieldName ?? "signature"} {c.Rule}: {c.Reason}");
            }
        }

        return broken;
    }
}
