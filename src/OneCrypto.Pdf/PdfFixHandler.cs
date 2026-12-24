using System.Linq;
using OnePdf;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.X509;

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
        try
        {
            return TryReSign(request, out result);
        }
        catch (PadesException e)
        {
            throw new FixException(FixFailure.UnsupportedInput, $"'{request.Path}': {e.Message}", e);
        }
        catch (PdfSigningException e) when (e.Reason == PdfSigningError.CertificationForbidsChanges)
        {
            // No option of the fix writes what a certification or a field lock forbids, forcing included.
            throw new FixException(FixFailure.UnsupportedInput, $"'{request.Path}': {PdfChanges.WhatForbids(e)}, so it is not signed again. Nothing is written.", e);
        }
    }

    private bool TryReSign(FixRequest request, out FixResult? result)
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

        if (request.DetachedContent is not null)
        {
            throw new FixException(FixFailure.InvalidOriginal, $"'{request.Path}': A PDF is signed as it stands, so the content you gave would not be what is signed. Nothing is signed. Leave the content out (--content) to sign the PDF.");
        }

        var res = new FixResult("re-sign");
        PadesReport before = PadesVerifier.Verify(pdf, new PadesVerifyOptions { ReferenceTime = request.Now, Policy = request.Policy ?? Policy.CryptoPolicy.Standard });
        if (!before.HasSignatures)
        {
            throw new FixException(FixFailure.UnsupportedInput, "The PDF carries no signature to re-sign. Sign it with the PAdES API instead.");
        }

        // Decided before anything is issued: a CA certifies only the names of a signature that would be accepted without force.
        Certificate? certified = null;
        if (SignerVouching.CaIssuesSigner(request))
        {
            IReadOnlyList<Certificate> vouchers = SignerVouching.Load(request);
            var signatures = before.Signatures.Where(static s => s.Kind != PadesSignatureKind.DocumentTimestamp).ToList();
            certified = signatures
                .Where(s => s.Find("cms-signature") is { Status: CmsCheckStatus.Passed } && !Broken(s).Any()
                    && SignerVouching.NamesMayBeCertified(SignerCertificate(s), vouchers, request.Policy ?? CryptoPolicy.Standard))
                .Select(SignerCertificate)
                .FirstOrDefault()
                ?? throw SignerVouching.NoNamesToCertify(request.Path, signatures.Count == 0 ? "nobody" : string.Join("; ", signatures.Select(SignerName)));
        }

        List<string> broken = Broken(before);
        if (broken.Count > 0)
        {
            if (!request.Force)
            {
                string by = string.Join("; ", before.Signatures.Where(static s => s.Kind != PadesSignatureKind.DocumentTimestamp).Select(SignerName));
                throw new FixException(FixFailure.InvalidOriginal, $"'{request.Path}': A signature in the PDF does not verify, so it is not re-signed: {string.Join("; ", broken.Take(4))}. Signed by: {by} (not verified). {HowToProceed}");
            }

            if (string.IsNullOrWhiteSpace(request.ForceReason))
            {
                throw new FixException(FixFailure.MissingInput, "Re-signing an original that does not verify needs a stated reason.");
            }

            res.Add(FixAction.Skipped, "original-check", $"Forced. The original did not verify ({string.Join("; ", broken.Take(4))}). Reason given: {request.ForceReason}");
        }

        FixTarget target = request.Target is { IsSignature: true } t ? t : FixTarget.DefaultSignature(request.Policy ?? CryptoPolicy.Standard);
        Certificate? prior = certified ?? before.Signatures.Select(static s => (s.Cms is { Signers.Count: > 0 } c0 ? c0.Signers[0].Certificate : null)).FirstOrDefault(static c => c is not null);
        using FixSignerIdentity identity = FixSignerIdentity.Resolve(request, target, prior);

        CheckSigners(request, before, identity.Certificate, res);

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

    private const string HowToProceed = "Name the certificate of each signer you vouch for, or of its CA, in VerifyCertificates (--verify-cert), or force with a reason (--force).";

    // Every signature must be the caller's or vouched for, and one of them must cover the document as it now is, apart from validation data and time-stamps or signatures
    // added later (ISO 32000-2 §12.8.1, §12.8.4): the new signature covers the whole file, whatever was added to it.
    private static void CheckSigners(FixRequest request, PadesReport before, Certificate newSigner, FixResult res)
    {
        CryptoPolicy policy = request.Policy ?? CryptoPolicy.Standard;
        IReadOnlyList<Certificate> vouchers = SignerVouching.Load(request);
        var problems = new List<(string Artefact, string Problem)>();
        bool covered = false;
        foreach (PadesSignatureReport s in before.Signatures.Where(static s => s.Kind != PadesSignatureKind.DocumentTimestamp))
        {
            bool sound = s.Find("cms-signature") is { Status: CmsCheckStatus.Passed };
            if (!sound || !SignerVouching.Vouches(SignerCertificate(s), newSigner, vouchers, policy))
            {
                problems.Add(("original-signer", $"Nobody vouches for the original signer {SignerName(s)}"));
                continue;
            }

            covered |= PdfChanges.Check(s.OnePdf).Status == AdES.Pades.PadesChangeStatus.Permitted && s.OnePdf.Changes.All(IsLongTermUpdate);
        }

        if (!covered && problems.Count == 0)
        {
            problems.Add(("original-check", "No signature that you vouch for covers the document as it is now: it was changed after signing, or it carries only time-stamps"));
        }

        if (problems.Count == 0)
        {
            return;
        }

        if (!request.Force)
        {
            throw new FixException(FixFailure.InvalidOriginal, $"'{request.Path}': {string.Join("; ", problems.Select(static p => p.Problem))}, so it is not signed again. {HowToProceed}");
        }

        if (string.IsNullOrWhiteSpace(request.ForceReason))
        {
            throw new FixException(FixFailure.MissingInput, "Re-signing what nobody vouches for needs a stated reason.");
        }

        foreach ((string artefact, string problem) in problems)
        {
            res.Add(FixAction.Skipped, artefact, $"Forced. {problem}. Reason given: {request.ForceReason}");
        }
    }

    // OnePDF files the widget and field-list entries of a later signature or time-stamp under form values, beside real form filling, so those are told apart by their
    // exact descriptions; anything worded otherwise counts as new content. An object nothing refers to shows nothing. A cross-reference or object stream only
    // holds other objects, which are listed for themselves.
    private static bool IsLongTermUpdate(PdfSignatureChange c) => c.Category is PdfChangeCategory.ValidationData or PdfChangeCategory.NewSignature
        || c.Description is "new object: signature widget" or "new object that nothing refers to" or "new cross-reference or object stream" or "signature fields were added to the page's annotation list" or "signature fields were added to the form's field list"
        // A form dictionary held inside the catalog is reported as one catalog change.
        or "catalog changed: form definition (signature fields were added to the form's field list), validation data"
        or "new object: catalog changed: form definition (signature fields were added to the form's field list), validation data";

    private static Certificate? SignerCertificate(PadesSignatureReport s) => s.Cms is { Signers.Count: > 0 } c ? c.Signers[0].Certificate : null;

    private static string SignerName(PadesSignatureReport s) =>
        SignerCertificate(s) is { } c ? SignerVouching.Name(c) : $"unknown, in {s.FieldName ?? "an unnamed field"}";

    private static List<string> Broken(PadesReport r) => [.. r.Signatures.SelectMany(Broken)];

    private static IEnumerable<string> Broken(PadesSignatureReport s) =>
        s.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported && s_integrity.Contains(c.Rule))
            .Select(c => $"{s.FieldName ?? "signature"} {c.Rule}: {c.Reason}");
}
