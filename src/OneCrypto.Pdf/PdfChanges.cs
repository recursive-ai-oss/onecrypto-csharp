using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;

namespace RecursiveAI.OneCrypto.Pdf;

/// <summary>The one place where OnePDF's answer on the revisions after a signature (ISO 32000-2 §12.8) becomes this package's.</summary>
internal static class PdfChanges
{
    /// <summary>Permitted only for the two known good coverage values with every listed change allowed; any other value, known or not, is not a pass.</summary>
    internal static PadesChangeStatus Judge(PdfSignatureCoverage coverage, IReadOnlyList<PdfSignatureChange> changes, bool couldNotCheck = false) => coverage switch
    {
        PdfSignatureCoverage.WholeDocument or PdfSignatureCoverage.EarlierRevisionAllowedChanges =>
            changes.All(static c => c.Allowed) ? PadesChangeStatus.Permitted : PadesChangeStatus.Refused,
        PdfSignatureCoverage.EarlierRevisionDisallowedChanges => couldNotCheck ? PadesChangeStatus.NotChecked : PadesChangeStatus.Refused,
        _ => PadesChangeStatus.NotChecked,
    };

    /// <summary>What forbids an update, from OnePDF's refusal, without its closing advice on an option that the calls of this package do not all have.</summary>
    internal static string WhatForbids(PdfSigningException refusal)
    {
        // The last one: the text before it can quote a field name from the file.
        int advice = refusal.Message.LastIndexOf("; set ", StringComparison.Ordinal);
        return (advice < 0 ? refusal.Message : refusal.Message[..advice]).TrimEnd('.');
    }

    internal static PadesChange Check(PdfSignatureVerification one)
    {
        PadesChangeStatus status = Judge(one.Coverage, one.Changes, one.HasOnlyUncheckedVisibleContent);
        string detail = one.Changes.FirstOrDefault(static c => !c.Allowed)?.Description
            ?? (status == PadesChangeStatus.NotChecked && one.Warnings.Count > 0 ? one.Warnings[0] : "no detail given");
        return new PadesChange(status, status switch
        {
            PadesChangeStatus.Permitted => string.Empty,
            PadesChangeStatus.Refused => $"OnePDF reports a change after the signature that is not permitted (coverage {one.Coverage}): {detail}.",
            _ => $"OnePDF could not tell whether what was added after the signature is permitted (coverage {one.Coverage}): {detail}.",
        });
    }

    /// <summary>Runs OnePDF's check of one signature; a file it cannot check is reported as not checked, never thrown and never passed.</summary>
    internal static PadesChange Check(PdfSignature signature, PdfSignatureVerifyOptions options)
    {
        try
        {
            return Check(signature.Verify(options));
        }
        catch (Exception e) when (e is FormatException or CryptographicException or PdfException or ArgumentException or InvalidOperationException or NotSupportedException or OverflowException or InvalidDataException)
        {
            return new PadesChange(PadesChangeStatus.NotChecked, "OnePDF could not check what was added after the signature: " + e.Message);
        }
    }

    internal static List<X509Certificate2> ToX509(IEnumerable<Certificate> certificates)
    {
        var result = new List<X509Certificate2>();
        foreach (Certificate c in certificates)
        {
            if (c.TryToX509Certificate2(out X509Certificate2? x) && x is not null)
            {
                result.Add(x);
            }
        }

        return result;
    }
}
