using RecursiveAI.OneCrypto.AdES.Validation;

namespace RecursiveAI.OneCrypto.AdES.Pades;

/// <summary>What the PDF parser's change check says about the revisions added after a signature (ISO 32000-2 §12.8), from best to worst.</summary>
internal enum PadesChangeStatus
{
    Permitted,
    NotChecked,
    Refused,
}

internal sealed record PadesChange(PadesChangeStatus Status, string Reason);

/// <summary>
/// What the caller trusts, for the parser's change check: a later signature that shows on the page counts only when it leads to one of these anchors. The anchors come from the caller, never from the file; the intermediates only help to build a path, and can come from the
/// file. <see cref="At"/> is null when no validation time is known.
/// </summary>
internal sealed record PadesTrust(IReadOnlyList<Certificate> Anchors, IReadOnlyList<Certificate> Intermediates, DateTimeOffset? At)
{
    internal static readonly PadesTrust None = new([], [], null);
}

/// <summary>
/// Puts the change check into an EN 319 102-1 result. The standard has no sub-indication of its own for a later change, so the choice is this library's: a refused change is
/// TOTAL-FAILED / HASH_FAILURE (the document no longer is what the signature covers), and a change that could not be checked is INDETERMINATE / SIG_CONSTRAINTS_FAILURE, the
/// indication for a constraint that could not be verified (§5.2.8). The result is only ever made worse.
/// </summary>
internal static class PadesChanges
{
    internal const string ConstraintName = "PdfChangesAfterSigning";

    internal static void Apply(SignatureValidationResult result, PadesChange change)
    {
        ValidationIndication indication = change.Status == PadesChangeStatus.Refused ? ValidationIndication.TotalFailed : ValidationIndication.Indeterminate;
        if (change.Status == PadesChangeStatus.Refused && result.Indication != ValidationIndication.TotalFailed)
        {
            result.Indication = indication;
            result.SubIndication = ValidationSubIndication.HashFailure;
            result.Reason = change.Reason;
            result.Level = SignatureLevel.None;
        }
        else if (result.Indication == ValidationIndication.TotalPassed)
        {
            result.Indication = indication;
            result.SubIndication = ValidationSubIndication.SigConstraintsFailure;
            result.Reason = change.Reason;
        }

        result.Constraints = [.. result.Constraints, new ConstraintResult(ConstraintName, "permitted changes only", indication, change.Reason, "ISO 32000-2 §12.8")];
        result.Warnings = [.. result.Warnings, change.Reason];
        foreach (SignatureValidationResult counter in result.CounterSignatures)
        {
            Apply(counter, change);
        }
    }
}
