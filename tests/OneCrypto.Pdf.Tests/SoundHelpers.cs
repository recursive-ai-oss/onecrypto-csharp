using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Pdf;

namespace RecursiveAI.OneCrypto.Pdf.Tests;

/// <summary>
/// These tests build chains with no revocation data, so the best outcome a signature can have is RevocationUnknown: every rule held and nothing says
/// whether a certificate was revoked. "Sound" is Valid or RevocationUnknown; the tests that settle revocation assert Valid.
/// </summary>
internal static class SoundHelpers
{
    public static bool IsSound(this PadesSignatureReport r) => r.Outcome is VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown;

    public static bool IsSound(this PadesTimestamp t) => t.IsValid;

    public static bool AllSound(this PadesReport r) => r.Signatures.Count > 0 && r.Signatures.All(static s => s.IsSound());
}
