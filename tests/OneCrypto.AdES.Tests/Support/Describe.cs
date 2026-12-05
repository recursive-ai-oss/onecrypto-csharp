using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests;

internal static class Describe
{
    /// <summary>Every check that did not pass, with its rule and reason, so a failed assertion says why.</summary>
    public static string Why(CadesReport report) => string.Join(" | ", report.Signers.Select(Why));

    public static string Why(CadesSignerReport s)
    {
        var lines = new List<string> { $"signer {s.Index}: {s.Verdict}" };
        lines.AddRange(s.Checks.Where(static c => c.Status != CmsCheckStatus.Passed).Select(static c => $"{c.Rule}:{c.Status}:{c.Reason}"));
        lines.Add("process " + s.Validation + ": " + s.Validation.Reason);
        lines.AddRange(s.Validation.BuildingBlocks.Where(static b => b.Indication != RecursiveAI.OneCrypto.AdES.Validation.ValidationIndication.TotalPassed).Select(static b => $"{b.Name}:{b.Indication}/{b.SubIndication}:{b.Reason}"));
        if (s.Validation.Chain is { } chain)
        {
            lines.Add("chain " + chain.Verdict + " " + chain.DecidingRule + " rev=" + chain.RevocationSummary);
        }

        foreach (CadesTimeStampReport t in s.TimeStamps)
        {
            lines.AddRange(t.Checks.Where(static c => c.Status != CmsCheckStatus.Passed && c.Status != CmsCheckStatus.NotApplicable).Select(c => $"ts[{t.Name}].{c.Rule}:{c.Status}:{c.Reason}"));
        }

        return string.Join(" ; ", lines);
    }
}
