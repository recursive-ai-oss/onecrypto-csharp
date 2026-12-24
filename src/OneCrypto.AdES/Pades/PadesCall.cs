using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Pades;

/// <summary>Lets the PDF bridge make every path validation of one document draw on one signature-check budget.</summary>
internal static class PadesCall
{
    public static IDisposable Enter(ValidationLimits? limits) => CallBudget.Enter(limits);
}
