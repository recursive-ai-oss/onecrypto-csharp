using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>
/// Replays signatures and containers made by the EU DSS release libraries (<c>tools/dss/run-tests.sh</c> with <c>ONECRYPTO_DSS_EXPORT</c>),
/// each beside the root certificate of the throwaway PKI it was made under and the time it was made. No DSS is needed to run them.
/// </summary>
public class DssFixtureTests
{
    private static string Root => Path.Combine(AppContext.BaseDirectory, "testdata");

    public static TheoryData<string> Cades() => Files("cades", "*.p7m");

    public static TheoryData<string> Asic() => Files("asic", "*.asic?");

    private static TheoryData<string> Files(string area, string pattern)
    {
        var d = new TheoryData<string>();
        string dir = Path.Combine(Root, area, "dss");
        if (Directory.Exists(dir))
        {
            foreach (string f in Directory.GetFiles(dir, pattern).Order(StringComparer.Ordinal))
            {
                d.Add(Path.GetFileName(f));
            }
        }

        return d;
    }

    private static (TrustAnchor Anchor, DateTimeOffset At) Setup(string path) => (
        TrustAnchor.FromCertificate(Certificate.Parse(File.ReadAllBytes(path + ".root.cer"))),
        DateTimeOffset.Parse(File.ReadAllText(path + ".at").Trim(), System.Globalization.CultureInfo.InvariantCulture).AddMinutes(1));

    [Theory]
    [MemberData(nameof(Cades))]
    public void OurVerifierAcceptsWhatDssSigned(string name)
    {
        string path = Path.Combine(Root, "cades", "dss", name);
        (TrustAnchor anchor, DateTimeOffset at) = Setup(path);
        CadesReport r = CadesVerifier.Verify(File.ReadAllBytes(path), new CadesVerifyOptions { TrustAnchors = [anchor], ReferenceTime = at, RequireRevocation = false });
        Assert.True(r.Verdict != CadesVerdict.Invalid, Describe.Why(r));
    }

    [Theory]
    [MemberData(nameof(Asic))]
    public void OurVerifierAcceptsWhatDssContained(string name)
    {
        string path = Path.Combine(Root, "asic", "dss", name);
        (TrustAnchor anchor, DateTimeOffset at) = Setup(path);
        AsicReport r = AsicVerifier.Verify(File.ReadAllBytes(path), new AsicVerifyOptions { TrustAnchors = [anchor], ReferenceTime = at, RequireRevocation = false });
        Assert.True(r.Verdict != CadesVerdict.Invalid, string.Join(" | ", r.Findings.Select(static f => f.Issue + ":" + f.Message)));
        Assert.NotEmpty(r.Signatures);
    }
}
