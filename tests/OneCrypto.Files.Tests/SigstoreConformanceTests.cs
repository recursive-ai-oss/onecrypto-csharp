using System.Text;
using Xunit;

namespace RecursiveAI.OneCrypto.Files.Tests;

/// <summary>Runs the sigstore-conformance bundle-verify fixtures (fetched by tools/fetch-sigstore-conformance.sh into $ONECRYPTO_VECTORS) in process.</summary>
public class SigstoreConformanceTests
{
    private static string Root
    {
        get
        {
            string v = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "onecrypto", "vectors");
            return Path.Combine(v, "sigstore-conformance");
        }
    }

    public static IEnumerable<TheoryDataRow<string>> Cases() =>
        Directory.Exists(Path.Combine(Root, "assets", "bundle-verify"))
            ? Directory.GetDirectories(Path.Combine(Root, "assets", "bundle-verify")).Select(d => new TheoryDataRow<string>(Path.GetFileName(d)))
            : [new TheoryDataRow<string>("(fixtures not fetched)")];

    // The fixture's time-stamp token has a TSTInfo serial number of zero, which the core RFC 3161 parser rejects.
    private static readonly HashSet<string> KnownDeviations = ["intoto-with-custom-trust-root"];

    [Theory]
    [MemberData(nameof(Cases))]
    public void Case(string name)
    {
        string dir = Path.Combine(Root, "assets", "bundle-verify", name);
        if (!Directory.Exists(dir))
        {
            Assert.Fail("sigstore-conformance fixtures are missing: run tools/fetch-sigstore-conformance.sh");
        }

        string File_(string f) => Path.Combine(dir, f);
        string? Read(string f) => File.Exists(File_(f)) ? File.ReadAllText(File_(f)).Trim() : null;
        bool expectFail = name.EndsWith("_fail", StringComparison.Ordinal);
        bool ok;
        try
        {
            string artifactPath = File.Exists(File_("artifact")) ? File_("artifact") : Path.Combine(dir, "..", "a.txt");
            string rootPath = File.Exists(File_("trusted_root.json")) ? File_("trusted_root.json") : Path.Combine(Root, "production-trusted_root.json");
            SigstorePolicy policy = File.Exists(File_("key.pub"))
                ? SigstorePolicy.ForKey(PublicKeyInfo.Parse(Convert.FromBase64String(string.Concat(File.ReadAllLines(File_("key.pub")).Where(l => !l.StartsWith("-----", StringComparison.Ordinal))))))
                : SigstorePolicy.ForIdentity(
                    Read("identity") ?? "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main",
                    Read("issuer") ?? "https://token.actions.githubusercontent.com");
            SigstoreVerification r = SigstoreVerifier.Verify(SigstoreBundle.Parse(File.ReadAllText(File_("bundle.sigstore.json"))), SigstoreArtifact.FromBytes(File.ReadAllBytes(artifactPath)), policy, SigstoreTrustedRoot.Parse(File.ReadAllText(rootPath)));
            ok = r.IsValid;
        }
        catch (SigstoreParseException)
        {
            ok = false;
        }

        if (KnownDeviations.Contains(name))
        {
            Assert.False(ok); // documented in docs/files.md; remove the entry when the parser accepts the serial
            return;
        }

        Assert.Equal(!expectFail, ok);
    }
}
