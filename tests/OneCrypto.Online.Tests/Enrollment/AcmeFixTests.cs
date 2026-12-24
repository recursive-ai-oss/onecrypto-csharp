using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.Scanning;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>The ACME reissue fix: a dry run orders nothing, an applied run writes the chain and key, a hostile challenge token never leaves the web root.</summary>
public sealed class AcmeFixTests
{
    private sealed class NoNetwork : ITransport
    {
        public int Calls;

        public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
        {
            Calls++;
            throw new InvalidOperationException("a dry run must not touch the network");
        }
    }

    private static string TempDir() => Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "onecrypto-acmefix-" + Guid.NewGuid().ToString("N"))).FullName;

    private static async Task<string> WriteOldCertificateAsync(PebbleHarness h, Fetcher fetcher, string dir)
    {
        using AcmeIssuedCertificate old = await Acme.GetCertificateAsync(h.Directory, ["fix.example.test"], AcmeScenarios.NoOp(), null, true, fetcher);
        string path = Path.Combine(dir, "old.pem");
        await File.WriteAllTextAsync(path, old.Chain.EndEntity.ToPem());
        return path;
    }

    [Fact]
    public async Task ADryRunNamesTheOrderAndTouchesNothing()
    {
        string dir = TempDir();
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        var fetcher = new Fetcher(h.Transport(), new FetchOptions { Cache = null });
        string path = await WriteOldCertificateAsync(h, fetcher, dir);
        var dead = new NoNetwork();
        var handler = new AcmeFixHandler(new AcmeFixOptions { Directory = h.Directory, Fetcher = new Fetcher(dead, new FetchOptions { Cache = null }) });
        FixOutcome o = Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = path, Now = DateTimeOffset.UtcNow, Apply = false }, handler);
        Assert.True(o.Ran, o.Refusal);
        Assert.Contains(o.Result!.Items, static i => i.Description.Contains("fix.example.test", StringComparison.Ordinal));
        Assert.Equal(0, dead.Calls);
        Assert.Single(Directory.GetFiles(dir));
    }

    [Fact]
    public async Task AnAppliedRunOrdersThroughTheWebRootAndWritesTheChainAndKey()
    {
        string dir = TempDir();
        string web = TempDir();
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        var fetcher = new Fetcher(h.Transport(), new FetchOptions { Cache = null });
        string path = await WriteOldCertificateAsync(h, fetcher, dir);
        var handler = new AcmeFixHandler(new AcmeFixOptions { Directory = h.Directory, WebRoot = web, AgreeToTerms = true, Fetcher = fetcher });
        FixOutcome o = Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = path, Now = DateTimeOffset.UtcNow, Apply = true, Policy = RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard }, handler);
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(2, o.WrittenPaths.Count);
        string chain = File.ReadAllText(o.WrittenPaths.First(static p => !p.Contains(".key", StringComparison.Ordinal)));
        Assert.Contains("BEGIN CERTIFICATE", chain, StringComparison.Ordinal);
        Assert.Contains(o.Result!.Items, static i => i.Artefact == "post-quantum-key");
        Assert.False(Directory.Exists(Path.Combine(web, ".well-known")) && Directory.GetFiles(Path.Combine(web, ".well-known"), "*", SearchOption.AllDirectories).Length > 0, "challenge files are removed");
    }

    [Fact]
    public async Task AnAppliedRunWithoutAWebRootRefuses()
    {
        string dir = TempDir();
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        var fetcher = new Fetcher(h.Transport(), new FetchOptions { Cache = null });
        string path = await WriteOldCertificateAsync(h, fetcher, dir);
        FixOutcome o = Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = path, Now = DateTimeOffset.UtcNow, Apply = true }, new AcmeFixHandler(new AcmeFixOptions { Directory = h.Directory, Fetcher = fetcher }));
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.MissingInput, o.Failure);
    }

    [Theory]
    [InlineData("../../etc/passwd")]
    [InlineData("a/b")]
    [InlineData("")]
    [InlineData("tok en")]
    public void AHostileTokenIsNeverAFileName(string token)
    {
        var solution = new AcmeChallengeSolution(AcmeIdentifier.Dns("x.example.test"), new AcmeChallenge { Type = "http-01", Token = token }, "k");
        Assert.Throws<EnrollmentException>(() => AcmeFixHandler.TokenPath("/srv/www", solution));
    }
}
