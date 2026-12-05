using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>The Pebble sessions replayed from the recordings in <c>testdata/online/enrollment</c>: same client calls, same test keys, no server.</summary>
public sealed class AcmeReplayTests
{
    private static (Uri Directory, AcmeOptions Options, ReplayTransport Transport) Load(string name)
    {
        string path = Path.Combine(TestFiles.TestData, "online", "enrollment", name + ".exchanges.json");
        ExchangeLog log = ExchangeLog.Parse(File.ReadAllBytes(path));
        var transport = new ReplayTransport(log, new ReplayOptions { MatchBody = false, Sequential = true });
        var options = new AcmeOptions { Fetcher = new Fetcher(transport, new FetchOptions { Cache = null }), PollInterval = TimeSpan.Zero };
        return (new Uri(log.Exchanges[0].Uri), options, transport);
    }

    [Fact]
    public async Task IssueRenewRevoke()
    {
        (Uri dir, AcmeOptions options, _) = Load("pebble-issue-revoke");
        await AcmeScenarios.IssueRenewRevokeAsync(dir, options);
    }

    [Fact]
    public async Task ExternalAccountBinding()
    {
        (Uri dir, AcmeOptions options, _) = Load("pebble-eab");
        await AcmeScenarios.ExternalAccountBindingAsync(dir, options, new byte[32]);
    }

    [Fact]
    public async Task Rollover()
    {
        (Uri dir, AcmeOptions options, _) = Load("pebble-rollover");
        await AcmeScenarios.RolloverAsync(dir, options);
    }

    [Fact]
    public async Task Http01()
    {
        (Uri dir, AcmeOptions options, _) = Load("pebble-http01");
        await AcmeScenarios.SingleOrderAsync(dir, options, "acme-a.test", AcmeScenarios.NoOp(), static chain => Assert.NotNull(chain.EndEntity));
    }

    [Fact]
    public async Task Dns01Wildcard()
    {
        (Uri dir, AcmeOptions options, _) = Load("pebble-dns01-wildcard");
        await AcmeScenarios.SingleOrderAsync(dir, options, "*.acme-b.test", AcmeChallengeResponder.Dns01((_, _) => ValueTask.CompletedTask), static chain => Assert.Contains(chain.EndEntity.SubjectAlternativeName!.Names, static n => n.ToString() == "DNS:*.acme-b.test"));
    }
}
