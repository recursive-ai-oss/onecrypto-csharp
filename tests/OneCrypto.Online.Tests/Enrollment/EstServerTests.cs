using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Our EST client against a published EST test server (RFC 7030 over TLS). Set <c>ONECRYPTO_RECORD_DIR</c> to keep each session as a replay fixture.</summary>
public sealed class EstServerTests
{
    private static (Func<X509Certificate2?, EstClient> Client, Action<string> Save) Setup(EstServerHarness h)
    {
        RecordingTransport? recorder = null;
        var current = new Switch();
        EstClient Client(X509Certificate2? tls)
        {
            // One recording spans the calls, but each call may need its own TLS client certificate, so the recorder wraps a switch.
            current.Target = h.Transport(tls);
            ITransport t = current.Target;
            if (Environment.GetEnvironmentVariable("ONECRYPTO_RECORD_DIR") is { Length: > 0 })
            {
                recorder ??= new RecordingTransport(current, keepRepeats: true);
                t = recorder;
            }

            return new EstClient(h.BaseUrl, new EstOptions { Fetcher = new Fetcher(t, new FetchOptions { Cache = null }) });
        }

        return (Client, name =>
        {
            if (recorder is not null)
            {
                string dir = Environment.GetEnvironmentVariable("ONECRYPTO_RECORD_DIR")!;
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(Path.Combine(dir, name + ".exchanges.json"), recorder.Log.ToJson());
            }
        });
    }

    private sealed class Switch : ITransport
    {
        public HttpTransport Target { get; set; } = null!;

        public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken) => Target.SendAsync(request, cancellationToken);
    }

    [Fact]
    public async Task FetchesTheCaCertificatesAndEnrolsAndReenrols()
    {
        using EstServerHarness h = EstServerHarness.Start();
        (Func<X509Certificate2?, EstClient> client, Action<string> save) = Setup(h);
        await EstScenarios.EnrollAndReenrollAsync(client);
        save("est-enroll-reenroll");
    }

    [Fact]
    public async Task TheServerGeneratesTheKeyAndTheCsrAttributesAreReadable()
    {
        using EstServerHarness h = EstServerHarness.Start();
        (Func<X509Certificate2?, EstClient> client, Action<string> save) = Setup(h);
        await EstScenarios.ServerKeyGenerationAsync(client);
        save("est-serverkeygen");
    }
}

/// <summary>The EST sessions replayed from the recordings in <c>testdata/online/enrollment</c>: no server, no network.</summary>
public sealed class EstReplayTests
{
    private static Func<X509Certificate2?, EstClient> Load(string name)
    {
        string path = Path.Combine(OneCrypto.Tests.Support.TestFiles.TestData, "online", "enrollment", name + ".exchanges.json");
        ExchangeLog log = ExchangeLog.Parse(File.ReadAllBytes(path));
        var transport = new ReplayTransport(log, new ReplayOptions { MatchBody = false, Sequential = true });
        var fetcher = new Fetcher(transport, new FetchOptions { Cache = null, Guard = NetworkGuard.AllowAll });
        return _ => new EstClient(new Uri(log.Exchanges[0].Uri[..log.Exchanges[0].Uri.LastIndexOf('/')]), new EstOptions { Fetcher = fetcher });
    }

    [Fact]
    public async Task EnrollAndReenroll() => await EstScenarios.EnrollAndReenrollAsync(Load("est-enroll-reenroll"));

    [Fact]
    public async Task ServerKeyGeneration() => await EstScenarios.ServerKeyGenerationAsync(Load("est-serverkeygen"));
}
