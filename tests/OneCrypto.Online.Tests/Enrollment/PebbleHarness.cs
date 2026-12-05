using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>
/// Pebble (the ACME test server, published release run as a black box) and its challenge test server, started on free local ports. The tests that use it skip when
/// <c>ONECRYPTO_PEBBLE</c> does not name the binary (<c>tools/oracles/pebble.sh --env</c> installs it).
/// </summary>
internal sealed class PebbleHarness : IDisposable
{
    public const string EabKeyId = "kid-1";

    public static readonly byte[] EabMacKey = RandomNumberGenerator.GetBytes(32);

    private readonly List<Process> _processes = [];
    private readonly StringBuilder _log = new();

    private PebbleHarness()
    {
    }

    public int DirectoryPort { get; private set; }

    public int ManagementPort { get; private set; }

    public int HttpPort { get; private set; }

    public int DnsPort { get; private set; }

    public int ChallengeManagementPort { get; private set; }

    public Certificate TlsCertificate { get; private set; } = null!;

    public Uri Directory => new($"https://localhost:{DirectoryPort}/dir");

    public string Log
    {
        get
        {
            lock (_log)
            {
                return _log.ToString();
            }
        }
    }

    public static bool Available => Environment.GetEnvironmentVariable("ONECRYPTO_PEBBLE") is { Length: > 0 } p && File.Exists(p);

    public static PebbleHarness Start(bool alwaysValid, bool eabRequired = false, int nonceRejectPercent = 0)
    {
        Assert.SkipUnless(Available, "ONECRYPTO_PEBBLE does not name a Pebble binary (tools/oracles/pebble.sh --env)");
        var h = new PebbleHarness { DirectoryPort = FreePort(), ManagementPort = FreePort(), HttpPort = FreePort(), DnsPort = FreePort(), ChallengeManagementPort = FreePort() };
        string dir = IssuanceKit.Dir("pebble-" + Guid.NewGuid().ToString("N")[..6]);

        // A TLS certificate for localhost that the client pins; Pebble issues its own roots for what it signs.
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Pebble test TLS root"), X509Signer.FromECDsa(rootKey), DateTimeOffset.UtcNow.AddDays(-1), TimeSpan.FromDays(30));
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        h.TlsCertificate = ca.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(leafKey), DistinguishedName.Parse("CN=localhost"), new CertificateIssueOptions
        {
            Profile = CertificateProfile.TlsServer,
            NotBefore = DateTimeOffset.UtcNow.AddDays(-1),
            Validity = TimeSpan.FromDays(7),
            SubjectAlternativeNames = [GeneralName.Dns("localhost"), GeneralName.FromIPAddress(IPAddress.Loopback.GetAddressBytes())],
        });
        string certPath = IssuanceKit.Write(dir, "tls.pem", h.TlsCertificate.ToPem() + ca.Certificate.ToPem());
        string keyPath = IssuanceKit.Write(dir, "tls.key", leafKey.ExportPkcs8PrivateKeyPem());
        string eab = eabRequired ? $"\"externalAccountBindingRequired\": true, \"externalAccountMACKeys\": {{\"{EabKeyId}\": \"{Convert.ToBase64String(EabMacKey).TrimEnd('=').Replace('+', '-').Replace('/', '_')}\"}}," : "\"externalAccountBindingRequired\": false,";
        string config = "{\"pebble\": {\"listenAddress\": \"127.0.0.1:" + h.DirectoryPort + "\", \"managementListenAddress\": \"127.0.0.1:" + h.ManagementPort + "\", "
            + "\"certificate\": \"" + certPath + "\", \"privateKey\": \"" + keyPath + "\", \"httpPort\": " + h.HttpPort + ", \"tlsPort\": " + FreePort() + ", "
            + "\"ocspResponderURL\": \"\", " + eab + " \"retryAfter\": {\"authz\": 1, \"order\": 1}}}";
        string configPath = IssuanceKit.Write(dir, "pebble-config.json", config);

        h.Spawn(Environment.GetEnvironmentVariable("ONECRYPTO_PEBBLE_CHALLTESTSRV"), dir, [], "-http01", string.Empty, "-https01", string.Empty, "-tlsalpn01", string.Empty,
            "-doh", string.Empty, "-dnsserver", $"127.0.0.1:{h.DnsPort}", "-management", $"127.0.0.1:{h.ChallengeManagementPort}");
        var env = new Dictionary<string, string> { ["PEBBLE_VA_NOSLEEP"] = "1", ["PEBBLE_WFE_NONCEREJECT"] = nonceRejectPercent.ToString(System.Globalization.CultureInfo.InvariantCulture) };
        if (alwaysValid)
        {
            env["PEBBLE_VA_ALWAYS_VALID"] = "1";
        }

        h.Spawn(Environment.GetEnvironmentVariable("ONECRYPTO_PEBBLE"), dir, env, "-config", configPath, "-dnsserver", $"127.0.0.1:{h.DnsPort}");
        for (int i = 0; i < 200 && !h.Log.Contains("ACME directory available", StringComparison.Ordinal); i++)
        {
            Thread.Sleep(50);
        }

        Assert.Contains("ACME directory available", h.Log);
        return h;
    }

    /// <summary>A transport that trusts exactly the certificate Pebble was started with.</summary>
    public HttpTransport Transport() => new(new HttpTransportOptions
    {
        ServerCertificateValidation = (cert, _, _) => cert is not null && cert.GetRawCertData().AsSpan().SequenceEqual(TlsCertificate.Encoded.Span),
    });

    /// <summary>Pebble's own root certificate (the one it signs issuing CAs with), from its management interface.</summary>
    public async Task<Certificate> RootAsync()
    {
        using var http = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true });
        string pem = await http.GetStringAsync($"https://127.0.0.1:{ManagementPort}/roots/0");
        return Certificate.FromPem(pem);
    }

    /// <summary>Makes the challenge test server's DNS answer <paramref name="host"/> with 127.0.0.1.</summary>
    public async Task AddHostAsync(string host)
    {
        await PostChallengeAsync("add-a", $"{{\"host\":\"{host}\",\"addresses\":[\"127.0.0.1\"]}}");
    }

    public async Task SetTxtAsync(string host, string value)
    {
        await PostChallengeAsync("set-txt", $"{{\"host\":\"{host}.\",\"value\":\"{value}\"}}");
    }

    private async Task PostChallengeAsync(string operation, string json)
    {
        using var http = new HttpClient();
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                using HttpResponseMessage r = await http.PostAsync($"http://127.0.0.1:{ChallengeManagementPort}/{operation}", new StringContent(json, Encoding.UTF8, "application/json"));
                r.EnsureSuccessStatusCode();
                return;
            }
            catch (HttpRequestException) when (attempt < 50)
            {
                await Task.Delay(100);
            }
        }
    }

    private void Spawn(string? exe, string dir, Dictionary<string, string> env, params string[] args)
    {
        var psi = new ProcessStartInfo(exe!) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        foreach ((string k, string v) in env)
        {
            psi.Environment[k] = v;
        }

        Process p = Process.Start(psi)!;
        p.OutputDataReceived += (_, ev) => Append(ev.Data);
        p.ErrorDataReceived += (_, ev) => Append(ev.Data);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        _processes.Add(p);
    }

    private void Append(string? line)
    {
        lock (_log)
        {
            _log.Append(line).Append('\n');
        }
    }

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    public void Dispose()
    {
        foreach (Process p in _processes)
        {
            if (!p.HasExited)
            {
                p.Kill(entireProcessTree: true);
            }

            p.WaitForExit(3000);
            p.Dispose();
        }
    }
}
