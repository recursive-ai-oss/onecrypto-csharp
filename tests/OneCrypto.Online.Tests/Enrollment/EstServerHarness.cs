using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>An EST test server (a published release, run as a black box) with a CA and TLS certificates made here. Needs <c>ONECRYPTO_ESTSERVER</c> (<c>tools/oracles/est-server.sh --env</c>).</summary>
internal sealed class EstServerHarness : IDisposable
{
    private readonly StringBuilder _log = new();
    private Process? _server;
    private ECDsa? _caKey;

    private EstServerHarness()
    {
    }

    public static bool Available => Environment.GetEnvironmentVariable("ONECRYPTO_ESTSERVER") is { Length: > 0 } p && File.Exists(p);

    public int Port { get; private set; }

    public Uri BaseUrl => new($"https://127.0.0.1:{Port}/.well-known/est");

    public Certificate CaCertificate { get; private set; } = null!;

    public Certificate TlsCertificate { get; private set; } = null!;

    public CertificateAuthority Ca { get; private set; } = null!;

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

    public static EstServerHarness Start()
    {
        Assert.SkipUnless(Available, "ONECRYPTO_ESTSERVER does not name the EST test server (tools/oracles/est-server.sh --env)");
        var h = new EstServerHarness { Port = FreePort() };
        string dir = IssuanceKit.Dir("est-" + Guid.NewGuid().ToString("N")[..6]);
        h._caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        h.Ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=EST test CA"), X509Signer.FromECDsa(h._caKey), DateTimeOffset.UtcNow.AddDays(-1), TimeSpan.FromDays(30));
        h.CaCertificate = h.Ca.Certificate;
        using var tlsKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        h.TlsCertificate = h.Ca.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(tlsKey), DistinguishedName.Parse("CN=localhost"), new CertificateIssueOptions
        {
            Profile = CertificateProfile.TlsServer,
            NotBefore = DateTimeOffset.UtcNow.AddDays(-1),
            Validity = TimeSpan.FromDays(7),
            SubjectAlternativeNames = [GeneralName.Dns("localhost"), GeneralName.FromIPAddress(IPAddress.Loopback.GetAddressBytes())],
        });
        string caPem = IssuanceKit.Write(dir, "ca.pem", h.CaCertificate.ToPem());
        string caKey = IssuanceKit.Write(dir, "ca.key", h._caKey.ExportPkcs8PrivateKeyPem());
        string tlsPem = IssuanceKit.Write(dir, "tls.pem", h.TlsCertificate.ToPem());
        string tlsKeyPath = IssuanceKit.Write(dir, "tls.key", tlsKey.ExportPkcs8PrivateKeyPem());
        string config = "{\"mock_ca\":{\"certificates\":\"" + caPem + "\",\"private_key\":\"" + caKey + "\"},"
            + "\"tls\":{\"listen_address\":\"127.0.0.1:" + h.Port + "\",\"certificates\":\"" + tlsPem + "\",\"private_key\":\"" + tlsKeyPath + "\",\"client_cas\":[\"" + caPem + "\"]},"
            + "\"allowed_hosts\":[\"localhost\",\"127.0.0.1\"],\"healthcheck_password\":\"unused\",\"rate_limit\":1000,\"timeout\":30}";
        string configPath = IssuanceKit.Write(dir, "est.json", config);
        var psi = new ProcessStartInfo(Environment.GetEnvironmentVariable("ONECRYPTO_ESTSERVER")!) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add("-config");
        psi.ArgumentList.Add(configPath);
        h._server = Process.Start(psi)!;
        void Pump(StreamReader r)
        {
            while (r.ReadLine() is { } line)
            {
                lock (h._log)
                {
                    h._log.Append(line).Append('\n');
                }
            }
        }

        _ = Task.Run(() => Pump(h._server.StandardOutput));
        _ = Task.Run(() => Pump(h._server.StandardError));
        for (int i = 0; i < 200; i++)
        {
            try
            {
                using var c = new TcpClient();
                c.Connect(IPAddress.Loopback, h.Port);
                return h;
            }
            catch (SocketException)
            {
                Thread.Sleep(50);
            }
        }

        throw new InvalidOperationException("the EST server did not start: " + h.Log);
    }

    /// <summary>A transport that trusts exactly the server certificate made for this run, with an optional client certificate for TLS client authentication.</summary>
    public HttpTransport Transport(X509Certificate2? client = null) => new(new HttpTransportOptions
    {
        ServerCertificateValidation = (cert, _, _) => cert is not null && cert.GetRawCertData().AsSpan().SequenceEqual(TlsCertificate.Encoded.Span),
        ClientCertificates = client is null ? null : [client],
    });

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
        if (_server is { HasExited: false })
        {
            _server.Kill(entireProcessTree: true);
            _server.WaitForExit(3000);
        }

        _server?.Dispose();
        _caKey?.Dispose();
    }
}
