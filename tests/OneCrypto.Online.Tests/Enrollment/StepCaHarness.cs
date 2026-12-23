using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneCrypto;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>
/// step-ca (a published release, run as a black box) with a SCEP provisioner, started from a throwaway state directory. Needs <c>ONECRYPTO_STEP_CA</c> and <c>ONECRYPTO_STEP</c>
/// (<c>tools/oracles/step-ca.sh --env</c>).
/// </summary>
internal sealed class StepCaHarness : IDisposable
{
    public const string ScepChallenge = "scep-test-challenge";
    public const string ScepName = "scep";

    private Process? _server;
    private readonly StringBuilder _log = new();

    private StepCaHarness()
    {
    }

    public static bool Available => Environment.GetEnvironmentVariable("ONECRYPTO_STEP_CA") is { Length: > 0 } p && File.Exists(p) && Environment.GetEnvironmentVariable("ONECRYPTO_STEP") is { Length: > 0 } s && File.Exists(s);

    public int HttpPort { get; private set; }

    public Uri ScepUrl => new($"http://127.0.0.1:{HttpPort}/scep/{ScepName}");

    public Certificate Root { get; private set; } = null!;

    public Certificate Decrypter { get; private set; } = null!;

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

    public static StepCaHarness Start()
    {
        Assert.SkipUnless(Available, "ONECRYPTO_STEP_CA and ONECRYPTO_STEP do not name the binaries (tools/oracles/step-ca.sh --env)");
        var h = new StepCaHarness { HttpPort = FreePort() };
        string dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "onecrypto-stepca-" + Guid.NewGuid().ToString("N")[..8])).FullName;
        string pw = Path.Combine(dir, "pw");
        File.WriteAllText(pw, "test-only-password");
        string step = Environment.GetEnvironmentVariable("ONECRYPTO_STEP")!;
        string config = Path.Combine(dir, "config", "ca.json");
        var env = new Dictionary<string, string> { ["STEPPATH"] = dir };
        Run(step, env, "ca", "init", "--name", "OneCrypto Test", "--dns", "localhost", "--address", $"127.0.0.1:{FreePort()}", "--provisioner", "admin", "--password-file", pw, "--provisioner-password-file", pw);
        // SCEP clients encrypt to an RSA key; step-ca's own CA keys are elliptic-curve, so the provisioner gets a separate RSA decrypter.
        string dec = Path.Combine(dir, "decrypter.crt"), decKey = Path.Combine(dir, "decrypter.key");
        Run(step, env, "certificate", "create", "SCEP Decrypter", dec, decKey, "--profile", "self-signed", "--subtle", "--kty", "RSA", "--size", "2048", "--no-password", "--insecure");
        Run(step, env, "ca", "provisioner", "add", ScepName, "--type", "SCEP", "--force-cn", "--challenge", ScepChallenge, "--include-root", "--encryption-algorithm-identifier", "2", "--scep-decrypter-certificate-file", dec, "--scep-decrypter-key-file", decKey, "--ca-config", config);
        h.Root = Certificate.FromPem(File.ReadAllText(Path.Combine(dir, "certs", "root_ca.crt")));
        h.Decrypter = Certificate.FromPem(File.ReadAllText(dec));
        File.WriteAllText(config, File.ReadAllText(config).Replace("\"insecureAddress\": \"\"", $"\"insecureAddress\": \"127.0.0.1:{h.HttpPort}\"", StringComparison.Ordinal));
        h._server = Spawn(Environment.GetEnvironmentVariable("ONECRYPTO_STEP_CA")!, env, h._log, config, "--password-file", pw);
        for (int i = 0; i < 200; i++)
        {
            try
            {
                using var c = new TcpClient();
                c.Connect(IPAddress.Loopback, h.HttpPort);
                return h;
            }
            catch (SocketException)
            {
                Thread.Sleep(50);
            }
        }

        throw new InvalidOperationException("step-ca did not start: " + h.Log);
    }

    private static void Run(string exe, Dictionary<string, string> env, params string[] args)
    {
        var log = new StringBuilder();
        using Process p = Spawn(exe, env, log, args);
        p.WaitForExit(30000);
        Assert.True(p.ExitCode == 0, $"{Path.GetFileName(exe)} {string.Join(' ', args.Take(3))} failed: {log}");
    }

    private static Process Spawn(string exe, Dictionary<string, string> env, StringBuilder log, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        foreach ((string k, string v) in env)
        {
            psi.Environment[k] = v;
        }

        var p = Process.Start(psi)!;
        void Pump(StreamReader r)
        {
            while (r.ReadLine() is { } line)
            {
                lock (log)
                {
                    log.Append(line).Append('\n');
                }
            }
        }

        _ = Task.Run(() => Pump(p.StandardOutput));
        _ = Task.Run(() => Pump(p.StandardError));
        return p;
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
        if (_server is { HasExited: false })
        {
            _server.Kill(entireProcessTree: true);
            _server.WaitForExit(3000);
        }

        _server?.Dispose();
    }
}
