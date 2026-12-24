using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.Online;

namespace RecursiveAI.OneCrypto.Scan.Tests;

/// <summary>The probe against a local OpenSSL server that does and does not offer the hybrid group.</summary>
public sealed class TlsProbeTests
{
    private static readonly string Root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Here())!, "../.."));
    private static string Here([CallerFilePath] string p = "") => p;

    private static string Tool => Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSL") is { Length: > 0 } t ? t : "openssl";

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static Process? Serve(int port, string groups)
    {
        string cert = Path.Combine(Root, "testdata/scan/x509/rsa2048-sha256.pem");
        string key = Path.Combine(Root, "testdata/scan/keys/rsa2048-sha256.key.pem");
        var psi = new ProcessStartInfo(Tool, ["s_server", "-accept", port.ToString(System.Globalization.CultureInfo.InvariantCulture), "-cert", cert, "-key", key, "-tls1_3", "-groups", groups, "-www", "-quiet"])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
        };
        try
        {
            return Process.Start(psi);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    private static async Task<TlsProbeResult> Probe(string groups)
    {
        if (OperatingSystem.IsMacOS())
        {
            // The platform's SslStream on macOS cannot negotiate TLS 1.3 (its handshake fails with "bad protocol version"), so the probe's
            // protocol and certificate fields are empty there; the hand-built ClientHello part is platform independent.
            Assert.Skip("The platform TLS stack on macOS has no TLS 1.3 handshake.");
        }

        int port = FreePort();
        using Process? server = Serve(port, groups);
        if (server is null)
        {
            Assert.Skip("openssl is not available.");
        }

        try
        {
            await Task.Delay(700);
            if (server.HasExited)
            {
                Assert.Skip("This openssl cannot serve the requested groups: " + await server.StandardError.ReadToEndAsync());
            }

            return await TlsEndpointProbe.ProbeAsync("127.0.0.1", port, TimeSpan.FromSeconds(10));
        }
        finally
        {
            server.Kill(true);
            await server.WaitForExitAsync();
        }
    }

    [Fact]
    public async Task AServerOfferingX25519Mlkem768IsDetectedAsHybrid()
    {
        // P-256 is there for the platform handshake: some Windows versions offer neither of the other two groups.
        TlsProbeResult r = await Probe("X25519MLKEM768:X25519:P-256");
        Assert.True(r.Error is null, r.Error);
        Assert.True(r.NegotiatesHybridPq);
        Assert.Contains(r.Groups, g => g.CodePoint == TlsEndpointProbe.X25519MlKem768 && g.Support == TlsGroupSupport.Supported);
    }

    [Fact]
    public async Task AServerWithoutTheHybridGroupIsDetectedAsClassicalOnly()
    {
        TlsProbeResult r = await Probe("X25519:P-256");
        Assert.True(r.Error is null, r.Error);
        Assert.False(r.NegotiatesHybridPq);
        Assert.Equal("x25519", r.PreferredGroup, ignoreCase: true);
        Assert.Equal("Tls13", r.Protocol);
        Assert.NotEmpty(r.Certificates);
    }
}
