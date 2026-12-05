using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Our ACME client against Pebble, a published release run as a black box. Set <c>ONECRYPTO_RECORD_DIR</c> to keep each session as a replay fixture.</summary>
public sealed class PebbleInteropTests
{
    private static (AcmeOptions Options, Func<ITransport?> Recorder, Action<string> Save) Setup(PebbleHarness h)
    {
        HttpTransport http = h.Transport();
        RecordingTransport? recorder = Environment.GetEnvironmentVariable("ONECRYPTO_RECORD_DIR") is { Length: > 0 } ? new RecordingTransport(http, keepRepeats: true) : null;
        ITransport transport = recorder is null ? http : recorder;
        var options = new AcmeOptions
        {
            Fetcher = new Fetcher(transport, new FetchOptions { Cache = null }),
            PollInterval = TimeSpan.FromMilliseconds(200),
            MaxWait = TimeSpan.FromSeconds(60),
        };
        return (options, () => recorder, name =>
        {
            if (recorder is not null)
            {
                string dir = Environment.GetEnvironmentVariable("ONECRYPTO_RECORD_DIR")!;
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(Path.Combine(dir, name + ".exchanges.json"), recorder.Log.ToJson());
            }
        });
    }

    [Fact]
    public async Task IssuesRenewsAndRevokesThroughPebble()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        (AcmeOptions options, _, Action<string> save) = Setup(h);
        await AcmeScenarios.IssueRenewRevokeAsync(h.Directory, options);
        save("pebble-issue-revoke");
    }

    [Fact]
    public async Task ExternalAccountBindingIsRequiredAndAccepted()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true, eabRequired: true);
        (AcmeOptions options, _, Action<string> save) = Setup(h);
        await AcmeScenarios.ExternalAccountBindingAsync(h.Directory, options, PebbleHarness.EabMacKey);
        save("pebble-eab");
    }

    [Fact]
    public async Task RollsTheAccountKeyOverAndDeactivates()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        (AcmeOptions options, _, Action<string> save) = Setup(h);
        await AcmeScenarios.RolloverAsync(h.Directory, options);
        save("pebble-rollover");
    }

    [Fact]
    public async Task TheAcmeEntryPointIssuesRenewsAndRevokesWithAClassicalKey()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        (AcmeOptions options, _, _) = Setup(h);
        using AcmeIssuedCertificate issued = await Acme.GetCertificateAsync(h.Directory, ["entry.example.test", "www.entry.example.test"], AcmeScenarios.NoOp(), "ops@example.test", agreeToTerms: true, options.Fetcher);
        Assert.Equal("ECDSA P-256", issued.KeyAlgorithm);
        Assert.Null(issued.KeyFallbackReason);
        Certificate leaf = issued.Chain.EndEntity;
        Assert.Contains("entry.example.test", leaf.SubjectAlternativeName!.Names.Select(static n => n.Value));
        using var key = ECDsa.Create();
        key.ImportFromPem(issued.PrivateKeyPem);
        Assert.Equal(leaf.PublicKey.Encoded.ToArray(), key.ExportSubjectPublicKeyInfo());

        using AcmeIssuedCertificate renewed = await Acme.RenewAsync(h.Directory, issued.AccountKeyPem, issued.AccountUrl, leaf, AcmeScenarios.NoOp(), options.Fetcher);
        Assert.NotEqual(leaf.SerialNumber.ToArray(), renewed.Chain.EndEntity.SerialNumber.ToArray());
        await Acme.RevokeAsync(h.Directory, issued.AccountKeyPem, issued.AccountUrl, renewed.Chain.EndEntity, AcmeRevocationReason.Superseded, options.Fetcher);
    }

    [Fact]
    public async Task APostQuantumPolicyAsksForThePostQuantumKeyAndFallsBackWhenTheCaRefuses()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true);
        (AcmeOptions options, _, _) = Setup(h);
        using AcmeIssuedCertificate issued = await Acme.GetCertificateAsync(h.Directory, ["pq.example.test"], AcmeScenarios.NoOp(), null, true, options.Fetcher, RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard);
        // Pebble is written against a classical-only CSR parser; whichever way it answers, the caller gets a certificate and is told which key it holds.
        Assert.NotEmpty(issued.CertificatePem);
        Assert.True(issued.KeyAlgorithm == "ECDSA P-256" ? issued.KeyFallbackReason is { Length: > 0 } : issued.KeyFallbackReason is null);
        Console.Error.WriteLine($"ACME-PQ-PEBBLE key={issued.KeyAlgorithm} reason={issued.KeyFallbackReason}");
    }

    [Fact]
    public async Task SurvivesPebblesRandomBadNonceAnswers()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: true, nonceRejectPercent: 40);
        (AcmeOptions options, _, _) = Setup(h);
        using ISigningKey account = TestKeys.Load("account");
        using ISigningKey certKey = TestKeys.Load("cert");
        using var client = new AcmeClient(h.Directory, account, new AcmeOptions { Fetcher = options.Fetcher, PollInterval = options.PollInterval, MaxBadNonceRetries = 12 });
        await client.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true });
        for (int i = 0; i < 3; i++)
        {
            AcmeCertificateResult r = await client.ObtainCertificateAsync([AcmeIdentifier.Dns($"n{i}.example.test")], certKey, AcmeScenarios.NoOp());
            Assert.NotNull(r.Chain.EndEntity);
        }
    }

    [Fact]
    public async Task ProvesControlOverHttp01ThroughARealValidation()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: false);
        await h.AddHostAsync("acme-a.test");
        (AcmeOptions options, _, Action<string> save) = Setup(h);
        var pages = new Dictionary<string, string>();
        // Pebble resolves the name to both 127.0.0.1 and ::1 and may try either, so listen on both.
        var listener = new TcpListener(IPAddress.IPv6Any, h.HttpPort);
        listener.Server.DualMode = true;
        listener.Start();
        using var stop = new CancellationTokenSource();
        Task server = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await listener.AcceptTcpClientAsync(stop.Token);
                    using NetworkStream s = c.GetStream();
                    var buf = new byte[2048];
                    int n = await s.ReadAsync(buf, stop.Token);
                    string line = Encoding.ASCII.GetString(buf, 0, n).Split("\r\n")[0];
                    string path = line.Split(' ')[1];
                    string? body;
                    lock (pages)
                    {
                        pages.TryGetValue(path, out body);
                    }

                    byte[] payload = Encoding.ASCII.GetBytes(body ?? string.Empty);
                    byte[] head = Encoding.ASCII.GetBytes($"HTTP/1.1 {(body is null ? "404 Not Found" : "200 OK")}\r\nContent-Length: {payload.Length}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n");
                    await s.WriteAsync(head, stop.Token);
                    await s.WriteAsync(payload, stop.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (IOException)
                {
                }
            }
        });
        try
        {
            AcmeChallengeResponder responder = AcmeChallengeResponder.Http01(
                (s, _) =>
                {
                    lock (pages)
                    {
                        pages[s.HttpPath] = s.HttpBody;
                    }

                    return ValueTask.CompletedTask;
                });
            await AcmeScenarios.SingleOrderAsync(h.Directory, options, "acme-a.test", responder, static chain => Assert.NotNull(chain.EndEntity));
            Assert.Contains("acme-a.test", h.Log);
        }
        finally
        {
            await stop.CancelAsync();
            listener.Stop();
            await server;
        }

        save("pebble-http01");
    }

    [Fact]
    public async Task ProvesControlOverDns01ForAWildcardThroughARealValidation()
    {
        using PebbleHarness h = PebbleHarness.Start(alwaysValid: false);
        (AcmeOptions options, _, Action<string> save) = Setup(h);
        AcmeChallengeResponder responder = AcmeChallengeResponder.Dns01(async (s, _) => await h.SetTxtAsync(s.DnsRecordName, s.DnsRecordValue));
        await AcmeScenarios.SingleOrderAsync(h.Directory, options, "*.acme-b.test", responder, static chain => Assert.Contains(chain.EndEntity.SubjectAlternativeName!.Names, static n => n.ToString() == "DNS:*.acme-b.test"));
        save("pebble-dns01-wildcard");
    }
}
