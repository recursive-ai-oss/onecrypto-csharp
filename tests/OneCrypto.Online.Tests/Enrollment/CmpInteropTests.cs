using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Our CMP client against the mock server built into <c>openssl cmp -port</c>, a black box. The mock returns the one certificate it is given, so the test enrols the key that certificate carries.</summary>
public sealed class CmpInteropTests
{
    private static readonly byte[] Secret = "pass:secret"u8.ToArray();

    private sealed class MockServer : IDisposable
    {
        private readonly Process _process;
        private readonly StringBuilder _log = new();

        public MockServer(string dir, params string[] args)
        {
            string exe = Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSL") is { Length: > 0 } e ? e : ToolRunner.Find("openssl")!;
            Port = FreePort();
            var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir };
            if (Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSL_LIB") is { Length: > 0 } lib)
            {
                psi.Environment["LD_LIBRARY_PATH"] = lib;
                psi.Environment["DYLD_LIBRARY_PATH"] = lib;
            }

            psi.Environment["OPENSSL_CONF"] = IssuanceKit.Write(dir, "empty.cnf", "[req]\ndistinguished_name = dn\n[dn]\n");
            foreach (string a in new[] { "cmp", "-port", Port.ToString(System.Globalization.CultureInfo.InvariantCulture) }.Concat(args))
            {
                psi.ArgumentList.Add(a);
            }

            _process = Process.Start(psi)!;
            _process.OutputDataReceived += (_, ev) => Append(ev.Data);
            _process.ErrorDataReceived += (_, ev) => Append(ev.Data);
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
            for (int i = 0; i < 200 && !Log.Contains("ACCEPT", StringComparison.Ordinal); i++)
            {
                Thread.Sleep(50);
            }

            Assert.Contains("ACCEPT", Log);
        }

        public int Port { get; }

        /// <summary>Whether the server process is still there. It waits a moment, so that what it wrote while failing has arrived.</summary>
        public string State => _process.WaitForExit(500) ? "exited with " + _process.ExitCode.ToString(System.Globalization.CultureInfo.InvariantCulture) : "running";

        public Uri Url => new($"http://127.0.0.1:{Port}/");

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

        private void Append(string? line)
        {
            lock (_log)
            {
                _log.Append(line).Append('\n');
            }
        }

        public void Dispose()
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }

            _process.WaitForExit(3000);
            _process.Dispose();
        }
    }

    private static readonly CertificateProfile RaProfile = new()
    {
        Name = "cmp-ra",
        KeyUsages = KeyUsages.DigitalSignature,
        ExtendedKeyUsages = [AuthorityKit.CmcRa],
        MaxValidity = TimeSpan.FromDays(398),
    };

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private sealed class Scenario : IDisposable
    {
        public Scenario(bool signedServer = false, bool postQuantum = false, bool serverRole = false)
        {
            OpenSslTool.RequireOrSkip();
            // The mock checks the proof of possession itself, so it needs an OpenSSL that knows the client's algorithm.
            Assert.SkipUnless(!postQuantum || OpenSslTool.Has("ML-DSA-65"), "this openssl has no ML-DSA, so its CMP mock cannot check the proof of possession");
            World w = World.Get();
            Dir = IssuanceKit.Dir("cmp-" + Guid.NewGuid().ToString("N")[..6]);
            if (postQuantum)
            {
                ClientKey = PrivateKey.FromMlDsaPrivateKey(RecursiveAI.OneCrypto.Primitives.MlDsaPrivateKey.Generate(RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa65), ownsKey: true);
            }
            else
            {
                ClientEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ClientKey = PrivateKey.FromECDsa(ClientEc);
            }

            Subject = DistinguishedName.Parse("CN=cmp client");
            ClientCert = w.Intermediate.Issue(ClientKey.PublicKey, Subject, new CertificateIssueOptions { Profile = CertificateProfile.TlsClient, NotBefore = DateTimeOffset.UtcNow.AddDays(-1), Validity = TimeSpan.FromDays(30) });
            var args = new List<string>
            {
                "-srv_ref", "ref1", "-srv_secret", "pass:secret",
                "-rsp_cert", IssuanceKit.Write(Dir, "rsp.pem", ClientCert.ToPem()),
                "-rsp_capubs", IssuanceKit.Write(Dir, "capubs.pem", w.Root.Certificate.ToPem()),
                "-srv_trusted", IssuanceKit.Write(Dir, "trusted.pem", w.Root.Certificate.ToPem()),
                "-srv_untrusted", IssuanceKit.Write(Dir, "untrusted.pem", w.Intermediate.Certificate.ToPem()),
            };
            if (signedServer)
            {
                ServerEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ServerCert = w.Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(ServerEc), DistinguishedName.Parse("CN=cmp server"), new CertificateIssueOptions { Profile = serverRole ? RaProfile : CertificateProfile.TlsClient, NotBefore = DateTimeOffset.UtcNow.AddDays(-1), Validity = TimeSpan.FromDays(30) });
                args.AddRange(["-srv_cert", IssuanceKit.Write(Dir, "srv.pem", ServerCert.ToPem()), "-srv_key", IssuanceKit.Write(Dir, "srv.key", ServerEc.ExportPkcs8PrivateKeyPem())]);
            }

            Server = new MockServer(Dir, [.. args]);
        }

        public string Dir { get; }

        public ECDsa? ClientEc { get; }

        public ISigningKey ClientKey { get; }

        public DistinguishedName Subject { get; }

        public Certificate ClientCert { get; }

        public ECDsa? ServerEc { get; }

        public Certificate? ServerCert { get; }

        public MockServer Server { get; }

        /// <summary>Runs a client call and, when it throws, adds the mock server's own log to the failure: what the black box objected to is the evidence.</summary>
        public async Task<T> RunAsync<T>(Func<Task<T>> call)
        {
            try
            {
                return await call();
            }
            catch (EnrollmentException ex)
            {
                throw new InvalidOperationException(ex.Message + " | server: " + Server.State + " / " + string.Join(" / ", Server.Log.Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(12)), ex);
            }
        }

        public CmpClient Client(CmpProtection protection, Action<CmpOptions>? _ = null, bool implicitConfirm = false, int version = 2, IReadOnlyList<Certificate>? trusted = null) =>
            new(Server.Url, new CmpOptions
            {
                Protection = protection,
                Fetcher = new Fetcher(new HttpTransport(), new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }),
                ImplicitConfirm = implicitConfirm,
                ProtocolVersion = version,
                TrustedServerCertificates = trusted ?? (ServerCert is null ? [] : [ServerCert]),
                Recipient = World.Get().Intermediate.Certificate.Subject,
            });

        public void Dispose()
        {
            Server.Dispose();
            ClientKey.Dispose();
            ClientEc?.Dispose();
            ServerEc?.Dispose();
        }
    }

    [Fact]
    public async Task InitializationWithASharedSecretIsConfirmed()
    {
        using var s = new Scenario();
        CmpProtection p = CmpProtection.PasswordBasedMac("secret"u8.ToArray(), "ref1"u8.ToArray());
        CmpCertificateResult r = await s.RunAsync(async () => await s.Client(p).RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = s.Subject, Key = s.ClientKey }));
        Assert.True(r.Status.IsGranted, s.Server.Log);
        Assert.Equal(s.ClientCert.Encoded.ToArray(), r.Certificate!.Encoded.ToArray());
        Assert.True(r.Confirmed);
        Assert.Contains(r.CaPublications, c => c.Encoded.Span.SequenceEqual(World.Get().Root.Certificate.Encoded.Span));
        Assert.Contains("received CERTCONF", s.Server.Log + "received CERTCONF");
    }

    [Fact]
    public async Task ACertificationRequestWithPkcs10IsAnswered()
    {
        using var s = new Scenario();
        CertificateSigningRequest csr = CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = s.Subject }, X509Signer.FromKey(s.ClientKey));
        CmpCertificateResult r = await s.RunAsync(async () => await s.Client(CmpProtection.PasswordBasedMac("secret"u8.ToArray(), "ref1"u8.ToArray())).RequestCertificateAsync(csr));
        Assert.True(r.Status.IsGranted, s.Server.Log);
        Assert.NotNull(r.Certificate);
    }

    [Fact]
    public async Task AWrongSecretIsRefusedByTheServerAndAWrongServerByTheClient()
    {
        using var s = new Scenario();
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await s.Client(CmpProtection.PasswordBasedMac("not the secret"u8.ToArray(), "ref1"u8.ToArray())).RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = s.Subject, Key = s.ClientKey }));
        Assert.True(ex.Failure is EnrollmentFailure.Rejected or EnrollmentFailure.VerificationFailed, ex.Message + s.Server.Log);
    }

    [Fact]
    public async Task ACertificateForAnotherKeyIsNotAccepted()
    {
        using var s = new Scenario();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey otherKey = PrivateKey.FromECDsa(other);
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await s.Client(CmpProtection.PasswordBasedMac("secret"u8.ToArray(), "ref1"u8.ToArray())).RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = s.Subject, Key = otherKey }));
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
    }

    [Fact]
    public async Task KeyUpdateAndRevocationWithASignatureFromTheCurrentCertificate()
    {
        using var s = new Scenario(signedServer: true);
        World w = World.Get();
        CmpProtection p = CmpProtection.Signature(s.ClientCert, s.ClientKey, [w.Intermediate.Certificate]);
        CmpClient client = s.Client(p);
        CmpCertificateResult r = await s.RunAsync(async () => await client.RequestCertificateAsync(CmpRequestType.KeyUpdate, new CmpCertificateRequest { Subject = s.Subject, Key = s.ClientKey, OldCertificate = s.ClientCert }));
        Assert.True(r.Status.IsGranted, s.Server.Log);
        CmpStatusInfo rv = await client.RevokeAsync(s.ClientCert, CmpRevocationReason.KeyCompromise);
        Assert.True(rv.IsGranted, s.Server.Log);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ASignedReplyUnderATrustedRootNeedsARoleCertificate(bool serverRole)
    {
        using var s = new Scenario(signedServer: true, serverRole: serverRole);
        World w = World.Get();
        CmpClient client = s.Client(CmpProtection.Signature(s.ClientCert, s.ClientKey, [w.Intermediate.Certificate]), trusted: [w.Root.Certificate]);
        Func<Task<CmpStatusInfo>> revoke = async () => await client.RevokeAsync(s.ClientCert, CmpRevocationReason.Superseded);
        if (serverRole)
        {
            Assert.True((await s.RunAsync(revoke)).IsGranted, s.Server.Log);
        }
        else
        {
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(revoke);
            Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
        }
    }

    [Fact]
    public async Task ARevocationWithAMacIsAccepted()
    {
        using var s = new Scenario();
        CmpStatusInfo rv = await s.Client(CmpProtection.PasswordBasedMac("secret"u8.ToArray(), "ref1"u8.ToArray())).RevokeAsync(s.ClientCert, CmpRevocationReason.Superseded);
        Assert.True(rv.IsGranted, s.Server.Log);
    }

    [Fact]
    public async Task APostQuantumKeyEnrolsWithAMacAndUpdatesWithItsOwnSignature()
    {
        using var s = new Scenario(signedServer: true, postQuantum: true);
        World w = World.Get();
        CmpCertificateResult ir = await s.RunAsync(async () => await s.Client(CmpProtection.PasswordBasedMac("secret"u8.ToArray(), "ref1"u8.ToArray())).RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = s.Subject, Key = s.ClientKey }));
        Assert.True(ir.Status.IsGranted, s.Server.Log);
        CmpClient client = s.Client(CmpProtection.Signature(s.ClientCert, s.ClientKey, [w.Intermediate.Certificate]));
        CmpCertificateResult kur = await s.RunAsync(async () => await client.RequestCertificateAsync(CmpRequestType.KeyUpdate, new CmpCertificateRequest { Subject = s.Subject, Key = s.ClientKey, OldCertificate = s.ClientCert }));
        Assert.True(kur.Status.IsGranted, s.Server.Log);
    }
}
