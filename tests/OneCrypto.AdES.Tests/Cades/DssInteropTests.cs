using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>
/// Black-box comparison with the EU DSS release libraries, driven through <c>tools/dss</c>. The tests run only when
/// <c>ONECRYPTO_DSS_HOME</c> names the directory <c>tools/oracles/eu-dss.sh</c> prints; a java program must be on the path.
/// A local server plays the time-stamp authority, the OCSP responder and the CRL distribution point of a throwaway PKI, so both
/// sides can fetch what they need and nothing leaves the machine.
/// </summary>
[Collection("dss")]
public sealed partial class DssInteropTests : IDisposable
{
    private static readonly byte[] Content = "The quick brown fox signs a document for DSS.\n"u8.ToArray();
    private static readonly string? Home = Environment.GetEnvironmentVariable("ONECRYPTO_DSS_HOME");

    private readonly HttpListener _http = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly string _url;
    private readonly AdesKit _kit;
    private readonly string _dir;
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly ISigningKey _key;
    private readonly Certificate _cert;
    private readonly Certificate _revoked;

    public DssInteropTests()
    {
        if (Home is null)
        {
            _url = string.Empty;
            _dir = string.Empty;
            _kit = AdesKit.Shared;
            _key = null!;
            _cert = null!;
            _revoked = null!;
            return;
        }

        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        _url = $"http://127.0.0.1:{port}";
        _kit = AdesKit.CreateServing(_url);
        _key = PrivateKey.FromRsa(_rsa, ownsKey: false);
        _cert = _kit.Intermediate.Issue(_key.PublicKey, DistinguishedName.Create((KnownOids.CommonName, "DSS interop signer")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime, NotBefore = _kit.Now.AddDays(-30), Validity = TimeSpan.FromDays(300), SubjectAlternativeNames = [GeneralName.Email("dss@example.test")],
        });
        _kit.LiveSource.SetGood(_cert.SerialNumber.Span);
        // A second certificate for the same key, revoked a day ago on the live responder and in the live CRL, for the revoked-signer cases.
        _revoked = _kit.Intermediate.Issue(_key.PublicKey, DistinguishedName.Create((KnownOids.CommonName, "DSS interop revoked signer")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime, NotBefore = _kit.Now.AddDays(-30), Validity = TimeSpan.FromDays(300), SubjectAlternativeNames = [GeneralName.Email("revoked@example.test")],
        });
        _kit.LiveSource.SetRevoked(_revoked.SerialNumber.Span, DateTimeOffset.UtcNow.AddDays(-1));
        _kit.LiveSource.SetGood(_kit.TsaCertificate.SerialNumber.Span);
        _dir = Path.Combine(Environment.GetEnvironmentVariable("TMPDIR") ?? Path.GetTempPath(), "onecrypto-dss", Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_dir);
        File.WriteAllBytes(Path.Combine(_dir, "root.cer"), _kit.Root.Certificate.Encoded.ToArray());
        File.WriteAllBytes(Path.Combine(_dir, "doc.txt"), Content);
        File.WriteAllText(Path.Combine(_dir, "cert.pem"), _cert.ToPem());
        File.WriteAllText(Path.Combine(_dir, "key.pem"), _rsa.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(Path.Combine(_dir, "chain.pem"), _kit.Intermediate.Certificate.ToPem());
        (int code, string output) = OpenSslTool.RunIn(_dir, "pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-certfile", "chain.pem", "-passout", "pass:dss", "-out", "signer.p12");
        Assert.True(code == 0, output);
        _http.Prefixes.Add(_url + "/");
        _http.Start();
        _ = Task.Run(() => Serve(_stop.Token));
    }

    public void Dispose()
    {
        ExportFixtures();
        _stop.Cancel();
        if (_http.IsListening)
        {
            _http.Stop();
        }

        _http.Close();
        _rsa.Dispose();
    }

    /// <summary>With <c>ONECRYPTO_DSS_EXPORT</c> set, keeps what DSS made (each file with its own root certificate and creation time) as replay fixtures.</summary>
    private void ExportFixtures()
    {
        string? to = Environment.GetEnvironmentVariable("ONECRYPTO_DSS_EXPORT");
        if (to is null || Home is null || !Directory.Exists(_dir))
        {
            return;
        }

        foreach (string f in Directory.GetFiles(_dir, "dss-*").Where(static f => !f.EndsWith(".log", StringComparison.Ordinal)))
        {
            string target = Path.Combine(to, Path.GetFileName(f));
            Directory.CreateDirectory(to);
            File.Copy(f, target, overwrite: true);
            File.Copy(P("root.cer"), target + ".root.cer", overwrite: true);
            File.WriteAllText(target + ".at", File.GetLastWriteTimeUtc(f).ToString("O", System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    private async Task Serve(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await _http.GetContextAsync();
            }
            catch (Exception) when (ct.IsCancellationRequested || !_http.IsListening)
            {
                return;
            }

            try
            {
                byte[] body;
                using (var ms = new MemoryStream())
                {
                    await ctx.Request.InputStream.CopyToAsync(ms, ct);
                    body = ms.ToArray();
                }

                DateTimeOffset now = DateTimeOffset.UtcNow;
                (byte[] reply, string type) = ctx.Request.Url!.AbsolutePath switch
                {
                    "/tsa" => (_kit.Authority.Handle(body, now).Encoded.ToArray(), "application/timestamp-reply"),
                    "/ocsp" => (_kit.LiveResponder.Handle(body, now).Encoded.ToArray(), "application/ocsp-response"),
                    "/inter.crl" => (_kit.Crls(now.AddMinutes(-5), _revoked).Crls[0].Encoded.ToArray(), "application/pkix-crl"),
                    "/root.crl" => (_kit.Crls(now.AddMinutes(-5)).Crls[1].Encoded.ToArray(), "application/pkix-crl"),
                    _ => ([], "text/plain"),
                };
                ctx.Response.StatusCode = reply.Length == 0 ? 404 : 200;
                ctx.Response.ContentType = type;
                ctx.Response.ContentLength64 = reply.Length;
                await ctx.Response.OutputStream.WriteAsync(reply, ct);
            }
            catch (Exception)
            {
                ctx.Response.StatusCode = 500;
            }
            finally
            {
                ctx.Response.Close();
            }
        }
    }

    private (int Code, string Output) Dss(params string[] args)
    {
        var psi = new ProcessStartInfo("java") { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = _dir };
        psi.ArgumentList.Add("-cp");
        psi.ArgumentList.Add(Path.Combine(Home!, "driver.jar") + Path.PathSeparator + Path.Combine(Home!, "lib", "*"));
        psi.ArgumentList.Add("DssDriver");
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using Process p = Process.Start(psi)!;
        Task<string> err = p.StandardError.ReadToEndAsync();
        string o = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        string e = err.Result;
        string all = o + (p.ExitCode == 0 ? string.Empty : "\n" + string.Join('\n', e.Split('\n').Where(static l => !l.StartsWith("SLF4J", StringComparison.Ordinal)).Take(12)));
        File.AppendAllText(Path.Combine(_dir, "dss.log"), $"$ {string.Join(' ', args)}\n{all}\n");
        return (p.ExitCode, all);
    }

    private string P(string name) => Path.Combine(_dir, name);

    private static string FormatFor(CadesLevel l) => l switch
    {
        CadesLevel.Basic => "CAdES-BASELINE-B",
        CadesLevel.Timestamped => "CAdES-BASELINE-T",
        CadesLevel.LongTerm => "CAdES-BASELINE-LT",
        _ => "CAdES-BASELINE-LTA",
    };

    private static string Letter(CadesLevel l) => l switch { CadesLevel.Basic => "B", CadesLevel.Timestamped => "T", CadesLevel.LongTerm => "LT", _ => "LTA" };

    private CadesSignOptions Options(CadesLevel level) => new()
    {
        Level = level,
        SigningTime = DateTimeOffset.UtcNow,
        Certificates = _kit.Chain,
        Timestamp = level >= CadesLevel.Timestamped ? _kit.Tsa(DateTimeOffset.UtcNow) : null,
        ValidationData = level >= CadesLevel.LongTerm ? _kit.Validation(DateTimeOffset.UtcNow, AdesKit.Merge(_kit.Crls(DateTimeOffset.UtcNow.AddMinutes(-5)), _kit.Ocsp(DateTimeOffset.UtcNow, _cert, _kit.TsaCertificate))) : null,
    };

    private CadesVerifyOptions Ours(byte[]? detached = null) => new()
    {
        TrustAnchors = [_kit.Anchor],
        Intermediates = _kit.Chain,
        ReferenceTime = DateTimeOffset.UtcNow.AddMinutes(1),
        RequireRevocation = false,
        DetachedContent = detached ?? default,
    };

    private static void Needs()
    {
        Assert.SkipWhen(Home is null, "ONECRYPTO_DSS_HOME is not set");
    }

    public static TheoryData<CadesLevel> Levels() => new() { CadesLevel.Basic, CadesLevel.Timestamped, CadesLevel.LongTerm, CadesLevel.LongTermArchive };

    [Theory]
    [MemberData(nameof(Levels))]
    public async Task DssRecognisesTheLevelOfOurSignatureAndFindsItIntact(CadesLevel level)
    {
        Needs();
        SignedData cms = await CadesSigner.SignAsync(Content, new CmsSignerSpec { Certificate = _cert, Key = _key }, Options(level));
        string file = "ours-" + Letter(level) + ".p7m";
        File.WriteAllBytes(P(file), cms.Encoded.ToArray());
        (int code, string output) = Dss("validate", "--in", file, "--anchor", "root.cer");
        Assert.True(code == 0, output);
        Assert.Contains("format=" + FormatFor(level), output);
        Assert.DoesNotContain("TOTAL_FAILED", output);
        Assert.Contains("indication=TOTAL_PASSED", output);
    }

    [Theory]
    [MemberData(nameof(Levels))]
    public void WeValidateWhatDssSigns(CadesLevel level)
    {
        Needs();
        string file = "dss-" + Letter(level) + ".p7m";
        (int code, string output) = Dss("sign", "--in", "doc.txt", "--out", file, "--p12", "signer.p12", "--pass", "dss", "--level", Letter(level), "--anchor", "root.cer", "--tsa", _url + "/tsa");
        Assert.True(code == 0, output);
        CadesReport report = CadesVerifier.Verify(File.ReadAllBytes(P(file)), Ours());
        Assert.True(report.Verdict != CadesVerdict.Invalid, Describe.Why(report));
        Assert.Equal(level, report.Signers[0].Level);
    }

    [Fact]
    public async Task DssAugmentsOurBasicSignatureToArchiveLevelAndWeStillVerifyIt()
    {
        Needs();
        SignedData cms = await CadesSigner.SignAsync(Content, new CmsSignerSpec { Certificate = _cert, Key = _key }, Options(CadesLevel.Basic));
        File.WriteAllBytes(P("ours-b.p7m"), cms.Encoded.ToArray());
        (int code, string output) = Dss("extend", "--in", "ours-b.p7m", "--out", "ours-b-lta-by-dss.p7m", "--level", "LTA", "--anchor", "root.cer", "--tsa", _url + "/tsa");
        Assert.True(code == 0, output);
        CadesReport report = CadesVerifier.Verify(File.ReadAllBytes(P("ours-b-lta-by-dss.p7m")), Ours());
        Assert.True(report.Verdict != CadesVerdict.Invalid, Describe.Why(report));
        Assert.Equal(CadesLevel.LongTermArchive, report.Signers[0].Level);
    }

    [Fact]
    public async Task DssAcceptsAnOpenSslMadeSignatureWeRaisedToArchiveLevel()
    {
        Needs();
        (int sc, string so) = OpenSslTool.RunIn(_dir, "cms", "-sign", "-binary", "-cades", "-in", "doc.txt", "-signer", "cert.pem", "-inkey", "key.pem", "-certfile", "chain.pem", "-outform", "DER", "-out", "ossl.p7s", "-md", "sha256");
        Assert.True(sc == 0, so);
        SignedData made = SignedData.Parse(File.ReadAllBytes(P("ossl.p7s")));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        SignedData lta = await CadesAugmenter.AugmentAsync(made, new CadesAugmentOptions
        {
            Timestamp = _kit.Tsa(now),
            ValidationData = _kit.Validation(now, AdesKit.Merge(_kit.Crls(now.AddMinutes(-5)), _kit.Ocsp(now, _cert, _kit.TsaCertificate))),
            DetachedContent = Content,
        });
        File.WriteAllBytes(P("ossl-lta.p7s"), lta.Encoded.ToArray());
        (int code, string output) = Dss("validate", "--in", "ossl-lta.p7s", "--anchor", "root.cer", "--content", "doc.txt");
        Assert.True(code == 0, output);
        Assert.Contains("format=CAdES-BASELINE-LTA", output);
        Assert.Contains("indication=TOTAL_PASSED", output);
    }

    [Theory]
    [InlineData(CadesLevel.Basic, false)]
    [InlineData(CadesLevel.LongTermArchive, false)]
    [InlineData(CadesLevel.Timestamped, true)]
    public async Task DssOpensOurAsicContainers(CadesLevel level, bool extended)
    {
        Needs();
        var spec = new CmsSignerSpec { Certificate = _cert, Key = _key };
        AsicContainer c = extended
            ? await AsicSigner.SignExtendedAsync([new("doc.txt", Content), new("two.txt", "second"u8.ToArray())], spec, Options(level))
            : await AsicSigner.SignSimpleAsync("doc.txt", Content, spec, Options(level));
        string file = $"ours-{(extended ? "e" : "s")}-{Letter(level)}.asic" + (extended ? "e" : "s");
        File.WriteAllBytes(P(file), c.Write());
        (int code, string output) = Dss("validate", "--in", file, "--anchor", "root.cer");
        Assert.True(code == 0, output);
        Assert.Contains("format=CAdES-BASELINE-" + Letter(level), output);
        Assert.Contains("indication=TOTAL_PASSED", output);
    }

    [Theory]
    [InlineData("S", "B")]
    [InlineData("S", "LTA")]
    [InlineData("E", "T")]
    [InlineData("E", "LT")]
    public async Task WeOpenAsicContainersDssMakes(string kind, string level)
    {
        Needs();
        string file = $"dss-{kind}-{level}.asic{kind.ToLowerInvariant()}";
        (int code, string output) = Dss("sign", "--in", "doc.txt", "--out", file, "--p12", "signer.p12", "--pass", "dss", "--level", level, "--anchor", "root.cer", "--tsa", _url + "/tsa", "--asic", kind);
        Assert.True(code == 0, output);
        AsicReport report = await AsicVerifier.VerifyAsync(File.ReadAllBytes(P(file)), new AsicVerifyOptions
        {
            TrustAnchors = [_kit.Anchor], Intermediates = _kit.Chain, ReferenceTime = DateTimeOffset.UtcNow.AddMinutes(1), RequireRevocation = false,
        });
        Assert.True(report.Verdict != CadesVerdict.Invalid, string.Join(" | ", report.Findings.Select(static f => f.Issue + ":" + f.Message)) + " " + string.Join(" | ", report.Signatures.Select(static s => s.File + ":" + s.Verdict + ":" + string.Join(";", s.Findings.Select(static f => f.Issue + " " + f.Message)))));
        Assert.Equal(kind == "S" ? AsicKind.Simple : AsicKind.Extended, report.Kind);
        Assert.NotEmpty(report.Signatures);
    }
}
