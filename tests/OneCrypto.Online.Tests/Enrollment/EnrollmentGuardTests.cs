using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>What EST, SCEP and CMP do with a server that answers too much, redirects, or sends rubbish: a typed <see cref="EnrollmentException"/>, never another exception and never a certificate.</summary>
public sealed class EnrollmentGuardTests
{
    private static Fetcher Net(Func<TransportRequest, Reply> handler) => new(new FakeNetwork(handler), new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null, MaxResponseBytes = 64 << 10 });

    private static CertificateSigningRequest Csr(out ECDsa ec)
    {
        ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=guard") }, X509Signer.FromKey(PrivateKey.FromECDsa(ec)));
    }

    private static byte[] Big => new byte[(64 << 10) + 1024];

    private static Reply Rubbish => Reply.Ok("not a protocol message at all"u8.ToArray(), "application/octet-stream");

    private static async Task<EnrollmentException> Fails(Func<Task> call) => await Assert.ThrowsAsync<EnrollmentException>(call);

    [Fact]
    public async Task EstRefusesAnOversizedAnswerARedirectAndRubbish()
    {
        var root = new Uri("https://est.test/.well-known/est");
        CertificateSigningRequest csr = Csr(out ECDsa ec);
        using (ec)
        {
            EstClient Make(Func<TransportRequest, Reply> h) => new(root, new EstOptions { Fetcher = Net(h), MaxResponseBytes = 64 << 10 });
            Assert.NotNull(await Fails(async () => await Make(_ => Reply.Ok(Big, "application/pkcs7-mime")).GetCaCertificatesAsync()));
            Assert.NotNull(await Fails(async () => await Make(_ => Reply.Redirect("http://127.0.0.1:1/x", 307)).EnrollAsync(csr)));
            EnrollmentException e = await Fails(async () => await Make(_ => Rubbish).EnrollAsync(csr));
            Assert.Equal(EnrollmentFailure.MalformedResponse, e.Failure);
            Assert.NotNull(await Fails(async () => await Make(_ => Rubbish).GenerateServerKeyAsync(csr)));
        }
    }

    [Fact]
    public async Task ScepRefusesAnOversizedAnswerARedirectAndRubbish()
    {
        var url = new Uri("http://scep.test/scep");
        ScepClient Make(Func<TransportRequest, Reply> h) => new(url, new ScepOptions { Fetcher = Net(h), MaxResponseBytes = 64 << 10 });
        Assert.NotNull(await Fails(async () => await Make(_ => Reply.Ok(Big, "application/x-x509-ca-cert")).GetCaCertificatesAsync()));
        Assert.NotNull(await Fails(async () => await Make(_ => Reply.Redirect("http://127.0.0.1:1/x", 302)).GetCaCertificatesAsync()));
        Assert.NotNull(await Fails(async () => await Make(_ => Rubbish).GetCaCertificatesAsync()));
        // A capabilities answer is text; nothing in it can fail except being absurdly long.
        ScepCapabilities caps = await Make(_ => Reply.Ok("POSTPKIOperation\nAES\nnot-a-capability-we-know\n"u8.ToArray(), "text/plain")).GetCapabilitiesAsync();
        Assert.True(caps.PostPkiOperation && caps.Aes);
    }

    [Fact]
    public async Task CmpRefusesAnOversizedAnswerARedirectAndRubbish()
    {
        CmpClient Make(Func<TransportRequest, Reply> h) => new(new Uri("http://cmp.test/"), new CmpOptions
        {
            Protection = CmpProtection.PasswordBasedMac("s"u8.ToArray(), "r"u8.ToArray(), 10),
            Fetcher = Net(h),
            MaxResponseBytes = 64 << 10,
        });
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec);
        var request = new CmpCertificateRequest { Subject = DistinguishedName.Parse("CN=guard"), Key = key };
        Assert.NotNull(await Fails(async () => await Make(_ => Reply.Ok(Big, "application/pkixcmp")).RequestCertificateAsync(CmpRequestType.Initialization, request)));
        Assert.NotNull(await Fails(async () => await Make(_ => Reply.Redirect("http://127.0.0.1:1/x", 307)).RequestCertificateAsync(CmpRequestType.Initialization, request)));
        EnrollmentException e = await Fails(async () => await Make(_ => Rubbish).RequestCertificateAsync(CmpRequestType.Initialization, request));
        Assert.Equal(EnrollmentFailure.MalformedResponse, e.Failure);
    }

    [Fact]
    public void EstIsSpokenOverHttpsOnlyUnlessATestServerIsAllowed()
    {
        // RFC 7030 §3.3: over plain HTTP the Authorization header, the CA certificates and the issued certificate would cross the network unprotected.
        Assert.Throws<ArgumentException>(() => new EstClient(new Uri("http://est.test/.well-known/est"), new EstOptions { Authorization = "Basic dXNlcjpwdw==" }));
        _ = new EstClient(new Uri("http://127.0.0.1:8080/.well-known/est"), new EstOptions { AllowInsecureHttp = true });
        _ = new EstClient(new Uri("https://est.test/.well-known/est"));
    }

    [Fact]
    public async Task TheDefaultFetcherKeepsServerNamedRedirectsOutOfPrivateRanges()
    {
        // With the default guard, a redirect to a loopback address is refused even though the first hop was fine.
        var fetcher = new Fetcher(new FakeNetwork(req => req.Uri.Host == "est.test" ? Reply.Redirect("http://127.0.0.1:9/steal", 302) : Reply.Ok([], "text/plain")), new FetchOptions { Cache = null, Guard = new NetworkGuard() });
        var client = new EstClient(new Uri("https://est.test/.well-known/est"), new EstOptions { Fetcher = fetcher });
        await Fails(async () => await client.GetCaCertificatesAsync());
    }

    [Fact]
    public void BytesThatAreNotUtf8InsideAJsonStringAreATypedErrorNotAnInvalidOperation()
    {
        // Found by fuzzing: System.Text.Json only complains when the string is read out, and then with InvalidOperationException.
        byte[] directory = [.. "{\"newNonce\":\"https://a.test/"u8.ToArray(), 0xBA, .. "\"}"u8.ToArray()];
        Assert.Throws<EnrollmentException>(() => AcmeDirectory.Parse(directory));
        byte[] problem = [.. "{\"type\":\"urn:ietf:params"u8.ToArray(), 0xBA, .. "acme:error:malformed\",\"subproblems\":[{\"type\":\"x"u8.ToArray(), 0xFF, .. "\"}]}"u8.ToArray()];
        Assert.NotNull(AcmeProblem.Read(problem));
    }
}
