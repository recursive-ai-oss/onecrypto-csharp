using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Our SCEP client against step-ca's SCEP provisioner (RFC 8894 over plain HTTP, as SCEP is deployed).</summary>
public sealed class ScepStepCaTests
{
    [Fact]
    public async Task EnrolsRenewsAndFetchesTheCertificateFromStepCa()
    {
        using StepCaHarness h = StepCaHarness.Start();
        RecordingTransport? recorder = Environment.GetEnvironmentVariable("ONECRYPTO_RECORD_DIR") is { Length: > 0 } ? new RecordingTransport(new HttpTransport(), keepRepeats: true) : null;
        var client = new ScepClient(h.ScepUrl, new ScepOptions { Fetcher = new Fetcher(recorder is null ? new HttpTransport() : recorder, new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }) });
        ScepCapabilities caps = await client.GetCapabilitiesAsync();
        Console.Error.WriteLine("SCEP-STEPCA caps=" + string.Join(',', caps.Keywords));
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        Assert.NotEmpty(ca.Certificates);

        using var rsa = RSA.Create(2048);
        using IRsaKey key = PrivateKey.FromRsa(rsa);
        byte[] challenge = new byte[] { 0x0C, (byte)StepCaHarness.ScepChallenge.Length }.Concat(System.Text.Encoding.UTF8.GetBytes(StepCaHarness.ScepChallenge)).ToArray();
        CertificateSigningRequest csr = CertificateSigningRequestBuilder.Create(
            new CertificateSigningRequestOptions
            {
                Subject = DistinguishedName.Parse("CN=device-1.example.test"),
                Attributes = [new CsrAttributeInfo("1.2.840.113549.1.9.7", [challenge])],
            },
            X509Signer.FromKey(key));
        ScepResult r;
        try
        {
            r = await client.EnrollAsync(ca, csr, key);
        }
        catch (EnrollmentException e)
        {
            throw new InvalidOperationException(e.Message + "\n" + h.Log, e);
        }

        Assert.True(r.Status == ScepStatus.Success, $"{r.Status} {r.FailInfo}\n{h.Log}");
        Certificate issued = r.Certificates[0];
        Assert.True(issued.PublicKey.Equals(key.PublicKey));
        Assert.True(issued.VerifySignature(ca.Ca.PublicKey).IsValid);

        // step-ca answers GetCert with HTTP 500 (it implements PKCSReq and RenewalReq only); the client reports it as a typed error, never a crash.
        EnrollmentException got = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.GetCertificateAsync(ca, issued.SerialNumber, issued, key));
        Console.Error.WriteLine($"SCEP-STEPCA getcert={got.Failure} http={got.HttpStatus}");

        CertificateSigningRequest csr2 = CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=device-1.example.test"), Attributes = [new CsrAttributeInfo("1.2.840.113549.1.9.7", [challenge])] }, X509Signer.FromKey(key));
        // step-ca takes the challenge again on a renewal request.
        ScepResult renewed = await client.RenewAsync(ca, csr2, issued, key);
        Assert.Equal(ScepStatus.Success, renewed.Status);
        Assert.True(renewed.Certificates[0].PublicKey.Equals(key.PublicKey));
        if (recorder is not null)
        {
            string dir = Environment.GetEnvironmentVariable("ONECRYPTO_RECORD_DIR")!;
            Directory.CreateDirectory(dir);
            File.WriteAllBytes(Path.Combine(dir, "scep-step-ca.exchanges.json"), recorder.Log.ToJson());
        }
    }

    [Fact]
    public async Task WithTheRootPinnedTheSeparateDecrypterIsNamedByTheCaller()
    {
        using StepCaHarness h = StepCaHarness.Start();
        byte[] root = h.Root.ComputeFingerprint(HashAlgorithmName.SHA256);
        using var rsa = RSA.Create(2048);
        using IRsaKey key = PrivateKey.FromRsa(rsa);
        byte[] challenge = [0x0C, (byte)StepCaHarness.ScepChallenge.Length, .. System.Text.Encoding.UTF8.GetBytes(StepCaHarness.ScepChallenge)];
        CertificateSigningRequest csr = CertificateSigningRequestBuilder.Create(
            new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=device-3.example.test"), Attributes = [new CsrAttributeInfo("1.2.840.113549.1.9.7", [challenge])] },
            X509Signer.FromKey(key));

        // The decrypter is self-signed: the pin does not vouch for it, and the elliptic-curve CA cannot take its place.
        var unnamed = new ScepClient(h.ScepUrl);
        ScepCaCertificates ca = await unnamed.GetCaCertificatesAsync(root);
        EnrollmentException refused = await Assert.ThrowsAsync<EnrollmentException>(async () => await unnamed.EnrollAsync(ca, csr, key));
        Assert.Equal(EnrollmentFailure.VerificationFailed, refused.Failure);

        var client = new ScepClient(h.ScepUrl, new ScepOptions { RegistrationAuthoritySha256 = [h.Decrypter.ComputeFingerprint(HashAlgorithmName.SHA256)] });
        ca = await client.GetCaCertificatesAsync(root);
        ScepResult r = await client.EnrollAsync(ca, csr, key);
        Assert.True(r.Status == ScepStatus.Success, $"{r.Status} {r.FailInfo}\n{h.Log}");
        CertificateSigningRequest again = CertificateSigningRequestBuilder.Create(
            new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=device-3.example.test"), Attributes = [new CsrAttributeInfo("1.2.840.113549.1.9.7", [challenge])] },
            X509Signer.FromKey(key));
        Assert.Equal(ScepStatus.Success, (await client.RenewAsync(ca, again, r.Certificates[0], key)).Status);
    }

    [Fact]
    public async Task AWrongChallengeIsRefusedAsAFailureNotAnException()
    {
        using StepCaHarness h = StepCaHarness.Start();
        var client = new ScepClient(h.ScepUrl);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        using var rsa = RSA.Create(2048);
        using IRsaKey key = PrivateKey.FromRsa(rsa);
        byte[] bad = [0x0C, 3, (byte)'n', (byte)'o', (byte)'p'];
        CertificateSigningRequest csr = CertificateSigningRequestBuilder.Create(
            new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=device-2.example.test"), Attributes = [new CsrAttributeInfo("1.2.840.113549.1.9.7", [bad])] },
            X509Signer.FromKey(key));
        ScepResult r = await client.EnrollAsync(ca, csr, key);
        Assert.Equal(ScepStatus.Failure, r.Status);
    }
}

/// <summary>
/// What step-ca sent for GetCACaps and GetCACert, replayed from the recording in <c>testdata/online/enrollment</c>. The enrolment itself is not replayable: a SCEP answer echoes
/// the request's random nonce, so only a live server can complete it.
/// </summary>
public sealed class ScepReplayTests
{
    [Fact]
    public async Task TheRecordedCapabilitiesAndCaCertificatesParse()
    {
        string path = Path.Combine(OneCrypto.Tests.Support.TestFiles.TestData, "online", "enrollment", "scep-step-ca.exchanges.json");
        ExchangeLog log = ExchangeLog.Parse(File.ReadAllBytes(path));
        var replay = new ReplayTransport(log, new ReplayOptions { MatchBody = false, Sequential = true });
        var client = new ScepClient(new Uri(log.Exchanges[0].Uri[..log.Exchanges[0].Uri.IndexOf('?', StringComparison.Ordinal)]), new ScepOptions { Fetcher = new Fetcher(replay, new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }) });
        ScepCapabilities caps = await client.GetCapabilitiesAsync();
        Assert.True(caps.PostPkiOperation && caps.Aes && caps.Sha256 && caps.Renewal);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        Assert.Contains(ca.Certificates, static c => c.BasicConstraints?.IsCA == true);
        Assert.Contains(ca.Certificates, static c => c.PublicKey.KeyAlgorithm == KeyAlgorithm.Rsa);
    }
}
