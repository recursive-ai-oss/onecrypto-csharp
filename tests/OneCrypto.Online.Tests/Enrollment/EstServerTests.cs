using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Our EST client against a published EST test server (RFC 7030 over TLS).</summary>
public sealed class EstServerTests
{
    private static EstClient Client(EstServerHarness h, X509Certificate2? tlsClient = null) =>
        new(h.BaseUrl, new EstOptions { Fetcher = new Fetcher(h.Transport(tlsClient), new FetchOptions { Cache = null }) });

    private static CertificateSigningRequest Csr(ECDsa ec, string cn) =>
        CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=" + cn) }, X509Signer.FromKey(PrivateKey.FromECDsa(ec)));

    [Fact]
    public async Task FetchesTheCaCertificatesAndEnrolsAndReenrols()
    {
        using EstServerHarness h = EstServerHarness.Start();
        IReadOnlyList<Certificate> cas = await Client(h).GetCaCertificatesAsync();
        Assert.Contains(cas, c => c.Subject.ToString().Contains("EST test CA", StringComparison.Ordinal));

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        EstEnrollmentResult first;
        try
        {
            first = await Client(h).EnrollAsync(Csr(ec, "est-device"));
        }
        catch (EnrollmentException e)
        {
            throw new InvalidOperationException($"{e.Message} (HTTP {e.HttpStatus})\n{h.Log}", e);
        }

        Certificate issued = first.Certificate!;
        Assert.True(issued.PublicKey.Equals(PrivateKey.FromECDsa(ec).PublicKey));
        Assert.True(issued.VerifySignature(h.CaCertificate.PublicKey).IsValid);

        // §4.2.2: re-enrolment authenticates with the certificate being renewed.
        using X509Certificate2 clientCert = X509Certificate2.CreateFromPem(issued.ToPem(), ec.ExportPkcs8PrivateKeyPem());
        EstEnrollmentResult again = await Client(h, clientCert).ReenrollAsync(Csr(ec, "est-device"));
        Assert.NotNull(again.Certificate);
        Assert.NotEqual(issued.SerialNumber.ToArray(), again.Certificate!.SerialNumber.ToArray());
    }

    [Fact]
    public async Task TheServerGeneratesTheKeyAndTheCsrAttributesAreReadable()
    {
        using EstServerHarness h = EstServerHarness.Start();
        using var placeholder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        EstServerKeyResult r = await Client(h).GenerateServerKeyAsync(Csr(placeholder, "est-keygen"));
        Assert.NotEmpty(r.PrivateKeyInfo);
        Assert.NotEmpty(r.Certificates);
        // The server picks the key type; whichever it is, the certificate must name the key it sent.
        string kind = r.Certificates[0].PublicKey.KeyAlgorithm.ToString();
        byte[] spki;
        if (kind.Contains("RSA", StringComparison.OrdinalIgnoreCase))
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(r.PrivateKeyInfo, out _);
            spki = rsa.ExportSubjectPublicKeyInfo();
        }
        else
        {
            using var ec = ECDsa.Create();
            ec.ImportPkcs8PrivateKey(r.PrivateKeyInfo, out _);
            spki = ec.ExportSubjectPublicKeyInfo();
        }

        Assert.Equal(r.Certificates[0].PublicKey.Encoded.ToArray(), spki);

        IReadOnlyList<EstCsrAttr> attrs = await Client(h).GetCsrAttributesAsync();
        Assert.NotNull(attrs);
    }
}
