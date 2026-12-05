using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>The EST sessions that run twice: against the EST test server (recording them) and against the recording (replaying them offline). Both use the generated test keys.</summary>
internal static class EstScenarios
{
    private static CertificateSigningRequest Csr(ISigningKey key, string cn) =>
        CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=" + cn) }, X509Signer.FromKey(key));

    public static async Task EnrollAndReenrollAsync(Func<X509Certificate2?, EstClient> clientFor)
    {
        using ISigningKey key = TestKeys.Load("cert");
        IReadOnlyList<Certificate> cas = await clientFor(null).GetCaCertificatesAsync();
        Assert.Contains(cas, static c => c.Subject.ToString().Contains("EST test CA", StringComparison.Ordinal));

        EstEnrollmentResult first = await clientFor(null).EnrollAsync(Csr(key, "est-device"));
        Certificate issued = first.Certificate!;
        Assert.True(issued.PublicKey.Equals(key.PublicKey));

        // RFC 7030 §4.2.2: re-enrolment authenticates with the certificate being renewed.
        using X509Certificate2 clientCert = X509Certificate2.CreateFromPem(issued.ToPem(), TestKeys.Pem("cert"));
        EstEnrollmentResult again = await clientFor(clientCert).ReenrollAsync(Csr(key, "est-device"));
        Assert.NotNull(again.Certificate);
        Assert.NotEqual(issued.SerialNumber.ToArray(), again.Certificate!.SerialNumber.ToArray());
    }

    public static async Task ServerKeyGenerationAsync(Func<X509Certificate2?, EstClient> clientFor)
    {
        using ISigningKey placeholder = TestKeys.Load("other");
        EstServerKeyResult r = await clientFor(null).GenerateServerKeyAsync(Csr(placeholder, "est-keygen"));
        Assert.NotEmpty(r.PrivateKeyInfo);
        Assert.NotEmpty(r.Certificates);

        // The server picks the key type; whichever it is, the certificate must name the key it sent.
        byte[] spki;
        if (r.Certificates[0].PublicKey.KeyAlgorithm == KeyAlgorithm.Rsa)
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
        Assert.NotNull(await clientFor(null).GetCsrAttributesAsync());
    }
}
