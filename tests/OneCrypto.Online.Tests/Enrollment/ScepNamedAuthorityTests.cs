using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>A registration authority certificate the caller names by fingerprint (<see cref="ScepOptions.RegistrationAuthoritySha256"/>).</summary>
public sealed class ScepNamedAuthorityTests
{
    [Fact]
    public async Task ANamedCertificateOutsideItsValidityPeriodIsStillRefused()
    {
        var server = new FakeScepServer(caMayDecrypt: true);
        (Certificate Certificate, RSA Key) ra = AuthorityKit.Leaf(null, "scep decrypter", expired: true);
        server.Listed.Add(ra.Certificate);
        server.Responder = ra;
        var client = new ScepClient(new Uri("http://scep.test/scep"), new ScepOptions
        {
            Fetcher = new Fetcher(server, new FetchOptions { Cache = null }),
            RegistrationAuthoritySha256 = [ra.Certificate.ComputeFingerprint(HashAlgorithmName.SHA256)],
        });
        ScepCaCertificates ca = await client.GetCaCertificatesAsync(server.Ca.ComputeFingerprint(HashAlgorithmName.SHA256));
        IRsaKey own = PrivateKey.FromRsa(RSA.Create(2048));

        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.EnrollAsync(ca, CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=scep device") }, X509Signer.FromKey(own)), own));
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ANamedCertificateWithoutTheRoleAnswers(bool issuedByTheCa)
    {
        var server = new FakeScepServer();
        TestCa? issuer = issuedByTheCa ? new TestCa(server.Authority, X509Signer.FromRsa(server.CaKey, HashAlgorithmName.SHA256)) : null;
        (Certificate Certificate, RSA Key) ra = AuthorityKit.Leaf(issuer, "scep decrypter");
        server.Listed.Add(ra.Certificate);
        server.Responder = ra;
        var client = new ScepClient(new Uri("http://scep.test/scep"), new ScepOptions
        {
            Fetcher = new Fetcher(server, new FetchOptions { Cache = null }),
            RegistrationAuthoritySha256 = [ra.Certificate.ComputeFingerprint(HashAlgorithmName.SHA256)],
        });
        ScepCaCertificates ca = await client.GetCaCertificatesAsync(server.Ca.ComputeFingerprint(HashAlgorithmName.SHA256));
        var key = RSA.Create(2048);
        IRsaKey own = PrivateKey.FromRsa(key);

        ScepResult r = await client.EnrollAsync(ca, CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=scep device") }, X509Signer.FromKey(own)), own);
        Assert.Equal(ScepStatus.Success, r.Status);
        Assert.Equal(ra.Certificate.Encoded.ToArray(), server.LastRecipient!.Encoded.ToArray());
    }
}
