using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

public sealed class EstClientTests
{
    private static readonly Uri Root = new("https://est.test/.well-known/est");

    private static readonly CertificateAuthority Ca = CertificateAuthority.CreateRoot(
        DistinguishedName.Parse("CN=Fake EST CA"), X509Signer.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256)), DateTimeOffset.UtcNow.AddDays(-1), TimeSpan.FromDays(3650));

    private static string B64(byte[] der) => Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks);

    private static Reply Pkcs7(byte[] degenerate) => Reply.Ok(Encoding.ASCII.GetBytes(B64(degenerate)), "application/pkcs7-mime; smime-type=certs-only", ("Content-Transfer-Encoding", "base64"));

    private static CertificateSigningRequest NewCsr(out ISigningKey key)
    {
        var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        key = PrivateKey.FromECDsa(ec, ownsKey: true);
        return CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=est device") }, X509Signer.FromKey(key));
    }

    private static Certificate Issue(CertificateSigningRequest csr) =>
        Ca.Issue(csr, new CertificateIssueOptions { Profile = CertificateProfile.TlsClient, NotBefore = DateTimeOffset.UtcNow.AddMinutes(-1), Validity = TimeSpan.FromDays(30) });

    private static EstClient Client(FakeNetwork net, string? authorization = null) =>
        new(Root, new EstOptions { Fetcher = new Fetcher(net, new FetchOptions { Cache = null }), Authorization = authorization });

    [Fact]
    public async Task FetchesCaCertificatesFromBase64Pkcs7()
    {
        var net = new FakeNetwork(_ => Pkcs7(FakeScepServer.Degenerate([Ca.Certificate], [])));
        IReadOnlyList<Certificate> certs = await Client(net).GetCaCertificatesAsync();
        Assert.Single(certs);
        Assert.Equal("GET https://est.test/.well-known/est/cacerts", net.Requests[0].Method + " " + net.Requests[0].Uri.AbsoluteUri);
    }

    [Fact]
    public async Task EnrolsWithABase64Pkcs10AndChecksTheKey()
    {
        CertificateSigningRequest csr = NewCsr(out ISigningKey key);
        using (key)
        {
            var net = new FakeNetwork(req =>
            {
                Assert.Equal("application/pkcs10", req.Headers.First(static h => h.Key == "Content-Type").Value);
                Assert.Equal("Basic dXNlcjpwYXNz", req.Headers.First(static h => h.Key == "Authorization").Value);
                byte[] der = Convert.FromBase64String(Encoding.ASCII.GetString(req.Body.Span));
                Certificate issued = Issue(CertificateSigningRequest.Parse(der));
                return Pkcs7(FakeScepServer.Degenerate([issued, Ca.Certificate], []));
            });
            EstClient client = Client(net, "Basic dXNlcjpwYXNz");
            EstEnrollmentResult r = await client.EnrollAsync(csr);
            Assert.False(r.IsPending);
            Assert.True(r.Certificate!.PublicKey.Equals(key.PublicKey));
            Assert.EndsWith("/simpleenroll", net.Requests[0].Uri.AbsoluteUri, StringComparison.Ordinal);
            await client.ReenrollAsync(csr);
            Assert.EndsWith("/simplereenroll", net.Requests[1].Uri.AbsoluteUri, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ACertificateForAnotherKeyIsRefused()
    {
        CertificateSigningRequest csr = NewCsr(out ISigningKey key);
        using (key)
        {
            CertificateSigningRequest other = NewCsr(out ISigningKey otherKey);
            using (otherKey)
            {
                var net = new FakeNetwork(_ => Pkcs7(FakeScepServer.Degenerate([Issue(other)], [])));
                EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await Client(net).EnrollAsync(csr));
                Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
            }
        }
    }

    [Fact]
    public async Task A202AnswerIsPendingWithItsRetryAfter()
    {
        CertificateSigningRequest csr = NewCsr(out ISigningKey key);
        using (key)
        {
            var net = new FakeNetwork(_ => new Reply(202, [], ("Retry-After", "120")));
            EstEnrollmentResult r = await Client(net).EnrollAsync(csr);
            Assert.True(r.IsPending);
            Assert.Equal(TimeSpan.FromSeconds(120), r.RetryAfter);
        }
    }

    [Fact]
    public async Task ARefusalCarriesTheStatusAndText()
    {
        CertificateSigningRequest csr = NewCsr(out ISigningKey key);
        using (key)
        {
            var net = new FakeNetwork(_ => new Reply(401, Encoding.ASCII.GetBytes("bad credentials"), ("Content-Type", "text/plain")));
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await Client(net).EnrollAsync(csr));
            Assert.Equal(EnrollmentFailure.Rejected, ex.Failure);
            Assert.Equal(401, ex.HttpStatus);
            Assert.Equal("bad credentials", ex.Detail);
        }
    }

    [Fact]
    public async Task ServerKeyGenerationReadsTheMultipartAnswer()
    {
        CertificateSigningRequest csr = NewCsr(out ISigningKey key);
        using (key)
        {
            using var generated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] pkcs8 = generated.ExportPkcs8PrivateKey();
            Certificate issued = Ca.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(generated), DistinguishedName.Parse("CN=est device"), new CertificateIssueOptions { Profile = CertificateProfile.TlsClient, NotBefore = DateTimeOffset.UtcNow.AddMinutes(-1), Validity = TimeSpan.FromDays(30) });
            string body = "--xyz\r\nContent-Type: application/pkcs8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + B64(pkcs8)
                + "\r\n--xyz\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\nContent-Transfer-Encoding: base64\r\n\r\n" + B64(FakeScepServer.Degenerate([issued], []))
                + "\r\n--xyz--\r\n";
            var net = new FakeNetwork(_ => Reply.Ok(Encoding.ASCII.GetBytes(body), "multipart/mixed; boundary=xyz"));
            EstServerKeyResult r = await Client(net).GenerateServerKeyAsync(csr);
            Assert.Equal(pkcs8, r.PrivateKeyInfo);
            Assert.False(r.WasEncrypted);
            Assert.Equal(issued.Encoded.ToArray(), r.Certificates[0].Encoded.ToArray());
            Assert.EndsWith("/serverkeygen", net.Requests[0].Uri.AbsoluteUri, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ServerKeyGenerationRefusesAnEncryptedKeyWithoutADecryptionKey()
    {
        CertificateSigningRequest csr = NewCsr(out ISigningKey key);
        using (key)
        {
            string body = "--b\r\nContent-Type: application/pkcs7-mime; smime-type=server-generated-key\r\n\r\n" + B64(FakeScepServer.Degenerate([], [])) + "\r\n--b--\r\n";
            var net = new FakeNetwork(_ => Reply.Ok(Encoding.ASCII.GetBytes(body), "multipart/mixed; boundary=b"));
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await Client(net).GenerateServerKeyAsync(csr));
            Assert.Equal(EnrollmentFailure.NotSupported, ex.Failure);
        }
    }

    [Fact]
    public async Task CsrAttributesAreReadAndNoContentMeansNone()
    {
        byte[] attrs = DerWriter.Sequence(DerWriter.Oid("1.2.840.113549.1.9.7"), DerWriter.Sequence(DerWriter.Oid("1.3.132.0.34")), DerWriter.Sequence(DerWriter.Oid("1.2.840.10045.2.1"), DerWriter.Set(DerWriter.Oid("1.3.132.0.34"))));
        var net = new FakeNetwork(_ => Reply.Ok(Encoding.ASCII.GetBytes(B64(attrs)), "application/csrattrs"));
        IReadOnlyList<EstCsrAttr> got = await Client(net).GetCsrAttributesAsync();
        Assert.Equal(["1.2.840.113549.1.9.7", "1.3.132.0.34", "1.2.840.10045.2.1"], got.Select(static a => a.Oid));
        Assert.Single(got[2].Values);

        var none = new FakeNetwork(_ => Reply.Code(204));
        Assert.Empty(await Client(none).GetCsrAttributesAsync());
    }

    [Fact]
    public void HostileBodiesAreTypedErrors()
    {
        Assert.Throws<EnrollmentException>(() => EstClient.ParseCsrAttributes([0x30, 0x05, 0x01]));
        Assert.Throws<EnrollmentException>(() => EstClient.ParseCsrAttributes(DerWriter.Set()));
        Assert.Throws<EnrollmentException>(() => EstClient.ParseCertsOnly(Encoding.ASCII.GetBytes("!!!not base64!!!")));
        Assert.Throws<EnrollmentException>(() => EstClient.ParseCertsOnly(Array.Empty<byte>()));
        Assert.Throws<EnrollmentException>(() => EstClient.ParseCertsOnly(FakeScepServer.Degenerate([], [])));
        byte[] many = FakeScepServer.Degenerate(Enumerable.Repeat(Ca.Certificate, 5), []);
        Assert.Throws<EnrollmentException>(() => EstClient.ParseCertsOnly(many, 3));
        string parts = string.Concat(Enumerable.Repeat("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n", 50)) + "--b--";
        Assert.Throws<EnrollmentException>(() => EstMultipart.Parse("multipart/mixed; boundary=b", Encoding.ASCII.GetBytes(parts), 8));
        Assert.Throws<EnrollmentException>(() => EstMultipart.Parse("text/plain", "x"u8, 8));
    }
}
