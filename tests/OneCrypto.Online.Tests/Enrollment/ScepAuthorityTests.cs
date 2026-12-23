using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Who may answer for the CA in SCEP, and who must have issued the certificate (RFC 8894 §2.1, §2.2, §3).</summary>
public sealed class ScepAuthorityTests
{
    private static readonly Uri Url = new("http://scep.test/scep");

    private static (ScepClient Client, FakeScepServer Server) Make(bool caMayDecrypt = true)
    {
        var server = new FakeScepServer(caMayDecrypt: caMayDecrypt);
        return (new ScepClient(Url, new ScepOptions { Fetcher = new Fetcher(server, new FetchOptions { Cache = null }) }), server);
    }

    private static Task<ScepCaCertificates> Pinned(ScepClient client, FakeScepServer server) =>
        client.GetCaCertificatesAsync(server.Ca.ComputeFingerprint(HashAlgorithmName.SHA256)).AsTask();

    private static (RSA Key, IRsaKeyHolder Holder, CertificateSigningRequest Request) NewRequest()
    {
        var rsa = RSA.Create(2048);
        var holder = new IRsaKeyHolder(rsa);
        return (rsa, holder, CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=scep device") }, X509Signer.FromKey(holder.Key)));
    }

    private sealed class IRsaKeyHolder(RSA rsa)
    {
        public RecursiveAI.OneCrypto.Keys.IRsaKey Key { get; } = RecursiveAI.OneCrypto.Keys.PrivateKey.FromRsa(rsa);
    }

    private static async Task<EnrollmentException> Refused(Func<Task> call)
    {
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(call);
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
        return ex;
    }

    /// <summary>Every operation that reads an answer: enrol, renew, get certificate, get CRL.</summary>
    private static IEnumerable<Func<Task>> Operations(ScepClient client, FakeScepServer server, ScepCaCertificates ca)
    {
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();
        (Certificate current, RSA currentKey) = AuthorityKit.Leaf(null, "current");
        var signer = new IRsaKeyHolder(currentKey);
        yield return async () => await client.EnrollAsync(ca, request, holder.Key);
        yield return async () => await client.RenewAsync(ca, request, current, signer.Key);
        yield return async () => await client.GetCertificateAsync(ca, server.Ca.SerialNumber, current, signer.Key);
        yield return async () => await client.GetCrlAsync(ca, server.Ca.SerialNumber, current, signer.Key);
    }

    [Theory]
    [InlineData(AuthorityKit.CmcRa)]
    [InlineData(AuthorityKit.RequestAgent)]
    public async Task ARegistrationAuthorityOfThePinnedCaAnswersEveryOperation(string purpose)
    {
        (ScepClient client, FakeScepServer server) = Make();
        var authority = new TestCa(server.Authority, X509Signer.FromRsa(server.CaKey, HashAlgorithmName.SHA256));
        (Certificate Certificate, RSA Key) ra = AuthorityKit.Leaf(authority, "scep ra", purpose);
        server.Listed.Add(ra.Certificate);
        server.Responder = ra;
        ScepCaCertificates ca = await Pinned(client, server);
        Assert.Equal(ra.Certificate.Encoded.ToArray(), ca.Recipient.Encoded.ToArray());

        foreach (Func<Task> operation in Operations(client, server, ca))
        {
            await operation();
        }

        server.PendFirst = true;
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();
        (ScepClient pendingClient, _) = (client, server);
        ScepResult pending = await pendingClient.EnrollAsync(ca, request, holder.Key);
        Assert.Equal(ScepStatus.Pending, pending.Status);
        ScepResult issued = await client.PollAsync(pending);
        Assert.Equal(ScepStatus.Success, issued.Status);
        Assert.Equal(request.PublicKey, issued.Certificates[0].PublicKey);
    }

    [Theory]
    [InlineData("self-signed", null, false)]
    [InlineData("another device", null, false)]
    [InlineData("another device", AuthorityKit.ClientAuth, false)]
    [InlineData("expired", AuthorityKit.CmcRa, true)]
    [InlineData("another CA", AuthorityKit.CmcRa, false)]
    public async Task AListedCertificateWithoutTheRoleNeitherAnswersNorReadsTheRequest(string kind, string? purpose, bool expired)
    {
        (ScepClient client, FakeScepServer server) = Make();
        TestCa? issuer = kind switch
        {
            "self-signed" => null,
            "another CA" => AuthorityKit.Root("another"),
            _ => new TestCa(server.Authority, X509Signer.FromRsa(server.CaKey, HashAlgorithmName.SHA256)),
        };
        (Certificate Certificate, RSA Key) other = AuthorityKit.Leaf(issuer, "scep ra", purpose, expired: expired);
        server.Listed.Add(other.Certificate);
        server.Responder = other;
        ScepCaCertificates ca = await Pinned(client, server);
        Assert.Equal(server.Ca.Encoded.ToArray(), ca.Recipient.Encoded.ToArray());

        foreach (Func<Task> operation in Operations(client, server, ca))
        {
            await Refused(operation);
            Assert.Equal(server.Ca.Encoded.ToArray(), server.LastRecipient!.Encoded.ToArray());
        }
    }

    [Fact]
    public async Task TheRefusalNamesTheCertificateTurnedDownAndTheOption()
    {
        (ScepClient client, FakeScepServer server) = Make(caMayDecrypt: false);
        (Certificate Certificate, RSA Key) other = AuthorityKit.Leaf(null, "scep ra");
        server.Listed.Add(other.Certificate);
        ScepCaCertificates ca = await Pinned(client, server);
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();

        EnrollmentException ex = await Refused(async () => await client.EnrollAsync(ca, request, holder.Key));
        Assert.Contains(Convert.ToHexString(other.Certificate.ComputeFingerprint(HashAlgorithmName.SHA256)), ex.Message);
        Assert.Contains("RegistrationAuthoritySha256", ex.Message);
        Assert.Contains("by a channel you trust", ex.Message);
    }

    [Fact]
    public async Task AnIntermediateListedUnderThePinnedRootIssuesAndAuthorisesItsRegistrationAuthority()
    {
        (ScepClient client, FakeScepServer server) = Make();
        var root = new TestCa(server.Authority, X509Signer.FromRsa(server.CaKey, HashAlgorithmName.SHA256));
        TestCa issuing = AuthorityKit.Intermediate(root, "issuing");
        (Certificate Certificate, RSA Key) ra = AuthorityKit.Leaf(issuing, "scep ra", AuthorityKit.CmcRa);
        server.Listed.Add(ra.Certificate);
        server.Listed.Add(issuing.Certificate);
        server.Responder = ra;
        server.Issuer = issuing.Issuance;
        ScepCaCertificates ca = await Pinned(client, server);

        // CertPoll and GetCert name the issuer: the intermediate, listed before the root.
        Assert.Equal(issuing.Certificate.Encoded.ToArray(), ca.Ca.Encoded.ToArray());
        Assert.Equal(ra.Certificate.Encoded.ToArray(), ca.Recipient.Encoded.ToArray());
        foreach (Func<Task> operation in Operations(client, server, ca))
        {
            await operation();
        }

        server.PendFirst = true;
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();
        ScepResult pending = await client.EnrollAsync(ca, request, holder.Key);
        ScepResult issued = await client.PollAsync(pending);
        Assert.Equal(request.PublicKey, issued.Certificates[0].PublicKey);
    }

    [Fact]
    public async Task APendingRequestAcceptsOnlyTheAuthorityWhenPolled()
    {
        (ScepClient client, FakeScepServer server) = Make();
        (Certificate Certificate, RSA Key) other = AuthorityKit.Leaf(null, "scep ra");
        server.Listed.Add(other.Certificate);
        server.PendFirst = true;
        ScepCaCertificates ca = await Pinned(client, server);
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();
        ScepResult pending = await client.EnrollAsync(ca, request, holder.Key);
        Assert.Equal(ScepStatus.Pending, pending.Status);

        server.Responder = other;
        await Refused(async () => await client.PollAsync(pending));
        server.Responder = null;
        Assert.Equal(ScepStatus.Success, (await client.PollAsync(pending)).Status);
    }

    [Fact]
    public async Task ACaThatCannotDecryptIsNotSubstitutedForATurnedDownCertificate()
    {
        (ScepClient client, FakeScepServer server) = Make(caMayDecrypt: false);
        server.Listed.Add(AuthorityKit.Leaf(null, "scep ra").Certificate);
        ScepCaCertificates ca = await Pinned(client, server);
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();

        EnrollmentException ex = await Refused(async () => await client.EnrollAsync(ca, request, holder.Key));
        Assert.Contains("not sent", ex.Message);
        Assert.DoesNotContain(server.Operations, static o => o.EndsWith("PKIOperation", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ACertificateFromAnIntermediateUnderThePinnedCaIsAccepted()
    {
        (ScepClient client, FakeScepServer server) = Make();
        var authority = new TestCa(server.Authority, X509Signer.FromRsa(server.CaKey, HashAlgorithmName.SHA256));
        server.Issuer = AuthorityKit.Intermediate(authority, "issuing").Issuance;
        ScepCaCertificates ca = await Pinned(client, server);
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();

        ScepResult r = await client.EnrollAsync(ca, request, holder.Key);
        // The issued certificate comes first whatever order the answer had.
        Assert.Equal(request.PublicKey, r.Certificates[0].PublicKey);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACertificateFromAnotherCaIsRefused(bool pinned)
    {
        (ScepClient client, FakeScepServer server) = Make();
        server.Issuer = AuthorityKit.Root("another").Issuance;
        ScepCaCertificates ca = pinned ? await Pinned(client, server) : await client.GetCaCertificatesAsync();
        (_, IRsaKeyHolder holder, CertificateSigningRequest request) = NewRequest();
        (Certificate current, RSA currentKey) = AuthorityKit.Leaf(null, "current");
        var signer = new IRsaKeyHolder(currentKey);

        await Refused(async () => await client.EnrollAsync(ca, request, holder.Key));
        await Refused(async () => await client.RenewAsync(ca, request, current, signer.Key));
        await Refused(async () => await client.GetCertificateAsync(ca, server.Issued!.SerialNumber, current, signer.Key));

        server.PendFirst = true;
        (ScepClient second, FakeScepServer other) = Make();
        other.PendFirst = true;
        other.Issuer = server.Issuer;
        ScepCaCertificates otherCa = pinned ? await Pinned(second, other) : await second.GetCaCertificatesAsync();
        ScepResult pending = await second.EnrollAsync(otherCa, request, holder.Key);
        await Refused(async () => await second.PollAsync(pending));
    }
}

/// <summary>Answers that carry no certificate (RFC 8894 §3.3.2).</summary>
public sealed class ScepEmptyReplyTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AFailureOrPendingAnswerWithoutContentIsReadAsSuch(bool failure)
    {
        var server = new FakeScepServer { OmitEmptyContent = true, Refuse = failure, PendFirst = !failure };
        var client = new ScepClient(new Uri("http://scep.test/scep"), new ScepOptions { Fetcher = new Fetcher(server, new FetchOptions { Cache = null }) });
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        RecursiveAI.OneCrypto.Keys.IRsaKey key = RecursiveAI.OneCrypto.Keys.PrivateKey.FromRsa(RSA.Create(2048));

        ScepResult r = await client.EnrollAsync(ca, CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=scep device") }, X509Signer.FromKey(key)), key);

        Assert.Equal(failure ? ScepStatus.Failure : ScepStatus.Pending, r.Status);
    }
}
