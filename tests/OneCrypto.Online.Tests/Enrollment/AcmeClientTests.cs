using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

public sealed class AcmeClientTests
{
    private static readonly Uri Directory = new(FakeAcmeServer.Base + "/directory");

    private static AcmeOptions Options(FakeAcmeServer server) => new()
    {
        Fetcher = new Fetcher(server, new FetchOptions { Cache = null }),
        PollInterval = TimeSpan.Zero,
        MaxWait = TimeSpan.FromSeconds(20),
    };

    private static ISigningKey NewKey() => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);

    private sealed class Captured
    {
        public List<AcmeChallengeSolution> Presented { get; } = [];

        public List<AcmeChallengeSolution> Cleaned { get; } = [];

        public AcmeChallengeResponder Http() => AcmeChallengeResponder.Http01(
            (s, _) =>
            {
                Presented.Add(s);
                return ValueTask.CompletedTask;
            },
            (s, _) =>
            {
                Cleaned.Add(s);
                return ValueTask.CompletedTask;
            });
    }

    [Fact]
    public async Task IssuesACertificateOverHttp01EndToEnd()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        AcmeAccount acct = await client.NewAccountAsync(new AcmeAccountRequest { Contacts = ["mailto:a@example.org"], TermsOfServiceAgreed = true });
        Assert.Equal("valid", acct.Status);
        Assert.Equal(FakeAcmeServer.Base + "/acct/1", acct.Location.AbsoluteUri);

        var captured = new Captured();
        AcmeCertificateResult result = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("a.example.org"), AcmeIdentifier.Dns("b.example.org")], certKey, captured.Http());

        Assert.Equal(2, captured.Presented.Count);
        Assert.Equal(2, captured.Cleaned.Count);
        AcmeChallengeSolution first = captured.Presented[0];
        Assert.Equal("/.well-known/acme-challenge/" + first.Challenge.Token, first.HttpPath);
        Assert.Equal(first.Challenge.Token + "." + client.AccountKeyThumbprint, first.HttpBody);
        Assert.True(result.Chain.EndEntity.PublicKey.Equals(certKey.PublicKey));
        Assert.Equal(2, result.Chain.Certificates.Count);
        Assert.Equal("a.example.org", first.Identifier.Value);
        Assert.Equal(server.LastIssued!.Encoded.ToArray(), result.Chain.EndEntity.Encoded.ToArray());
    }

    [Fact]
    public async Task OffersDns01AndTlsAlpn01MaterialWithoutServingAnything()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        AcmeOrder order = await client.NewOrderAsync([AcmeIdentifier.Dns("example.org")]);
        AcmeAuthorization auth = await client.GetAuthorizationAsync(order.Authorizations[0]);
        AcmeChallenge dns = auth.Challenges.Single(static c => c.Type == "dns-01");
        AcmeChallengeSolution s = client.Solve(auth, dns);
        string keyAuth = dns.Token + "." + Jws.Thumbprint(account.PublicKey);
        Assert.Equal("_acme-challenge.example.org", s.DnsRecordName);
        Assert.Equal(Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(keyAuth))).TrimEnd('=').Replace('+', '-').Replace('/', '_'), s.DnsRecordValue);
        Assert.Equal(SHA256.HashData(Encoding.ASCII.GetBytes(keyAuth)), s.TlsAlpnDigest);
    }

    [Fact]
    public async Task AnAuthorizationForAnIdentifierThatWasNotRequestedIsRefusedBeforeAnythingIsPresented()
    {
        // The identifier ends up in a DNS record name or a hook argument of the caller's responder, so a server must not be able to choose it.
        var server = new FakeAcmeServer { AuthorizationIdentifierOverride = "victim.example.net" };
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        var captured = new Captured();
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await client.ObtainCertificateAsync([AcmeIdentifier.Dns("a.example.org")], certKey, captured.Http()));
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
        Assert.Empty(captured.Presented);
    }

    [Fact]
    public async Task AWildcardNameIsAnsweredByDns01Only()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        var captured = new Captured();
        // The fake marks the authorization wildcard when the order name starts with "*."; an http-only responder then has nothing to answer with.
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await client.ObtainCertificateAsync([AcmeIdentifier.Dns("*.example.org")], certKey, captured.Http()));
        Assert.Equal(EnrollmentFailure.NotSupported, ex.Failure);
        Assert.Empty(captured.Presented);

        var dnsCaptured = new Captured();
        AcmeChallengeResponder dns = AcmeChallengeResponder.Dns01((s, _) =>
        {
            dnsCaptured.Presented.Add(s);
            return ValueTask.CompletedTask;
        });
        // A fresh order (the fake keeps one order); the dns responder is accepted for the same wildcard.
        AcmeCertificateResult result = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("*.example.org")], certKey, dns);
        Assert.Single(dnsCaptured.Presented);
        Assert.Equal("dns-01", dnsCaptured.Presented[0].Challenge.Type);
        Assert.NotNull(result.Chain.EndEntity);
    }

    [Fact]
    public async Task RepeatsARequestWithAFreshNonceAfterBadNonceAndGivesUpAfterTheLimit()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        server.FailNextNonces(2);
        await client.NewAccountAsync();
        Assert.Equal(3, server.Urls.Count(static u => u == "POST " + FakeAcmeServer.Base + "/new-acct"));

        var hostile = new FakeAcmeServer();
        using var client2 = new AcmeClient(Directory, account, Options(hostile));
        hostile.FailNextNonces(100);
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client2.NewAccountAsync());
        Assert.Equal(EnrollmentFailure.LimitExceeded, ex.Failure);
        Assert.Equal("urn:ietf:params:acme:error:badNonce", ex.ProblemType);
    }

    [Fact]
    public async Task ExternalAccountBindingIsSentAndCheckedByTheServer()
    {
        var server = new FakeAcmeServer(eabRequired: true);
        using ISigningKey account = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        AcmeDirectory dir = await client.GetDirectoryAsync();
        Assert.True(dir.ExternalAccountRequired);

        EnrollmentException refused = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.NewAccountAsync());
        Assert.Equal("urn:ietf:params:acme:error:externalAccountRequired", refused.ProblemType);

        AcmeAccount a = await client.NewAccountAsync(new AcmeAccountRequest { ExternalAccountKeyId = FakeAcmeServer.EabKid, ExternalAccountMacKey = FakeAcmeServer.EabKey, TermsOfServiceAgreed = true });
        Assert.Equal("valid", a.Status);
        Assert.Equal(1, server.EabBindings);

        using ISigningKey other = NewKey();
        using var wrong = new AcmeClient(Directory, other, Options(server));
        EnrollmentException bad = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await wrong.NewAccountAsync(new AcmeAccountRequest { ExternalAccountKeyId = FakeAcmeServer.EabKid, ExternalAccountMacKey = RandomNumberGenerator.GetBytes(32) }));
        Assert.Equal(EnrollmentFailure.Rejected, bad.Failure);
    }

    [Fact]
    public async Task AccountKeyRolloverSignsWithTheNewKeyAfterwards()
    {
        var server = new FakeAcmeServer();
        using ISigningKey oldKey = NewKey();
        using ISigningKey newKey = NewKey();
        using var client = new AcmeClient(Directory, oldKey, Options(server));
        await client.NewAccountAsync();
        string before = client.AccountKeyThumbprint;
        await client.ChangeAccountKeyAsync(newKey);
        Assert.NotEqual(before, client.AccountKeyThumbprint);
        Assert.Equal(Jws.Jwk(newKey.PublicKey), server.KeyChangeInnerJwk);

        // The server now verifies against the new key only: this call fails if the client still signed with the old one.
        AcmeAccount a = await client.GetAccountAsync();
        Assert.Equal("valid", a.Status);

        using var stale = new AcmeClient(Directory, oldKey, Options(server));
        stale.UseAccount(a.Location);
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await stale.GetAccountAsync());
        Assert.Equal(EnrollmentFailure.Rejected, ex.Failure);
    }

    [Fact]
    public async Task DeactivationAndAccountLookup()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        using ISigningKey stranger = NewKey();
        using var lookup = new AcmeClient(Directory, stranger, Options(server));
        EnrollmentException none = await Assert.ThrowsAsync<EnrollmentException>(async () => await lookup.NewAccountAsync(new AcmeAccountRequest { OnlyReturnExisting = true }));
        Assert.Equal("urn:ietf:params:acme:error:accountDoesNotExist", none.ProblemType);

        await client.NewAccountAsync();
        Assert.Equal("deactivated", (await client.DeactivateAccountAsync()).Status);
    }

    [Fact]
    public async Task RevokesWithTheAccountOrWithTheCertificateKey()
    {
        foreach (bool withCertKey in new[] { false, true })
        {
            var server = new FakeAcmeServer();
            using ISigningKey account = NewKey();
            using ISigningKey certKey = NewKey();
            using var client = new AcmeClient(Directory, account, Options(server));
            await client.NewAccountAsync();
            AcmeCertificateResult issued = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("r.example.org")], certKey, new Captured().Http());
            await client.RevokeCertificateAsync(issued.Chain.EndEntity, AcmeRevocationReason.KeyCompromise, withCertKey ? certKey : null);
            Assert.True(server.Revoked);
            Assert.Equal("1", server.LastRevokedReason);
        }
    }

    [Fact]
    public async Task RevokingWithTheWrongKeyIsRefusedBeforeAnythingIsSent()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        AcmeCertificateResult issued = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("r.example.org")], certKey, new Captured().Http());
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.RevokeCertificateAsync(issued.Chain.EndEntity, null, account));
        Assert.False(server.Revoked);
    }

    [Fact]
    public async Task ReadsRenewalInformationForTheCertificateIdentifier()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        AcmeCertificateResult issued = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("r.example.org")], certKey, new Captured().Http());
        Certificate cert = issued.Chain.EndEntity;
        AcmeRenewalInfo? info = await client.GetRenewalInfoAsync(cert);
        Assert.NotNull(info);
        Assert.Equal(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero), info.Start);
        Assert.Equal(TimeSpan.FromHours(6), info.RetryAfter);
        string id = AcmeClient.CertificateId(cert);
        Assert.Equal(id, info.CertificateId);
        Assert.Equal(2, id.Split('.').Length);
        Assert.Contains(server.Urls, u => u == "GET " + FakeAcmeServer.Base + "/ari/" + id);
        DateTimeOffset when = info.RenewAt(info.Start.AddDays(-1), 0.5);
        Assert.Equal(info.Start.AddHours(12), when);

        var without = new FakeAcmeServer(renewalInfo: false);
        using var other = new AcmeClient(Directory, account, Options(without));
        Assert.Null(await other.GetRenewalInfoAsync(cert));
    }

    [Fact]
    public async Task DownloadsAlternateChainsWhenAsked()
    {
        var server = new FakeAcmeServer { OfferAlternate = true };
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        AcmeOptions options = new()
        {
            Fetcher = new Fetcher(server, new FetchOptions { Cache = null }),
            PollInterval = TimeSpan.Zero,
            FetchAlternateChains = true,
        };
        using var client = new AcmeClient(Directory, account, options);
        await client.NewAccountAsync();
        AcmeCertificateResult r = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("alt.example.org")], certKey, new Captured().Http());
        Assert.Single(r.AlternateUrls);
        Assert.Single(r.Alternates);
        Assert.Equal(FakeAcmeServer.Base + "/cert/alt", r.AlternateUrls[0].AbsoluteUri);
    }

    [Fact]
    public async Task AnInvalidAuthorizationReportsTheServersProblem()
    {
        var server = new FakeAcmeServer { RejectChallenge = true };
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await client.ObtainCertificateAsync([AcmeIdentifier.Dns("x.example.org")], certKey, new Captured().Http()));
        Assert.Equal(EnrollmentFailure.Rejected, ex.Failure);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", ex.ProblemType);
    }

    [Fact]
    public async Task ACertificateForAnotherKeyIsRefused()
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = NewKey();
        using ISigningKey certKey = NewKey();
        using ISigningKey wanted = NewKey();
        using var client = new AcmeClient(Directory, account, Options(server));
        await client.NewAccountAsync();
        AcmeOrder order = await client.NewOrderAsync([AcmeIdentifier.Dns("k.example.org")]);
        foreach (Uri u in order.Authorizations)
        {
            AcmeAuthorization a = await client.GetAuthorizationAsync(u);
            await client.AnswerChallengeAsync(a.Challenges[0]);
            await client.WaitForAuthorizationAsync(u);
        }

        order = await client.WaitForOrderAsync(order.Url, ["ready"]);
        order = await client.FinalizeAsync(order, AcmeCsr.Create([AcmeIdentifier.Dns("k.example.org")], certKey));
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.DownloadCertificateAsync(order, wanted.PublicKey));
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
    }

    [Theory]
    [InlineData("rsa")]
    [InlineData("p384")]
    [InlineData("ed25519")]
    public async Task OtherAccountKeyTypesSignAcceptableJws(string kind)
    {
        var server = new FakeAcmeServer();
        using ISigningKey account = kind switch
        {
            "rsa" => PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true),
            "p384" => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP384), ownsKey: true),
            _ => PrivateKey.FromEd25519(RecursiveAI.OneCrypto.Primitives.Ed25519PrivateKey.Generate(), ownsKey: true),
        };
        using var client = new AcmeClient(Directory, account, Options(server));
        AcmeAccount a = await client.NewAccountAsync();
        Assert.Equal("valid", a.Status);
        Assert.Equal("valid", (await client.GetAccountAsync()).Status);
    }

    [Fact]
    public async Task KeysACMECannotUseAreRefusedUpFront()
    {
        using ISigningKey mldsa = PrivateKey.FromMlDsaPrivateKey(RecursiveAI.OneCrypto.Primitives.MlDsaPrivateKey.Generate(RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa65), ownsKey: true);
        Assert.Throws<ArgumentException>(() => new AcmeClient(Directory, mldsa));
        await Task.CompletedTask;
    }

    [Fact]
    public void TheRFC7638ThumbprintExample()
    {
        // RFC 7638 §3.1.
        const string n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        Assert.True(Base64Url.TryDecode(n, out byte[] modulus));
        Assert.True(Base64Url.TryDecode("AQAB", out byte[] exponent));
        using var rsa = RSA.Create(new RSAParameters { Modulus = modulus, Exponent = exponent });
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", Jws.Thumbprint(PublicKeyInfo.FromAsymmetricAlgorithm(rsa)));
    }

    [Fact]
    public async Task AServerURLOnAPrivateAddressOfAnotherHostIsNotFetched()
    {
        // The directory lives on a public name; its newNonce points into a private range. The fetcher's guard applies to URLs the server supplies for other hosts.
        var net = new FakeNetwork(req => req.Uri.AbsoluteUri == FakeAcmeServer.Base + "/directory"
            ? Reply.Ok(Encoding.UTF8.GetBytes("{\"newNonce\":\"https://10.0.0.5/nonce\",\"newAccount\":\"https://acme.test/a\",\"newOrder\":\"https://acme.test/o\",\"revokeCert\":\"https://acme.test/r\",\"keyChange\":\"https://acme.test/k\"}"), "application/json")
            : Reply.Code(500));
        using ISigningKey account = NewKey();
        using var client = new AcmeClient(Directory, account, new AcmeOptions { Fetcher = new Fetcher(net, new FetchOptions { Cache = null }) });
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.NewAccountAsync());
        Assert.Equal(EnrollmentFailure.Transport, ex.Failure);
        Assert.Equal(FetchOutcome.AddressBlocked, ex.Fetch!.Outcome);
        Assert.DoesNotContain(net.Requests, static r => r.Uri.Host == "10.0.0.5");
    }

    [Fact]
    public async Task ADirectoryThatIsNotJSONOrLacksResourcesIsATypedError()
    {
        foreach (string body in new[] { "not json", "[]", "{}", "{\"newNonce\":5}", "{\"newNonce\":\"ftp://x/\"}" })
        {
            var net = new FakeNetwork(_ => Reply.Ok(Encoding.UTF8.GetBytes(body), "application/json"));
            using ISigningKey account = NewKey();
            using var client = new AcmeClient(Directory, account, new AcmeOptions { Fetcher = new Fetcher(net, new FetchOptions { Cache = null }) });
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.GetDirectoryAsync());
            Assert.Equal(EnrollmentFailure.MalformedResponse, ex.Failure);
            Assert.False(AcmeDirectory.TryParse(Encoding.UTF8.GetBytes(body), out _));
        }
    }

    [Fact]
    public void HostileJSONShapesNeverEscapeAsOtherExceptions()
    {
        string deep = new string('[', 40) + new string(']', 40);
        foreach (string body in new[] { deep, "{\"status\":1}", "{\"status\":\"pending\",\"identifier\":5}", "{\"suggestedWindow\":{\"start\":\"x\",\"end\":\"y\"}}", "{\"suggestedWindow\":{\"start\":\"2026-01-02T00:00:00Z\",\"end\":\"2026-01-01T00:00:00Z\"}}" })
        {
            Assert.Throws<EnrollmentException>(() => AcmeRenewalInfo.Parse(Encoding.UTF8.GetBytes(body)));
        }

        string manyAuthz = "{\"status\":\"pending\",\"finalize\":\"https://a/f\",\"identifiers\":[],\"authorizations\":[" + string.Join(",", Enumerable.Repeat("\"https://a/x\"", 500)) + "]}";
        using JsonDocument d = JsonDocument.Parse(manyAuthz);
        Assert.Throws<EnrollmentException>(() => AcmeOrder.From(d.RootElement, new Uri("https://a/o")));
        Assert.Throws<EnrollmentException>(() => AcmeCertificateChain.Parse(Encoding.ASCII.GetBytes("no pem here")));
    }

    [Fact]
    public void LinkHeadersWithCommasAndQuotesAreSplitCorrectly()
    {
        var headers = new List<KeyValuePair<string, string>>
        {
            new("Link", "<https://a/one>;rel=\"alternate\", <https://a/two?x=1,2>;title=\"a,b\";rel=\"alternate up\""),
            new("link", "<https://a/index>;rel=\"index\""),
            new("Link", "garbage"),
        };
        IReadOnlyList<Uri> alt = AcmeLinks.Alternates(headers, new Uri("https://a/cert"));
        Assert.Equal(["https://a/one", "https://a/two?x=1,2"], alt.Select(static u => u.AbsoluteUri));
    }
}
