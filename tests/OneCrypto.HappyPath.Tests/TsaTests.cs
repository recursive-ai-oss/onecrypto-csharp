using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace OneCrypto.HappyPath.Tests;

public class TsaTests
{
    private static readonly byte[] Data = "release-1.0.tar.gz contents\n"u8.ToArray();

    private static (PkiIdentity Ca, PkiIdentity Tsa, Fetcher Fetcher, LocalTsaTransport Transport) World(CryptoPolicy? policy = null)
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PkiIdentity ca = Pki.CreateCa("Test CA", policy, time);
        PkiIdentity tsa = Pki.IssueTimeStamping(ca, "Test TSA", policy, time);
        var transport = new LocalTsaTransport(Kit.Authority(ca, tsa, policy), TimeProvider.System);
        return (ca, tsa, new Fetcher(transport, new FetchOptions { Cache = null }), transport);
    }

    [Fact]
    public async Task StampAndVerifyRoundTripAndMatchTheLayeredClient()
    {
        (PkiIdentity ca, PkiIdentity tsa, Fetcher fetcher, LocalTsaTransport transport) = World();
        using (ca)
        using (tsa)
        {
            TimestampResult result = await Tsa.StampAsync(Data, new Uri("https://tsa.example.test/"), [ca.Certificate], fetcher);
            Assert.True(result.IsGranted, result.Reason);
            Assert.Equal(VerificationOutcome.RevocationUnknown, result.Report!.Outcome);
            Assert.Equal(1, transport.Requests);

            // The same request through the layered client: SHA-256 under Standard, a nonce, certReq.
            TimestampResult layered = await new TsaClient(fetcher).StampAsync(new Uri("https://tsa.example.test/"), Data, System.Security.Cryptography.HashAlgorithmName.SHA256);
            Assert.True(layered.IsGranted);
            Assert.Equal(result.Request!.HashAlgorithm.Oid, layered.Request!.HashAlgorithm.Oid);
            Assert.Equal(result.Request.MessageImprint.ToArray(), layered.Request.MessageImprint.ToArray());

            TimeStampReport check = Tsa.Verify(result.Token, Data, [ca.Certificate]);
            Assert.Equal(VerificationOutcome.RevocationUnknown, check.Outcome);
            Assert.DoesNotContain(check.Checks, static c => c.Status is CmsCheckStatus.Failed);
            Assert.True(check.Checks.All(static c => c.Status is not (CmsCheckStatus.Failed or CmsCheckStatus.Unsupported)), string.Join("; ", check.Checks.Where(static c => c.Status is CmsCheckStatus.Failed).Select(static c => c.Rule + ": " + c.Reason)));
            Assert.NotEqual(CmsCheckStatus.Failed, check.Find("trust")!.Status);
            Assert.Contains("revocation", check.Find("trust")!.Reason, StringComparison.OrdinalIgnoreCase);
            Assert.False(Tsa.Verify(result.Token, [.. Data, (byte)'!'], [ca.Certificate]).IsValid);
            Assert.Equal(VerificationOutcome.RevocationUnknown, (await Tsa.VerifyAsync(result.Token, new MemoryStream(Data), [ca.Certificate])).Outcome);

            // A whole response verifies as well as the bare token.
            Assert.Equal(VerificationOutcome.RevocationUnknown, Tsa.Verify(result.Response!.Encoded, Data, [ca.Certificate]).Outcome);
        }
    }

    [Fact]
    public async Task AStreamIsHashedNotBuffered()
    {
        (PkiIdentity ca, PkiIdentity tsa, Fetcher fetcher, _) = World();
        using (ca)
        using (tsa)
        {
            TimestampResult result = await Tsa.StampAsync(new MemoryStream(Data), new Uri("https://tsa.example.test/"), [ca.Certificate], fetcher);
            Assert.Equal(VerificationOutcome.RevocationUnknown, Tsa.Verify(result.Token, Data, [ca.Certificate]).Outcome);
        }
    }

    [Fact]
    public async Task TheHashFollowsThePolicy()
    {
        (PkiIdentity ca, PkiIdentity tsa, Fetcher fetcher, _) = World(CryptoPolicy.Cnsa2);
        using (ca)
        using (tsa)
        {
            TimestampResult result = await Tsa.StampAsync(Data, new Uri("https://tsa.example.test/"), [ca.Certificate], fetcher, CryptoPolicy.Cnsa2);
            Assert.True(result.IsGranted, result.Reason);
            Assert.Equal("2.16.840.1.101.3.4.2.2", result.Request!.HashAlgorithm.Oid);
            Assert.Equal(VerificationOutcome.RevocationUnknown, Tsa.Verify(result.Token, Data, [ca.Certificate], CryptoPolicy.Cnsa2).Outcome);
        }
    }

    [Fact]
    public async Task AnUnreachableAuthorityIsAnOutcomeNotACrash()
    {
        var fetcher = new Fetcher(new Refusing(), new FetchOptions { Cache = null });
        TimestampResult result = await Tsa.StampAsync(Data, new Uri("https://tsa.example.test/"), fetcher: fetcher);
        Assert.False(result.IsGranted);
        Assert.NotEqual(TimestampOutcome.Granted, result.Outcome);
    }

    [Fact]
    public void GarbageIsATypedError()
    {
        Assert.Throws<TimeStampParseException>(() => Tsa.Verify(new byte[] { 1, 2, 3 }, Data));
    }

    private sealed class Refusing : ITransport
    {
        public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken) =>
            throw new TransportException(TransportFailure.Connect, "down");
    }
}
