#:project ../src/OneCrypto.Online/OneCrypto.Online.csproj

// Task 5: time-stamp a file with an RFC 3161 authority and verify the token.
// Usage: dotnet run samples/05-timestamp.cs -- [file] [https://tsa.example/url tsa-root.pem]
// With no URL it runs against an authority of its own in this process, so it works offline. Only StampAsync touches the network.
using System.Linq;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.X509;

string[] a = [.. args];
byte[] data = a.Length > 0 ? File.ReadAllBytes(a[0]) : "release-1.0.tar.gz contents\n"u8.ToArray();

Fetcher? fetcher = null;
Uri authority;
Certificate root;
if (a.Length >= 3)
{
    authority = new Uri(a[1]);
    root = Crypto.Load(a[2]).Certificates[0];
}
else
{
    // Demo scaffolding: a CA, a time-stamp authority certificate, and a transport that hands requests to the authority in this process.
    using PkiIdentity ca = Pki.CreateCa("Sample CA");
    PkiIdentity tsa = Pki.IssueTimeStamping(ca, "Sample Time-Stamp Authority");
    var authorityHandler = new TimeStampAuthority(new TimeStampAuthorityOptions
    {
        Certificate = tsa.Certificate,
        Signer = X509Signer.FromKey(tsa.SigningKey!),
        DefaultPolicy = "1.2.3.4.5",
        ChainCertificates = [ca.Certificate],
    }, new CounterTimeStampSerialSource(1));
    fetcher = new Fetcher(new LocalTsa(authorityHandler), new FetchOptions { Cache = null });
    authority = new Uri("https://tsa.example.test/");
    root = ca.Certificate;
}

// The two lines.
TimestampResult stamp = await Tsa.StampAsync(data, authority, [root], fetcher);
TimeStampReport check = Tsa.Verify(stamp.Token, data, [root]);

Console.WriteLine($"outcome: {stamp.Outcome}; token {stamp.Token.Length} bytes");
Console.WriteLine($"outcome: {check.Outcome} (revocation of the authority's certificate is not checked offline); the authority says it was {check.GenTime:u}");
Console.WriteLine($"changed data verifies: {Tsa.Verify(stamp.Token, [.. data, (byte)'!'], [root]).Outcome == VerificationOutcome.Valid}");
return stamp.IsGranted && check.Outcome is VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown ? 0 : 1;

sealed class LocalTsa(TimeStampAuthority authority) : ITransport
{
    public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
    {
        byte[] reply = authority.Handle(request.Body, DateTimeOffset.UtcNow).Encoded.ToArray();
        return ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/timestamp-reply")], new MemoryStream(reply)));
    }
}
