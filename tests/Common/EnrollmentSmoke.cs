using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;

namespace OneCrypto.Smoke;

/// <summary>
/// The enrolment clients in an app that is trimmed, AOT-compiled or run in the browser: an ACME account created from a replayed directory (the JSON is read without
/// reflection and the request is an ES256 JWS signed with a fresh key), and a SCEP capabilities answer. No socket is opened.
/// </summary>
internal static class EnrollmentSmoke
{
    public static async Task<bool> Run()
    {
        var log = new ExchangeLog();
        log.Exchanges.Add(new RecordedExchange
        {
            Method = "GET",
            Uri = "https://acme.smoke.test/dir",
            Status = 200,
            Headers = [new RecordedHeader { Name = "Content-Type", Value = "application/json" }],
            Body = System.Text.Encoding.UTF8.GetBytes("{\"newNonce\":\"https://acme.smoke.test/nonce\",\"newAccount\":\"https://acme.smoke.test/acct\",\"newOrder\":\"https://acme.smoke.test/order\",\"revokeCert\":\"https://acme.smoke.test/revoke\",\"keyChange\":\"https://acme.smoke.test/key\"}"),
        });
        log.Exchanges.Add(new RecordedExchange
        {
            Method = "GET",
            Uri = "https://acme.smoke.test/nonce",
            Status = 204,
            Headers = [new RecordedHeader { Name = "Replay-Nonce", Value = "c21va2Vub25jZTE" }],
            Body = [],
        });
        log.Exchanges.Add(new RecordedExchange
        {
            Method = "POST",
            Uri = "https://acme.smoke.test/acct",
            Status = 201,
            Headers = [new RecordedHeader { Name = "Content-Type", Value = "application/json" }, new RecordedHeader { Name = "Location", Value = "https://acme.smoke.test/acct/1" }, new RecordedHeader { Name = "Replay-Nonce", Value = "c21va2Vub25jZTI" }],
            Body = System.Text.Encoding.UTF8.GetBytes("{\"status\":\"valid\",\"contact\":[\"mailto:smoke@example.test\"]}"),
        });
        var replay = new ReplayTransport(ExchangeLog.Parse(log.ToJson()), new ReplayOptions { MatchBody = false, Sequential = true });

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec);
        using var client = new AcmeClient(new Uri("https://acme.smoke.test/dir"), key, new AcmeOptions { Fetcher = new Fetcher(replay, new FetchOptions { Cache = null }) });
        AcmeAccount account = await client.NewAccountAsync(new AcmeAccountRequest { Contacts = ["mailto:smoke@example.test"], TermsOfServiceAgreed = true });
        if (account.Status != "valid" || account.Location.AbsoluteUri != "https://acme.smoke.test/acct/1")
        {
            return false;
        }

        ScepCapabilities caps = ScepCapabilities.Parse("POSTPKIOperation\nAES\nSHA-256\nRenewal\n"u8);
        return caps.PostPkiOperation && caps.Aes && caps.Sha256 && caps.Renewal;
    }
}
