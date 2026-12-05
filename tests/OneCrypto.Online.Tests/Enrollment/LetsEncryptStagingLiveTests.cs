using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online.Enrollment;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>
/// The Let's Encrypt staging service, opt-in (<c>ONECRYPTO_ONLINE_LIVE=1</c>, never in CI). It makes one throwaway account, one order for a name nobody here controls,
/// reads the authorization to see which challenges the CA offers, and deactivates the account. Completing an order needs a public name and a challenge answer (a web
/// server on port 80 or a DNS zone), which a test host does not have.
/// </summary>
public sealed class LetsEncryptStagingLiveTests
{
    [Fact]
    public async Task AnAccountAnOrderAndTheChallengesTheCaOffers()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("ONECRYPTO_ONLINE_LIVE") == "1", "set ONECRYPTO_ONLINE_LIVE=1 to talk to Let's Encrypt staging");
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec);
        using var client = new AcmeClient(Acme.LetsEncryptStaging, key);
        AcmeDirectory dir = await client.GetDirectoryAsync();
        Assert.NotNull(dir.NewOrder);
        AcmeAccount account = await client.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true });
        Assert.Equal("valid", account.Status);
        try
        {
            AcmeOrder order = await client.NewOrderAsync([AcmeIdentifier.Dns("onecrypto-live-check.org")]);
            Assert.Equal("pending", order.Status);
            AcmeAuthorization authz = await client.GetAuthorizationAsync(order.Authorizations[0]);
            Assert.Contains(authz.Challenges, static c => c.Type == "http-01");
            Assert.Contains(authz.Challenges, static c => c.Type == "dns-01");
            Console.Error.WriteLine("LE-STAGING challenges=" + string.Join(',', authz.Challenges.Select(static c => c.Type)) + " ari=" + (dir.RenewalInfo is not null));
        }
        finally
        {
            await client.DeactivateAccountAsync();
        }
    }
}
