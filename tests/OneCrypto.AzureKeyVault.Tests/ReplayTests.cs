using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using OneCrypto.AzureKeyVault.Tests;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>The recorded session replayed through the SDK's pipeline, and the proof that recordings carry no credential or account identifier.</summary>
public class ReplayTests
{
    private static string SessionsDir([CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "testdata", "azure-key-vault"));

    private static readonly string[] KeptHeaders = ["Content-Type", "Retry-After", "WWW-Authenticate"];
    private static readonly Regex Jwt = new(@"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", RegexOptions.Compiled);
    private static readonly Regex AnyGuid = new("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", RegexOptions.Compiled);

    public static TheoryData<string> Sessions()
    {
        var d = new TheoryData<string>();
        foreach (string f in Directory.GetFiles(SessionsDir(), "*.json"))
        {
            d.Add(Path.GetFileName(f));
        }

        return d;
    }

    [Fact]
    public void ThereIsAtLeastOneRecordedSession() => Assert.NotEmpty(Directory.GetFiles(SessionsDir(), "*.json"));

    [Theory]
    [MemberData(nameof(Sessions))]
    public async Task TheRecordedSessionReplaysThroughTheSdkExactly(string file)
    {
        RecordedSession s = RecordedSession.Load(Path.Combine(SessionsDir(), file));
        var transport = new ReplayTransport(s.Exchanges);
        Uri Id(string name) => new($"https://{Scrubber.AliasHost}/keys/{name}");
        await RecordedScenario.RunAsync(transport, new StaticCredential(), Id(RecordedScenario.RsaAlias), Id(RecordedScenario.EcAlias), Id(RecordedScenario.MissingKey), new Dictionary<string, string>(s.Inputs), generate: false);
        Assert.Equal(0, transport.Remaining);
    }

    [Theory]
    [MemberData(nameof(Sessions))]
    public void ARecordingHoldsNoTokenSecretOrAccountIdentifier(string file)
    {
        string text = File.ReadAllText(Path.Combine(SessionsDir(), file));
        RecordedSession s = RecordedSession.Load(Path.Combine(SessionsDir(), file));

        Assert.DoesNotMatch(new Regex("\"authorization\"\\s*:", RegexOptions.IgnoreCase), text);
        Assert.DoesNotMatch(Jwt, text);
        Assert.DoesNotContain("client_secret", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("access_token", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("x-ms-", text, StringComparison.OrdinalIgnoreCase);

        // Every dashed identifier is the all-zero tenant of the scrubbed sign-in challenge; the vault is the alias and nothing else.
        foreach (Match m in AnyGuid.Matches(text))
        {
            Assert.Equal("00000000-0000-0000-0000-000000000000", m.Value);
        }

        foreach (Exchange e in s.Exchanges)
        {
            Assert.All(e.Headers.Keys, static k => Assert.Contains(k, KeptHeaders));
        }

        Assert.Contains(Scrubber.AliasHost, text, StringComparison.Ordinal);
        Assert.DoesNotMatch(new Regex(@"https://(?!example-vault\.vault\.azure\.net)[a-z0-9-]+\.vault\.azure\.net"), text);
        Assert.DoesNotMatch(new Regex(@"https://(?!login\.microsoftonline\.com/0000)[a-z.]*(microsoftonline|windows)\.[a-z]+/\w"), text);

        // Against the real settings, when they are here: none of them may appear.
        foreach (string name in new[] { "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_KEY_RSA", "AZURE_KEY_EC" })
        {
            if (Environment.GetEnvironmentVariable(name) is { Length: > 5 } value)
            {
                Assert.DoesNotContain(value, text, StringComparison.OrdinalIgnoreCase);
            }
        }

        if (Environment.GetEnvironmentVariable("AZURE_KEYVAULT_URL") is { Length: > 5 } url)
        {
            Assert.DoesNotContain(new Uri(url).Host.Split('.')[0], text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void TheScrubberRemovesCallerIdentifiersFromABodyAndRefusesAToken()
    {
        // A 403 from a vault names the application, object and tenant of the caller in its message.
        const string Forbidden = "{\"error\":{\"code\":\"Forbidden\",\"message\":\"Caller: appid=11111111-2222-3333-4444-555555555555;oid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee;iss=https://sts.windows.net/99999999-8888-7777-6666-555555555555/\"}}";
        Exchange e = Scrubber.Scrub("POST", new Uri("https://myvault.vault.azure.net/keys/k/v/sign?api-version=7.5"), null, 403, [], Forbidden, new Dictionary<string, string>(), "myvault.vault.azure.net");
        Assert.DoesNotContain("11111111", e.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("aaaaaaaa", e.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("99999999", e.Body, StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => Scrubber.Scrub("GET", new Uri("https://myvault.vault.azure.net/keys"), null, 200, [], "{\"debug\":\"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl\"}", new Dictionary<string, string>(), "myvault.vault.azure.net"));
    }

    [Fact]
    public void TheScrubberDropsRequestSecretsAndRewritesWhatItKeeps()
    {
        var aliases = new Dictionary<string, string> { ["real-key"] = "sample-rsa-key" };
        Exchange e = Scrubber.Scrub("GET", new Uri("https://myvault.vault.azure.net/keys/real-key/abc?api-version=7.5"), null, 401,
            [new("WWW-Authenticate", "Bearer authorization=\"https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555\", resource=\"https://vault.azure.net\""),
             new("x-ms-request-id", "secret-ish"), new("Set-Cookie", "a=b"), new("Content-Type", "application/json")],
            "{\"kid\":\"https://myvault.vault.azure.net/keys/real-key/abc\"}", aliases, "myvault.vault.azure.net");
        Assert.Equal("/keys/sample-rsa-key/abc?api-version=7.5", e.Path);
        Assert.Equal("{\"kid\":\"https://example-vault.vault.azure.net/keys/sample-rsa-key/abc\"}", e.Body);
        Assert.Equal(["Content-Type", "WWW-Authenticate"], e.Headers.Keys.Order(StringComparer.Ordinal));
        Assert.DoesNotContain("11111111", e.Headers["WWW-Authenticate"], StringComparison.Ordinal);
        Assert.Contains("00000000-0000-0000-0000-000000000000", e.Headers["WWW-Authenticate"], StringComparison.Ordinal);
    }
}
