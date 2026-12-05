// The Azure Key Vault adapter from a published NativeAOT app: open an EC key and sign through the SDK's pipeline, against a transport that plays the
// service's answers for two requests. Prints one line and exits 0 when the signature verifies.
using System.Security.Cryptography;
using System.Text;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;

using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var transport = new CannedService(ec);
var options = new AzureKeyVaultOptions { ConfigureClient = o => o.Transport = transport };
using AzureKeyVaultKey key = await AzureKeyVaultKeys.OpenAsync(new Uri("https://smoke.vault.azure.net/keys/smoke"), new StaticToken(), options);

SignatureSpec spec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA256);
byte[] data = Encoding.UTF8.GetBytes("vault smoke");
byte[] signature = await key.SignAsync(data, spec);
if (!spec.Verify(key.PublicKey, data, signature).IsValid)
{
    Console.Error.WriteLine("the signature does not verify");
    return 1;
}

try
{
    _ = await AzureKeyVaultKeys.OpenAsync(new Uri("https://smoke.vault.azure.net/keys/missing"), new StaticToken(), options);
    return 2;
}
catch (AzureKeyVaultException e) when (e.Outcome == AzureKeyVaultOutcome.KeyNotFound)
{
}

Console.WriteLine("OneCrypto Azure Key Vault AOT smoke: ok");
return 0;

internal sealed class StaticToken : TokenCredential
{
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) => new("smoke", DateTimeOffset.UtcNow.AddHours(1));

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) => new(GetToken(requestContext, cancellationToken));
}

internal sealed class CannedService(ECDsa key) : HttpPipelineTransport
{
    private readonly HttpPipelineTransport _factory = new HttpClientTransport();

    public override Request CreateRequest() => _factory.CreateRequest();

    public override void Process(HttpMessage message) => message.Response = Answer(message);

    public override ValueTask ProcessAsync(HttpMessage message)
    {
        Process(message);
        return ValueTask.CompletedTask;
    }

    private Canned Answer(HttpMessage message)
    {
        string path = message.Request.Uri.Path;
        if (!message.Request.Headers.TryGetValue("Authorization", out _))
        {
            return new Canned(401, "{\"error\":{\"code\":\"Unauthorized\"}}", "WWW-Authenticate", "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\", resource=\"https://vault.azure.net\"");
        }

        if (path.Contains("/missing", StringComparison.Ordinal))
        {
            return new Canned(404, "{\"error\":{\"code\":\"KeyNotFound\",\"message\":\"no such key\"}}");
        }

        string kid = "https://smoke.vault.azure.net/keys/smoke/1";
        if (path.EndsWith("/sign", StringComparison.Ordinal))
        {
            using var ms = new MemoryStream();
            message.Request.Content!.WriteTo(ms, CancellationToken.None);
            string body = Encoding.UTF8.GetString(ms.ToArray());
            int at = body.IndexOf("\"value\":\"", StringComparison.Ordinal) + 9;
            string digest = body[at..body.IndexOf('"', at)];
            byte[] sig = key.SignHash(Convert.FromBase64String(digest.Replace('-', '+').Replace('_', '/') + "="), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return new Canned(200, "{\"kid\":\"" + kid + "\",\"value\":\"" + Base64Url(sig) + "\"}");
        }

        ECParameters p = key.ExportParameters(false);
        return new Canned(200, "{\"key\":{\"kid\":\"" + kid + "\",\"kty\":\"EC\",\"key_ops\":[\"sign\",\"verify\"],\"crv\":\"P-256\",\"x\":\"" + Base64Url(p.Q.X!) + "\",\"y\":\"" + Base64Url(p.Q.Y!) + "\"}}");
    }

    private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

internal sealed class Canned : Response
{
    private readonly Dictionary<string, string> _headers = new() { ["Content-Type"] = "application/json" };
    private readonly int _status;

    public Canned(int status, string body, string? header = null, string? value = null)
    {
        _status = status;
        ContentStream = new MemoryStream(Encoding.UTF8.GetBytes(body));
        if (header is not null)
        {
            _headers[header] = value!;
        }
    }

    public override int Status => _status;

    public override string ReasonPhrase => "smoke";

    public override Stream? ContentStream { get; set; }

    public override string ClientRequestId { get; set; } = "smoke";

    public override void Dispose() => ContentStream?.Dispose();

    protected override bool TryGetHeader(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value) => _headers.TryGetValue(name, out value);

    protected override bool TryGetHeaderValues(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IEnumerable<string>? values)
    {
        bool found = _headers.TryGetValue(name, out string? v);
        values = found ? [v!] : null;
        return found;
    }

    protected override bool ContainsHeader(string name) => _headers.ContainsKey(name);

    protected override IEnumerable<HttpHeader> EnumerateHeaders() => _headers.Select(static h => new HttpHeader(h.Key, h.Value));
}
