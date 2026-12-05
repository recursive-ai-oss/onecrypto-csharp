using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>One request and answer of a recorded session, with credentials and account identifiers scrubbed.</summary>
public sealed class Exchange
{
    public string Method { get; set; } = "";

    /// <summary>Path and query, with the vault's key names replaced by their aliases.</summary>
    public string Path { get; set; } = "";

    public string? Request { get; set; }

    public int Status { get; set; }

    public Dictionary<string, string> Headers { get; set; } = [];

    public string? Body { get; set; }
}

/// <summary>A recorded session: the exchanges in order, plus the fixed inputs the live run generated (for example an OAEP ciphertext) so the replay can send the same bytes.</summary>
public sealed class RecordedSession
{
    public string Description { get; set; } = "";

    public Dictionary<string, string> Inputs { get; set; } = [];

    public List<Exchange> Exchanges { get; set; } = [];

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static RecordedSession Load(string path) => JsonSerializer.Deserialize<RecordedSession>(File.ReadAllText(path), Json)!;

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json) + "\n");
}

/// <summary>
/// Removes what must not be in a committed recording. Request headers are never recorded at all (that is where the access token travels). Of the answer's headers only
/// a short allow-list is kept, and the tenant in a sign-in challenge is replaced. The vault's host and the key names are replaced by fixed aliases.
/// </summary>
public static class Scrubber
{
    public const string AliasHost = "example-vault.vault.azure.net";
    private static readonly string[] KeptHeaders = ["Content-Type", "Retry-After", "WWW-Authenticate"];
    // A JSON Web Token: three base64url parts, the first starting with the encoding of '{"'.
    private static readonly Regex Token = new("eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]{6,}(\\.[A-Za-z0-9_-]*)?", RegexOptions.Compiled);
    private static readonly Regex Guid = new("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", RegexOptions.Compiled);

    public static Exchange Scrub(string method, Uri uri, string? request, int status, IEnumerable<KeyValuePair<string, string>> headers, string? body, IReadOnlyDictionary<string, string> aliases, string realHost)
    {
        string Fix(string s)
        {
            s = s.Replace(realHost, AliasHost, StringComparison.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, string> a in aliases)
            {
                s = s.Replace(a.Key, a.Value, StringComparison.Ordinal);
            }

            // A refusal from the vault names the caller (application, object and tenant identifiers) in its body, and a request or path can carry
            // an identifier too: none of them belongs in a recording.
            s = Guid.Replace(s, "00000000-0000-0000-0000-000000000000");
            if (Token.IsMatch(s))
            {
                throw new InvalidOperationException("The exchange contains something that looks like an access token; nothing was recorded.");
            }

            return s;
        }

        var e = new Exchange
        {
            Method = method,
            Path = Fix(uri.PathAndQuery),
            Request = request is null ? null : Fix(request),
            Status = status,
            Body = body is null ? null : Fix(body),
        };
        foreach (KeyValuePair<string, string> h in headers)
        {
            if (KeptHeaders.Contains(h.Key, StringComparer.OrdinalIgnoreCase))
            {
                // A sign-in challenge names the tenant by its identifier: that is an account identifier, not part of the protocol.
                e.Headers[h.Key] = Fix(h.Value);
            }
        }

        return e;
    }
}

/// <summary>Sends to the real service and records what went over the wire, scrubbed.</summary>
public sealed class RecordingTransport : HttpPipelineTransport
{
    private readonly HttpPipelineTransport _inner = new HttpClientTransport();
    private readonly IReadOnlyDictionary<string, string> _aliases;
    private readonly string _host;

    public RecordingTransport(string realHost, IReadOnlyDictionary<string, string> aliases)
    {
        _host = realHost;
        _aliases = aliases;
    }

    public List<Exchange> Exchanges { get; } = [];

    public override Request CreateRequest() => _inner.CreateRequest();

    public override void Process(HttpMessage message)
    {
        _inner.Process(message);
        Record(message);
    }

    public override async ValueTask ProcessAsync(HttpMessage message)
    {
        await _inner.ProcessAsync(message).ConfigureAwait(false);
        Record(message);
    }

    private void Record(HttpMessage message)
    {
        string? request = null;
        if (message.Request.Content is { } content)
        {
            using var ms = new MemoryStream();
            content.WriteTo(ms, CancellationToken.None);
            request = Encoding.UTF8.GetString(ms.ToArray());
        }

        string? body = null;
        if (message.Response.ContentStream is { } s)
        {
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            byte[] bytes = ms.ToArray();
            body = Encoding.UTF8.GetString(bytes);
            message.Response.ContentStream = new MemoryStream(bytes);
        }

        IEnumerable<KeyValuePair<string, string>> headers = message.Response.Headers.Select(static h => new KeyValuePair<string, string>(h.Name, h.Value));
        Exchanges.Add(Scrubber.Scrub(message.Request.Method.Method, message.Request.Uri.ToUri(), request, message.Response.Status, headers, body, _aliases, _host));
    }
}

/// <summary>Answers from a recorded session, in order, and fails on any request that is not the next recorded one.</summary>
public sealed class ReplayTransport : HttpPipelineTransport
{
    private readonly HttpPipelineTransport _factory = new HttpClientTransport();
    private readonly Queue<Exchange> _queue;

    public ReplayTransport(IEnumerable<Exchange> exchanges) => _queue = new Queue<Exchange>(exchanges);

    public int Remaining => _queue.Count;

    public override Request CreateRequest() => _factory.CreateRequest();

    public override void Process(HttpMessage message)
    {
        if (_queue.Count == 0)
        {
            throw new InvalidOperationException("The replay has no more recorded exchanges.");
        }

        Exchange e = _queue.Dequeue();
        string path = message.Request.Uri.ToUri().PathAndQuery;
        string? request = null;
        if (message.Request.Content is { } content)
        {
            using var ms = new MemoryStream();
            content.WriteTo(ms, CancellationToken.None);
            request = Encoding.UTF8.GetString(ms.ToArray());
        }

        if (!string.Equals(e.Method, message.Request.Method.Method, StringComparison.Ordinal) || e.Path != path || e.Request != request)
        {
            throw new InvalidOperationException($"The replay expected {e.Method} {e.Path} and got {message.Request.Method.Method} {path}.");
        }

        message.Response = new ReplayResponse(e);
    }

    public override ValueTask ProcessAsync(HttpMessage message)
    {
        Process(message);
        return ValueTask.CompletedTask;
    }
}

internal sealed class ReplayResponse : Response
{
    private readonly Exchange _e;

    public ReplayResponse(Exchange e)
    {
        _e = e;
        ContentStream = e.Body is null ? null : new MemoryStream(Encoding.UTF8.GetBytes(e.Body));
    }

    public override int Status => _e.Status;

    public override string ReasonPhrase => _e.Status.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public override Stream? ContentStream { get; set; }

    public override string ClientRequestId { get; set; } = "replay";

    public override void Dispose() => ContentStream?.Dispose();

    protected override bool TryGetHeader(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value) => _e.Headers.TryGetValue(name, out value);

    protected override bool TryGetHeaderValues(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IEnumerable<string>? values)
    {
        bool found = _e.Headers.TryGetValue(name, out string? v);
        values = found ? [v!] : null;
        return found;
    }

    protected override bool ContainsHeader(string name) => _e.Headers.ContainsKey(name);

    protected override IEnumerable<HttpHeader> EnumerateHeaders() => _e.Headers.Select(static h => new HttpHeader(h.Key, h.Value));
}

/// <summary>A token that is never real: replay and the fake vault do not check it.</summary>
public sealed class StaticCredential : TokenCredential
{
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) => new("replay-token", DateTimeOffset.UtcNow.AddHours(1));

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) => new(GetToken(requestContext, cancellationToken));
}
