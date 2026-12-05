using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>Why an enrolment exchange failed.</summary>
public enum EnrollmentFailure
{
    /// <summary>The request never got an answer (network, TLS, guard, limit or timeout); <see cref="EnrollmentException.Fetch"/> has the detail.</summary>
    Transport = 0,

    /// <summary>The server answered and refused: an ACME problem document, an EST error status, a CMP rejection or a SCEP failure. <see cref="EnrollmentException.Detail"/> says what it said.</summary>
    Rejected = 1,

    /// <summary>The answer is not what the protocol allows: malformed JSON, ASN.1 or CMS, a missing required field or header, a nonce or transaction identifier that does not match.</summary>
    MalformedResponse = 2,

    /// <summary>A bound was reached: too many <c>badNonce</c> retries, a poll that did not finish in time, an order with more identifiers than allowed.</summary>
    LimitExceeded = 3,

    /// <summary>The server does not offer what the call needs (no <c>renewalInfo</c> or <c>revokeCert</c> in the directory, no SCEP POST capability and no GET fallback allowed).</summary>
    NotSupported = 4,

    /// <summary>The server's answer was well-formed, but it failed a check the client makes (the issued certificate does not carry the requested key, the response signature does not verify).</summary>
    VerificationFailed = 5,
}

/// <summary>The one exception the enrolment clients throw for a protocol or transport failure, with the kind in <see cref="Failure"/>.</summary>
public sealed class EnrollmentException : Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="failure">What failed.</param>
    /// <param name="message">A description.</param>
    /// <param name="inner">The cause, if any.</param>
    public EnrollmentException(EnrollmentFailure failure, string message, Exception? inner = null)
        : base(message, inner)
    {
        Failure = failure;
    }

    /// <summary>Creates the exception.</summary>
    public EnrollmentException()
        : this(EnrollmentFailure.MalformedResponse, "enrolment failure")
    {
    }

    /// <summary>Creates the exception.</summary>
    /// <param name="message">A description.</param>
    public EnrollmentException(string message)
        : this(EnrollmentFailure.MalformedResponse, message)
    {
    }

    /// <summary>Creates the exception.</summary>
    /// <param name="message">A description.</param>
    /// <param name="inner">The cause.</param>
    public EnrollmentException(string message, Exception inner)
        : this(EnrollmentFailure.MalformedResponse, message, inner)
    {
    }

    /// <summary>What failed.</summary>
    public EnrollmentFailure Failure { get; }

    /// <summary>The HTTP status of the answer, when there was one.</summary>
    public int? HttpStatus { get; init; }

    /// <summary>The protocol's own name for the failure: an ACME problem <c>type</c> URN, a CMP <c>PKIFailureInfo</c> bit name, a SCEP <c>failInfo</c> code. Null when there is none.</summary>
    public string? ProblemType { get; init; }

    /// <summary>The server's human-readable explanation, as sent. It is untrusted text: do not put it in a trusted UI without escaping.</summary>
    public string? Detail { get; init; }

    /// <summary>The HTTP exchange, when the failure came from one.</summary>
    public FetchResult? Fetch { get; init; }
}

internal static class Base64Url
{
    internal static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static bool TryDecode(string text, out byte[] bytes)
    {
        bytes = [];
        if (text.Length % 4 == 1)
        {
            return false;
        }

        foreach (char c in text)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return false;
            }
        }

        string padded = text.Replace('-', '+').Replace('_', '/');
        padded = padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '=');
        try
        {
            bytes = Convert.FromBase64String(padded);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

/// <summary>Reading JSON that came from a server: every shape problem becomes an <see cref="EnrollmentException"/>, never an <see cref="InvalidOperationException"/> or <see cref="KeyNotFoundException"/>.</summary>
internal static class JsonIn
{
    internal static readonly JsonDocumentOptions Options = new() { MaxDepth = 16, AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow };

    internal static JsonDocument Parse(ReadOnlyMemory<byte> body, string what)
    {
        try
        {
            JsonDocument doc = JsonDocument.Parse(body, Options);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                doc.Dispose();
                throw Bad($"{what} is not a JSON object");
            }

            return doc;
        }
        catch (JsonException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, $"{what} is not valid JSON: {ex.Message}", ex);
        }
    }

    internal static EnrollmentException Bad(string message) => new(EnrollmentFailure.MalformedResponse, message);

    // A server can put bytes that are not UTF-8 inside a JSON string; the reader only notices when the text is read out.
    internal static string Text(JsonElement stringValue)
    {
        try
        {
            return stringValue.GetString() ?? string.Empty;
        }
        catch (InvalidOperationException)
        {
            throw Bad("a JSON string is not valid UTF-8");
        }
    }

    internal static string? String(JsonElement o, string name)
    {
        if (!o.TryGetProperty(name, out JsonElement v) || v.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return v.ValueKind == JsonValueKind.String ? Text(v) : throw Bad($"\"{name}\" is not a string");
    }

    internal static string RequiredString(JsonElement o, string name) =>
        String(o, name) is { Length: > 0 } s ? s : throw Bad($"\"{name}\" is missing");

    internal static bool? Bool(JsonElement o, string name)
    {
        if (!o.TryGetProperty(name, out JsonElement v) || v.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw Bad($"\"{name}\" is not a boolean"),
        };
    }

    internal static DateTimeOffset? Time(JsonElement o, string name)
    {
        string? s = String(o, name);
        if (s is null)
        {
            return null;
        }

        // RFC 8555 §7.1.3: RFC 3339 date-time.
        return DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out DateTimeOffset t)
            ? t
            : throw Bad($"\"{name}\" is not a date-time");
    }

    internal static Uri? Url(JsonElement o, string name)
    {
        string? s = String(o, name);
        if (s is null)
        {
            return null;
        }

        return Uri.TryCreate(s, UriKind.Absolute, out Uri? u) && u.Scheme is "http" or "https" ? u : throw Bad($"\"{name}\" is not an http(s) URL");
    }

    /// <summary>An absolute URI of any scheme, or null when absent or not a URI. For fields that are shown to people and never fetched.</summary>
    internal static Uri? AnyUri(JsonElement o, string name) =>
        o.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String && Uri.TryCreate(Text(v), UriKind.Absolute, out Uri? u) ? u : null;

    /// <summary>A bounded array of strings, or empty when the member is absent.</summary>
    internal static List<string> Strings(JsonElement o, string name, int max = 100)
    {
        var list = new List<string>();
        if (!o.TryGetProperty(name, out JsonElement v) || v.ValueKind == JsonValueKind.Null)
        {
            return list;
        }

        if (v.ValueKind != JsonValueKind.Array)
        {
            throw Bad($"\"{name}\" is not an array");
        }

        foreach (JsonElement e in v.EnumerateArray())
        {
            if (list.Count >= max)
            {
                throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"\"{name}\" has more than {max} entries");
            }

            list.Add(e.ValueKind == JsonValueKind.String ? Text(e) : throw Bad($"\"{name}\" holds a non-string"));
        }

        return list;
    }

    internal static List<JsonElement> Objects(JsonElement o, string name, int max = 100)
    {
        var list = new List<JsonElement>();
        if (!o.TryGetProperty(name, out JsonElement v) || v.ValueKind == JsonValueKind.Null)
        {
            return list;
        }

        if (v.ValueKind != JsonValueKind.Array)
        {
            throw Bad($"\"{name}\" is not an array");
        }

        foreach (JsonElement e in v.EnumerateArray())
        {
            if (list.Count >= max)
            {
                throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"\"{name}\" has more than {max} entries");
            }

            list.Add(e.ValueKind == JsonValueKind.Object ? e : throw Bad($"\"{name}\" holds a non-object"));
        }

        return list;
    }
}

/// <summary>What every enrolment client needs from the fetcher: one place that turns a failed fetch into a typed exception and honours <c>Retry-After</c>.</summary>
internal static class EnrollmentHttp
{
    internal static EnrollmentException TransportFailure(FetchResult fetch, string what) =>
        new(EnrollmentFailure.Transport, $"{what} failed: {fetch.Reason}")
        {
            Fetch = fetch,
            HttpStatus = fetch.StatusCode,
        };

    /// <summary>The <c>Retry-After</c> delay (RFC 9110 §10.2.3), bounded; null when absent or unreadable.</summary>
    internal static TimeSpan? RetryAfter(IReadOnlyList<KeyValuePair<string, string>> headers, DateTimeOffset now, TimeSpan max)
    {
        string? v = HeaderLookup.First(headers, "Retry-After");
        if (v is null)
        {
            return null;
        }

        TimeSpan delay;
        if (int.TryParse(v, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int seconds))
        {
            delay = TimeSpan.FromSeconds(seconds);
        }
        else if (DateTimeOffset.TryParse(v, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out DateTimeOffset at))
        {
            delay = at - now;
        }
        else
        {
            return null;
        }

        return delay < TimeSpan.Zero ? TimeSpan.Zero : delay > max ? max : delay;
    }

    internal static string Utf8(ReadOnlyMemory<byte> body, int max = 512)
    {
        string s = Encoding.UTF8.GetString(body.Span[..Math.Min(body.Length, max * 4)]);
        s = new string([.. s.Where(static c => !char.IsControl(c) || c == ' ')]);
        return s.Length <= max ? s : s[..max];
    }
}
