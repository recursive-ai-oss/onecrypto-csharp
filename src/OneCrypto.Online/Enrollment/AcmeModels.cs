using System.Text.Json;
using RecursiveAI.OneCrypto.Pem;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>An ACME server's directory (RFC 8555 §7.1.1) with the extensions this client uses.</summary>
public sealed class AcmeDirectory
{
    internal AcmeDirectory(Uri newNonce, Uri newAccount, Uri newOrder, Uri revokeCert, Uri keyChange)
    {
        NewNonce = newNonce;
        NewAccount = newAccount;
        NewOrder = newOrder;
        RevokeCert = revokeCert;
        KeyChange = keyChange;
    }

    /// <summary>Where to get a fresh anti-replay nonce.</summary>
    public Uri NewNonce { get; }

    /// <summary>Where accounts are created.</summary>
    public Uri NewAccount { get; }

    /// <summary>Where orders are created.</summary>
    public Uri NewOrder { get; }

    /// <summary>Where certificates are revoked.</summary>
    public Uri RevokeCert { get; }

    /// <summary>Where an account key change is posted.</summary>
    public Uri KeyChange { get; }

    /// <summary>The pre-authorization resource (RFC 8555 §7.4.1), absent on most servers.</summary>
    public Uri? NewAuthz { get; internal set; }

    /// <summary>The ACME renewal information resource (RFC 9773), absent when the server does not offer it.</summary>
    public Uri? RenewalInfo { get; internal set; }

    /// <summary>The terms of service URL from <c>meta</c>.</summary>
    public Uri? TermsOfService { get; internal set; }

    /// <summary>The CA's website from <c>meta</c>.</summary>
    public Uri? Website { get; internal set; }

    /// <summary>True when <c>meta.externalAccountRequired</c> says new accounts need an external account binding (RFC 8555 §7.3.4).</summary>
    public bool ExternalAccountRequired { get; internal set; }

    /// <summary>The CAA identities the CA validates against (<c>meta.caaIdentities</c>).</summary>
    public IReadOnlyList<string> CaaIdentities { get; internal set; } = [];

    /// <summary>Parses the body of a directory response.</summary>
    /// <param name="json">The JSON.</param>
    /// <returns>The directory.</returns>
    /// <exception cref="EnrollmentException">The JSON is malformed or lacks a required resource (<see cref="EnrollmentFailure.MalformedResponse"/>).</exception>
    public static AcmeDirectory Parse(ReadOnlyMemory<byte> json)
    {
        using JsonDocument doc = JsonIn.Parse(json, "the ACME directory");
        JsonElement r = doc.RootElement;
        Uri Need(string name) => JsonIn.Url(r, name) ?? throw JsonIn.Bad($"the directory has no \"{name}\"");
        var d = new AcmeDirectory(Need("newNonce"), Need("newAccount"), Need("newOrder"), Need("revokeCert"), Need("keyChange"))
        {
            NewAuthz = JsonIn.Url(r, "newAuthz"),
            RenewalInfo = JsonIn.Url(r, "renewalInfo"),
        };
        if (r.TryGetProperty("meta", out JsonElement meta) && meta.ValueKind == JsonValueKind.Object)
        {
            // Informational and never fetched, so any absolute URI is fine (Pebble sends a data: URI for its terms).
            d.TermsOfService = JsonIn.AnyUri(meta, "termsOfService");
            d.Website = JsonIn.AnyUri(meta, "website");
            d.ExternalAccountRequired = JsonIn.Bool(meta, "externalAccountRequired") ?? false;
            d.CaaIdentities = JsonIn.Strings(meta, "caaIdentities");
        }

        return d;
    }

    /// <summary>Parses a directory, returning false instead of throwing.</summary>
    /// <param name="json">The JSON.</param>
    /// <param name="directory">The directory when true.</param>
    public static bool TryParse(ReadOnlyMemory<byte> json, out AcmeDirectory? directory)
    {
        try
        {
            directory = Parse(json);
            return true;
        }
        catch (EnrollmentException)
        {
            directory = null;
            return false;
        }
    }
}

/// <summary>An identifier an order or authorization is for (RFC 8555 §9.7.7, RFC 8738).</summary>
/// <param name="Type"><c>dns</c> or <c>ip</c>.</param>
/// <param name="Value">The DNS name or the textual IP address.</param>
public sealed record AcmeIdentifier(string Type, string Value)
{
    /// <summary>A DNS name, including a wildcard such as <c>*.example.com</c>.</summary>
    public static AcmeIdentifier Dns(string name) => new("dns", name);

    /// <summary>An IP address (RFC 8738).</summary>
    public static AcmeIdentifier Ip(string address) => new("ip", address);
}

/// <summary>An ACME problem document (RFC 7807 as RFC 8555 §6.7 uses it).</summary>
public sealed class AcmeProblem
{
    /// <summary>The problem type, normally a URN such as <c>urn:ietf:params:acme:error:badNonce</c>.</summary>
    public string Type { get; internal set; } = "about:blank";

    /// <summary>The server's explanation. Untrusted text.</summary>
    public string Detail { get; internal set; } = string.Empty;

    /// <summary>The HTTP status the problem carries, 0 when absent.</summary>
    public int Status { get; internal set; }

    /// <summary>The identifier a subproblem is about, when this is a subproblem (RFC 8555 §6.7.1).</summary>
    public AcmeIdentifier? Identifier { get; internal set; }

    /// <summary>Per-identifier subproblems.</summary>
    public IReadOnlyList<AcmeProblem> Subproblems { get; internal set; } = [];

    /// <summary>True when <see cref="Type"/> is the given short name under <c>urn:ietf:params:acme:error:</c>.</summary>
    public bool Is(string shortName) => Type == "urn:ietf:params:acme:error:" + shortName;

    internal static AcmeProblem From(JsonElement o, int depth = 0)
    {
        var p = new AcmeProblem
        {
            Type = JsonIn.String(o, "type") ?? "about:blank",
            Detail = JsonIn.String(o, "detail") ?? string.Empty,
        };
        if (o.TryGetProperty("status", out JsonElement s) && s.ValueKind == JsonValueKind.Number && s.TryGetInt32(out int status))
        {
            p.Status = status;
        }

        if (o.TryGetProperty("identifier", out JsonElement id) && id.ValueKind == JsonValueKind.Object)
        {
            p.Identifier = new AcmeIdentifier(JsonIn.String(id, "type") ?? string.Empty, JsonIn.String(id, "value") ?? string.Empty);
        }

        if (depth < 1)
        {
            p.Subproblems = [.. JsonIn.Objects(o, "subproblems", 100).Select(e => From(e, depth + 1))];
        }

        return p;
    }

    /// <summary>Reads a problem document, returning a generic problem when the body is not one.</summary>
    internal static AcmeProblem Read(ReadOnlyMemory<byte> body)
    {
        try
        {
            using JsonDocument doc = JsonIn.Parse(body, "the problem document");
            return From(doc.RootElement);
        }
        catch (EnrollmentException)
        {
            return new AcmeProblem { Detail = EnrollmentHttp.Utf8(body) };
        }
    }
}

/// <summary>The state of an account object (RFC 8555 §7.1.2).</summary>
public sealed class AcmeAccount
{
    /// <summary>The account URL, which is also the key id (<c>kid</c>) of every later request.</summary>
    public Uri Location { get; internal set; } = null!;

    /// <summary><c>valid</c>, <c>deactivated</c> or <c>revoked</c>.</summary>
    public string Status { get; internal set; } = string.Empty;

    /// <summary>The contact URLs (<c>mailto:</c>).</summary>
    public IReadOnlyList<string> Contacts { get; internal set; } = [];

    /// <summary>The URL listing the account's orders, when the server gives one.</summary>
    public Uri? Orders { get; internal set; }

    /// <summary>True when the account agreed to the terms of service.</summary>
    public bool TermsOfServiceAgreed { get; internal set; }

    internal static AcmeAccount From(JsonElement o, Uri location) => new()
    {
        Location = location,
        Status = JsonIn.String(o, "status") ?? string.Empty,
        Contacts = JsonIn.Strings(o, "contact"),
        Orders = JsonIn.Url(o, "orders"),
        TermsOfServiceAgreed = JsonIn.Bool(o, "termsOfServiceAgreed") ?? false,
    };
}

/// <summary>A challenge of an authorization (RFC 8555 §8).</summary>
public sealed class AcmeChallenge
{
    /// <summary>The challenge type: <c>http-01</c>, <c>dns-01</c>, <c>tls-alpn-01</c> or another the server offers.</summary>
    public string Type { get; internal set; } = string.Empty;

    /// <summary>The URL the client posts to say it is ready.</summary>
    public Uri Url { get; internal set; } = null!;

    /// <summary><c>pending</c>, <c>processing</c>, <c>valid</c> or <c>invalid</c>.</summary>
    public string Status { get; internal set; } = string.Empty;

    /// <summary>The token (base64url, RFC 8555 §8.1).</summary>
    public string Token { get; internal set; } = string.Empty;

    /// <summary>The error the server recorded when validation failed.</summary>
    public AcmeProblem? Error { get; internal set; }

    /// <summary>When the server validated it.</summary>
    public DateTimeOffset? Validated { get; internal set; }

    internal static AcmeChallenge From(JsonElement o) => new()
    {
        Type = JsonIn.RequiredString(o, "type"),
        Url = JsonIn.Url(o, "url") ?? throw JsonIn.Bad("a challenge has no url"),
        Status = JsonIn.String(o, "status") ?? "pending",
        Token = JsonIn.String(o, "token") ?? string.Empty,
        Validated = JsonIn.Time(o, "validated"),
        Error = o.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.Object ? AcmeProblem.From(e) : null,
    };
}

/// <summary>An authorization object (RFC 8555 §7.1.4).</summary>
public sealed class AcmeAuthorization
{
    /// <summary>The authorization's URL.</summary>
    public Uri Url { get; internal set; } = null!;

    /// <summary>The identifier it is for. For a wildcard name this is the base name and <see cref="Wildcard"/> is true.</summary>
    public AcmeIdentifier Identifier { get; internal set; } = null!;

    /// <summary><c>pending</c>, <c>valid</c>, <c>invalid</c>, <c>deactivated</c>, <c>expired</c> or <c>revoked</c>.</summary>
    public string Status { get; internal set; } = string.Empty;

    /// <summary>When the authorization expires.</summary>
    public DateTimeOffset? Expires { get; internal set; }

    /// <summary>True for the authorization of a wildcard name.</summary>
    public bool Wildcard { get; internal set; }

    /// <summary>The challenges on offer; satisfying any one of them validates the identifier.</summary>
    public IReadOnlyList<AcmeChallenge> Challenges { get; internal set; } = [];

    internal static AcmeAuthorization From(JsonElement o, Uri url)
    {
        if (!o.TryGetProperty("identifier", out JsonElement id) || id.ValueKind != JsonValueKind.Object)
        {
            throw JsonIn.Bad("an authorization has no identifier");
        }

        return new AcmeAuthorization
        {
            Url = url,
            Identifier = new AcmeIdentifier(JsonIn.RequiredString(id, "type"), JsonIn.RequiredString(id, "value")),
            Status = JsonIn.RequiredString(o, "status"),
            Expires = JsonIn.Time(o, "expires"),
            Wildcard = JsonIn.Bool(o, "wildcard") ?? false,
            Challenges = [.. JsonIn.Objects(o, "challenges", 20).Select(AcmeChallenge.From)],
        };
    }
}

/// <summary>An order object (RFC 8555 §7.1.3).</summary>
public sealed class AcmeOrder
{
    /// <summary>The order's URL (the <c>Location</c> of its creation).</summary>
    public Uri Url { get; internal set; } = null!;

    /// <summary><c>pending</c>, <c>ready</c>, <c>processing</c>, <c>valid</c> or <c>invalid</c>.</summary>
    public string Status { get; internal set; } = string.Empty;

    /// <summary>When the order expires.</summary>
    public DateTimeOffset? Expires { get; internal set; }

    /// <summary>The identifiers the certificate is for.</summary>
    public IReadOnlyList<AcmeIdentifier> Identifiers { get; internal set; } = [];

    /// <summary>The authorization URLs to satisfy.</summary>
    public IReadOnlyList<Uri> Authorizations { get; internal set; } = [];

    /// <summary>Where the CSR is posted.</summary>
    public Uri FinalizeUrl { get; internal set; } = null!;

    /// <summary>Where the certificate is downloaded once the order is <c>valid</c>.</summary>
    public Uri? CertificateUrl { get; internal set; }

    /// <summary>The requested validity start (RFC 8555 §7.1.3), when set.</summary>
    public DateTimeOffset? NotBefore { get; internal set; }

    /// <summary>The requested validity end, when set.</summary>
    public DateTimeOffset? NotAfter { get; internal set; }

    /// <summary>The error the server recorded for an <c>invalid</c> order.</summary>
    public AcmeProblem? Error { get; internal set; }

    /// <summary>The certificate identifier this order replaces (RFC 9773 §5), when it is a renewal.</summary>
    public string? Replaces { get; internal set; }

    internal static AcmeOrder From(JsonElement o, Uri url)
    {
        var ids = new List<AcmeIdentifier>();
        foreach (JsonElement e in JsonIn.Objects(o, "identifiers", 100))
        {
            ids.Add(new AcmeIdentifier(JsonIn.RequiredString(e, "type"), JsonIn.RequiredString(e, "value")));
        }

        return new AcmeOrder
        {
            Url = url,
            Status = JsonIn.RequiredString(o, "status"),
            Expires = JsonIn.Time(o, "expires"),
            Identifiers = ids,
            Authorizations = [.. JsonIn.Strings(o, "authorizations").Select(static s => Uri.TryCreate(s, UriKind.Absolute, out Uri? u) && u.Scheme is "http" or "https" ? u : throw JsonIn.Bad("an authorization URL is not an http(s) URL"))],
            FinalizeUrl = JsonIn.Url(o, "finalize") ?? throw JsonIn.Bad("an order has no finalize URL"),
            CertificateUrl = JsonIn.Url(o, "certificate"),
            NotBefore = JsonIn.Time(o, "notBefore"),
            NotAfter = JsonIn.Time(o, "notAfter"),
            Replaces = JsonIn.String(o, "replaces"),
            Error = o.TryGetProperty("error", out JsonElement e2) && e2.ValueKind == JsonValueKind.Object ? AcmeProblem.From(e2) : null,
        };
    }
}

/// <summary>A suggested renewal window (RFC 9773 §4.2).</summary>
public sealed class AcmeRenewalInfo
{
    /// <summary>The start of the window in which renewal is suggested.</summary>
    public DateTimeOffset Start { get; internal set; }

    /// <summary>The end of the window.</summary>
    public DateTimeOffset End { get; internal set; }

    /// <summary>A page explaining an early window, if the server gave one.</summary>
    public Uri? ExplanationUrl { get; internal set; }

    /// <summary>How long the server asks clients to wait before asking again (<c>Retry-After</c>), if it said.</summary>
    public TimeSpan? RetryAfter { get; internal set; }

    /// <summary>The certificate identifier asked about.</summary>
    public string CertificateId { get; internal set; } = string.Empty;

    /// <summary>Parses a renewal-information body.</summary>
    /// <param name="json">The JSON.</param>
    /// <exception cref="EnrollmentException">The body is malformed or the window is missing or inverted.</exception>
    public static AcmeRenewalInfo Parse(ReadOnlyMemory<byte> json)
    {
        using JsonDocument doc = JsonIn.Parse(json, "the renewal information");
        if (!doc.RootElement.TryGetProperty("suggestedWindow", out JsonElement w) || w.ValueKind != JsonValueKind.Object)
        {
            throw JsonIn.Bad("the renewal information has no suggestedWindow");
        }

        DateTimeOffset start = JsonIn.Time(w, "start") ?? throw JsonIn.Bad("suggestedWindow has no start");
        DateTimeOffset end = JsonIn.Time(w, "end") ?? throw JsonIn.Bad("suggestedWindow has no end");
        if (end < start)
        {
            throw JsonIn.Bad("suggestedWindow ends before it starts");
        }

        return new AcmeRenewalInfo { Start = start, End = end, ExplanationUrl = JsonIn.Url(doc.RootElement, "explanationURL") };
    }

    /// <summary>The instant at which to renew, picked inside the window so that many clients do not arrive together (RFC 9773 §4.2: a random time in the window).</summary>
    /// <param name="now">The current time.</param>
    /// <param name="random">A value in [0, 1) choosing the point in the window; defaults to a random one.</param>
    /// <returns>The window's start when it is already open and <paramref name="random"/> picks it, otherwise the chosen instant; never earlier than <paramref name="now"/>.</returns>
    public DateTimeOffset RenewAt(DateTimeOffset now, double? random = null)
    {
        double f = random ?? System.Security.Cryptography.RandomNumberGenerator.GetInt32(0, 1_000_000) / 1_000_000.0;
        DateTimeOffset t = Start + ((End - Start) * f);
        return t < now ? now : t;
    }
}

/// <summary>An issued certificate chain as the server offered it (RFC 8555 §7.4.2).</summary>
public sealed class AcmeCertificateChain
{
    internal AcmeCertificateChain(IReadOnlyList<Certificate> certificates, string pem, Uri? url)
    {
        Certificates = certificates;
        Pem = pem;
        Url = url;
    }

    /// <summary>The certificates in the order sent: the end-entity certificate first, then the issuers.</summary>
    public IReadOnlyList<Certificate> Certificates { get; }

    /// <summary>The end-entity certificate.</summary>
    public Certificate EndEntity => Certificates[0];

    /// <summary>The body exactly as received (<c>application/pem-certificate-chain</c>).</summary>
    public string Pem { get; }

    /// <summary>Where this chain came from.</summary>
    public Uri? Url { get; }

    /// <summary>Reads a PEM chain.</summary>
    /// <param name="body">The response body.</param>
    /// <param name="url">Where it came from.</param>
    /// <param name="maxCertificates">The most certificates accepted (default 10).</param>
    /// <exception cref="EnrollmentException">There is no certificate, too many, or one does not parse.</exception>
    public static AcmeCertificateChain Parse(ReadOnlyMemory<byte> body, Uri? url = null, int maxCertificates = 10)
    {
        if (!PemCodec.TryParseAll(body.Span, PemMode.Lax, out IReadOnlyList<PemBlock> blocks, out PemError error))
        {
            throw JsonIn.Bad($"the certificate chain is not PEM ({error})");
        }

        var certs = new List<Certificate>();
        foreach (PemBlock b in blocks)
        {
            if (b.Label != "CERTIFICATE")
            {
                continue;
            }

            if (certs.Count >= maxCertificates)
            {
                throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"the chain has more than {maxCertificates} certificates");
            }

            try
            {
                certs.Add(Certificate.Parse(b.Data));
            }
            catch (X509ParseException ex)
            {
                throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "a certificate of the chain does not parse: " + ex.Message, ex);
            }
        }

        return certs.Count == 0 ? throw JsonIn.Bad("the response holds no certificate") : new AcmeCertificateChain(certs, System.Text.Encoding.UTF8.GetString(body.Span), url);
    }
}

/// <summary>The challenge material for one identifier: what to serve or publish, computed from the token and the account key (RFC 8555 §8.1, RFC 8737).</summary>
public sealed class AcmeChallengeSolution
{
    internal AcmeChallengeSolution(AcmeIdentifier identifier, AcmeChallenge challenge, string keyAuthorization)
    {
        Identifier = identifier;
        Challenge = challenge;
        KeyAuthorization = keyAuthorization;
    }

    /// <summary>What is being proven.</summary>
    public AcmeIdentifier Identifier { get; }

    /// <summary>The challenge being answered.</summary>
    public AcmeChallenge Challenge { get; }

    /// <summary>The key authorization: the token, a dot, and the account key's thumbprint.</summary>
    public string KeyAuthorization { get; }

    /// <summary><c>http-01</c> (RFC 8555 §8.3): the path to serve, <c>/.well-known/acme-challenge/&lt;token&gt;</c>, on port 80 of the identifier.</summary>
    public string HttpPath => "/.well-known/acme-challenge/" + Challenge.Token;

    /// <summary><c>http-01</c>: the body to serve at <see cref="HttpPath"/>, which is the key authorization.</summary>
    public string HttpBody => KeyAuthorization;

    /// <summary><c>dns-01</c> (RFC 8555 §8.4): the name of the TXT record, <c>_acme-challenge.&lt;name&gt;</c>.</summary>
    public string DnsRecordName => "_acme-challenge." + Identifier.Value;

    /// <summary><c>dns-01</c>: the TXT record value, the base64url SHA-256 of the key authorization.</summary>
    public string DnsRecordValue => Base64Url.Encode(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(KeyAuthorization)));

    /// <summary><c>tls-alpn-01</c> (RFC 8737 §3): the 32-byte value of the <c>acmeIdentifier</c> extension (OID 1.3.6.1.5.5.7.1.31), which is the SHA-256 of the key authorization. The caller builds the self-signed certificate and serves it on ALPN <c>acme-tls/1</c>; no server is run here.</summary>
    public byte[] TlsAlpnDigest => System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(KeyAuthorization));
}
