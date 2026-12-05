using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>Choices for <see cref="AcmeClient"/>.</summary>
public sealed class AcmeOptions
{
    /// <summary>
    /// Sends the requests. Null makes one over <see cref="HttpTransport"/> with the default limits, which refuse private addresses for URLs the server supplies on other hosts
    /// (a URL on the directory's own host is treated as the caller's: the caller named that host). Give a fetcher to add a private CA's trust, a proxy-free transport or a recording.
    /// </summary>
    public Fetcher? Fetcher { get; init; }

    /// <summary>The clock for polling delays and for the RFC 9773 window. Default: the system clock.</summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;

    /// <summary>How many times a request is repeated with a fresh nonce after <c>badNonce</c> (RFC 8555 §6.5; default 3).</summary>
    public int MaxBadNonceRetries { get; init; } = 3;

    /// <summary>The wait between polls when the server sends no <c>Retry-After</c> (default 2 seconds).</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>The longest a single wait may be, whatever <c>Retry-After</c> asks (default 60 seconds).</summary>
    public TimeSpan MaxRetryAfter { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The longest a wait for an authorization or an order may take in total (default 5 minutes).</summary>
    public TimeSpan MaxWait { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>The most identifiers one order may carry (default 100; the CA's own limit applies too).</summary>
    public int MaxIdentifiers { get; init; } = 100;

    /// <summary>The largest response body read (default 1 MiB).</summary>
    public long MaxResponseBytes { get; init; } = 1L << 20;

    /// <summary>Also downloads the alternate chains the server links (default false; at most <see cref="MaxAlternates"/>).</summary>
    public bool FetchAlternateChains { get; init; }

    /// <summary>The most alternate chains followed (default 5).</summary>
    public int MaxAlternates { get; init; } = 5;
}

/// <summary>What <see cref="AcmeClient.NewAccountAsync"/> asks for.</summary>
public sealed class AcmeAccountRequest
{
    /// <summary>Contact URLs such as <c>mailto:admin@example.org</c>.</summary>
    public IReadOnlyList<string> Contacts { get; init; } = [];

    /// <summary>The client agrees to the terms of service (<see cref="AcmeDirectory.TermsOfService"/>). Say so only after a person has read them.</summary>
    public bool TermsOfServiceAgreed { get; init; }

    /// <summary>Only look up the account for this key; create nothing (RFC 8555 §7.3.1). The server answers <c>accountDoesNotExist</c> when there is none.</summary>
    public bool OnlyReturnExisting { get; init; }

    /// <summary>The key identifier of an external account binding (RFC 8555 §7.3.4), from the CA's portal.</summary>
    public string? ExternalAccountKeyId { get; init; }

    /// <summary>The MAC key of the external account binding, the bytes of the base64url string the CA hands out.</summary>
    public ReadOnlyMemory<byte> ExternalAccountMacKey { get; init; }
}

/// <summary>Revocation reasons (RFC 5280 §5.3.1) ACME accepts (RFC 8555 §7.6).</summary>
public enum AcmeRevocationReason
{
    /// <summary>No reason (0).</summary>
    Unspecified = 0,

    /// <summary>The key was compromised (1).</summary>
    KeyCompromise = 1,

    /// <summary>The CA was compromised (2).</summary>
    CaCompromise = 2,

    /// <summary>The subscriber's affiliation changed (3).</summary>
    AffiliationChanged = 3,

    /// <summary>The certificate was replaced (4).</summary>
    Superseded = 4,

    /// <summary>The operation ceased (5).</summary>
    CessationOfOperation = 5,

    /// <summary>The certificate is on hold (6).</summary>
    CertificateHold = 6,

    /// <summary>The privilege was withdrawn (9).</summary>
    PrivilegeWithdrawn = 9,

    /// <summary>The attribute authority was compromised (10).</summary>
    AaCompromise = 10,
}

/// <summary>An ACME client (RFC 8555) over a pluggable, guarded fetcher. It never starts a server: challenge material is handed to the caller's code.</summary>
/// <remarks>
/// The account key is any <see cref="ISigningKey"/> (RSA, ECDSA P-256/384/521 or Ed25519), so a key held in a token or a KMS works. Requests are signed as flattened JWS
/// (RFC 8555 §6.2) with a nonce from the previous response, and are repeated with a fresh nonce on <c>badNonce</c> (§6.5). Every method may throw
/// <see cref="EnrollmentException"/>; a refusal by the server carries the problem document in <see cref="EnrollmentException.ProblemType"/> and <see cref="EnrollmentException.Detail"/>.
/// </remarks>
public sealed partial class AcmeClient : IDisposable
{
    private const string JoseJson = "application/jose+json";

    private readonly Uri _directoryUrl;
    private readonly AcmeOptions _options;
    private readonly Fetcher _fetcher;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private ISigningKey _accountKey;
    private AcmeDirectory? _directory;
    private string? _nonce;

    /// <summary>Creates a client.</summary>
    /// <param name="directoryUrl">The CA's directory URL.</param>
    /// <param name="accountKey">The account key. The client does not dispose it.</param>
    /// <param name="options">Choices; null for the defaults.</param>
    public AcmeClient(Uri directoryUrl, ISigningKey accountKey, AcmeOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(directoryUrl);
        ArgumentNullException.ThrowIfNull(accountKey);
        _directoryUrl = directoryUrl;
        _accountKey = accountKey;
        _options = options ?? new AcmeOptions();
        _fetcher = _options.Fetcher ?? new Fetcher(new HttpTransport(), new FetchOptions { MaxResponseBytes = _options.MaxResponseBytes });
        _ = Jws.AlgorithmFor(accountKey) ?? throw new ArgumentException("ACME accounts use RSA, ECDSA P-256/384/521 or Ed25519 keys", nameof(accountKey));
    }

    /// <summary>Releases the client's internal lock. The fetcher and the keys are the caller's and are not disposed.</summary>
    public void Dispose() => _gate.Dispose();

    /// <summary>The account URL once an account was created or attached with <see cref="UseAccount"/>.</summary>
    public Uri? AccountUrl { get; private set; }

    /// <summary>The account key's RFC 7638 thumbprint, the second half of every key authorization.</summary>
    public string AccountKeyThumbprint => Jws.Thumbprint(_accountKey.PublicKey);

    /// <summary>Attaches an existing account, so later calls sign with its key id and no account is created.</summary>
    /// <param name="accountUrl">The account URL from an earlier <see cref="AcmeAccount.Location"/>.</param>
    public void UseAccount(Uri accountUrl)
    {
        ArgumentNullException.ThrowIfNull(accountUrl);
        AccountUrl = accountUrl;
    }

    /// <summary>Fetches the directory (once; later calls reuse it).</summary>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeDirectory> GetDirectoryAsync(CancellationToken cancellationToken = default)
    {
        if (_directory is { } d)
        {
            return d;
        }

        FetchResult r = await _fetcher.FetchAsync(new FetchRequest
        {
            Uri = _directoryUrl,
            Origin = UrlOrigin.Caller,
            MaxResponseBytes = _options.MaxResponseBytes,
            Headers = [new("Accept", "application/json")],
        }, cancellationToken).ConfigureAwait(false);
        if (!r.IsSuccess)
        {
            throw EnrollmentHttp.TransportFailure(r, "fetching the ACME directory");
        }

        _directory = AcmeDirectory.Parse(r.Body);
        return _directory;
    }

    /// <summary>Creates an account for the key, or finds the existing one (RFC 8555 §7.3).</summary>
    /// <param name="request">Contacts, terms agreement and external account binding; null for none.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The account; its <see cref="AcmeAccount.Location"/> is now this client's key id.</returns>
    /// <exception cref="EnrollmentException">The CA refused (for example <c>externalAccountRequired</c>, <c>userActionRequired</c>).</exception>
    public async ValueTask<AcmeAccount> NewAccountAsync(AcmeAccountRequest? request = null, CancellationToken cancellationToken = default)
    {
        request ??= new AcmeAccountRequest();
        AcmeDirectory dir = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            if (request.Contacts.Count > 0)
            {
                w.WriteStartArray("contact");
                foreach (string c in request.Contacts)
                {
                    w.WriteStringValue(c);
                }

                w.WriteEndArray();
            }

            if (request.TermsOfServiceAgreed)
            {
                w.WriteBoolean("termsOfServiceAgreed", true);
            }

            if (request.OnlyReturnExisting)
            {
                w.WriteBoolean("onlyReturnExisting", true);
            }

            if (request.ExternalAccountKeyId is { } kid)
            {
                if (request.ExternalAccountMacKey.IsEmpty)
                {
                    throw new ArgumentException("an external account binding needs its MAC key", nameof(request));
                }

                byte[] binding = Jws.SignHmac(request.ExternalAccountMacKey.Span, kid, dir.NewAccount.AbsoluteUri, Jws.Jwk(_accountKey.PublicKey));
                w.WritePropertyName("externalAccountBinding");
                using JsonDocument b = JsonDocument.Parse(binding);
                b.RootElement.WriteTo(w);
            }

            w.WriteEndObject();
        }

        AcmeResponse r = await PostAsync(dir.NewAccount, Encoding.UTF8.GetString(buffer.WrittenSpan), useKid: false, cancellationToken).ConfigureAwait(false);
        Uri location = r.Location ?? throw JsonIn.Bad("the account response has no Location");
        AccountUrl = location;
        using JsonDocument doc = JsonIn.Parse(r.Body, "the account");
        return AcmeAccount.From(doc.RootElement, location);
    }

    /// <summary>Reads the account object (a POST-as-GET of the account URL).</summary>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeAccount> GetAccountAsync(CancellationToken cancellationToken = default)
    {
        Uri url = RequireAccount();
        AcmeResponse r = await PostAsync(url, null, useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the account");
        return AcmeAccount.From(doc.RootElement, url);
    }

    /// <summary>Replaces the account's contacts (RFC 8555 §7.3.2).</summary>
    /// <param name="contacts">The new contact URLs.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeAccount> UpdateContactsAsync(IReadOnlyList<string> contacts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contacts);
        Uri url = RequireAccount();
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteStartArray("contact");
            foreach (string c in contacts)
            {
                w.WriteStringValue(c);
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        string payload = Encoding.UTF8.GetString(buffer.WrittenSpan);
        AcmeResponse r = await PostAsync(url, payload, useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the account");
        return AcmeAccount.From(doc.RootElement, url);
    }

    /// <summary>Deactivates the account (RFC 8555 §7.3.6). The CA cannot undo this.</summary>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeAccount> DeactivateAccountAsync(CancellationToken cancellationToken = default)
    {
        Uri url = RequireAccount();
        AcmeResponse r = await PostAsync(url, "{\"status\":\"deactivated\"}", useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the account");
        return AcmeAccount.From(doc.RootElement, url);
    }

    /// <summary>Changes the account key (RFC 8555 §7.3.5): an inner JWS signed with the new key, inside an outer JWS signed with the old one. On success the client signs with the new key.</summary>
    /// <param name="newKey">The new account key; it must be a key ACME accepts and not already in use.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask ChangeAccountKeyAsync(ISigningKey newKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newKey);
        _ = Jws.AlgorithmFor(newKey) ?? throw new ArgumentException("ACME accounts use RSA, ECDSA P-256/384/521 or Ed25519 keys", nameof(newKey));
        Uri account = RequireAccount();
        AcmeDirectory dir = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        string inner = $"{{\"account\":\"{account.AbsoluteUri}\",\"oldKey\":{Jws.Jwk(_accountKey.PublicKey)}}}";
        byte[] innerJws = await Jws.SignInnerAsync(newKey, dir.KeyChange.AbsoluteUri, inner, cancellationToken).ConfigureAwait(false);
        await PostAsync(dir.KeyChange, Encoding.UTF8.GetString(innerJws), useKid: true, cancellationToken).ConfigureAwait(false);
        _accountKey = newKey;
    }

    /// <summary>Creates an order (RFC 8555 §7.4).</summary>
    /// <param name="identifiers">What the certificate is for.</param>
    /// <param name="notBefore">A requested start of validity; most CAs refuse it.</param>
    /// <param name="notAfter">A requested end of validity; most CAs refuse it.</param>
    /// <param name="replaces">The certificate identifier (<see cref="CertificateId"/>) this order renews (RFC 9773 §5).</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeOrder> NewOrderAsync(IReadOnlyList<AcmeIdentifier> identifiers, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, string? replaces = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identifiers);
        if (identifiers.Count == 0)
        {
            throw new ArgumentException("an order needs at least one identifier", nameof(identifiers));
        }

        if (identifiers.Count > _options.MaxIdentifiers)
        {
            throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"{identifiers.Count} identifiers exceed the limit of {_options.MaxIdentifiers}");
        }

        _ = RequireAccount();
        AcmeDirectory dir = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteStartArray("identifiers");
            foreach (AcmeIdentifier id in identifiers)
            {
                w.WriteStartObject();
                w.WriteString("type", id.Type);
                w.WriteString("value", id.Value);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            if (notBefore is { } nb)
            {
                w.WriteString("notBefore", nb.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture));
            }

            if (notAfter is { } na)
            {
                w.WriteString("notAfter", na.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture));
            }

            if (replaces is not null)
            {
                w.WriteString("replaces", replaces);
            }

            w.WriteEndObject();
        }

        AcmeResponse r = await PostAsync(dir.NewOrder, Encoding.UTF8.GetString(buffer.WrittenSpan), useKid: true, cancellationToken).ConfigureAwait(false);
        Uri location = r.Location ?? throw JsonIn.Bad("the order response has no Location");
        using JsonDocument doc = JsonIn.Parse(r.Body, "the order");
        return AcmeOrder.From(doc.RootElement, location);
    }

    /// <summary>Reads an order (POST-as-GET).</summary>
    /// <param name="orderUrl">The order's URL.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeOrder> GetOrderAsync(Uri orderUrl, CancellationToken cancellationToken = default)
    {
        AcmeResponse r = await PostAsync(orderUrl, null, useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the order");
        return AcmeOrder.From(doc.RootElement, orderUrl);
    }

    /// <summary>Reads an authorization (POST-as-GET).</summary>
    /// <param name="authorizationUrl">The authorization's URL from <see cref="AcmeOrder.Authorizations"/>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeAuthorization> GetAuthorizationAsync(Uri authorizationUrl, CancellationToken cancellationToken = default)
    {
        AcmeResponse r = await PostAsync(authorizationUrl, null, useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the authorization");
        return AcmeAuthorization.From(doc.RootElement, authorizationUrl);
    }

    /// <summary>Computes what to serve or publish for a challenge (RFC 8555 §8.1: the token and the account key's thumbprint). Nothing is sent.</summary>
    /// <param name="authorization">The authorization the challenge belongs to.</param>
    /// <param name="challenge">One of its challenges.</param>
    public AcmeChallengeSolution Solve(AcmeAuthorization authorization, AcmeChallenge challenge)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        ArgumentNullException.ThrowIfNull(challenge);
        // RFC 8555 §8.1: the token is base64url; a token with other characters would put them into a URL path or a TXT record.
        if (challenge.Token.Length < 16 || !Base64Url.TryDecode(challenge.Token, out _))
        {
            throw JsonIn.Bad("the challenge token is not base64url of at least 128 bits");
        }

        return new AcmeChallengeSolution(authorization.Identifier, challenge, challenge.Token + "." + AccountKeyThumbprint);
    }

    /// <summary>Tells the CA the challenge is ready (RFC 8555 §7.5.1: a POST of <c>{}</c>).</summary>
    /// <param name="challenge">The challenge whose material is now in place.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeChallenge> AnswerChallengeAsync(AcmeChallenge challenge, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        AcmeResponse r = await PostAsync(challenge.Url, "{}", useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the challenge");
        return AcmeChallenge.From(doc.RootElement);
    }

    /// <summary>Polls an authorization until it leaves <c>pending</c> (RFC 8555 §7.5.1), honouring <c>Retry-After</c>.</summary>
    /// <param name="authorizationUrl">The authorization's URL.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The authorization when <c>valid</c>.</returns>
    /// <exception cref="EnrollmentException">It became <c>invalid</c> (<see cref="EnrollmentFailure.Rejected"/>, with the challenge's problem) or did not settle within <see cref="AcmeOptions.MaxWait"/>.</exception>
    public async ValueTask<AcmeAuthorization> WaitForAuthorizationAsync(Uri authorizationUrl, CancellationToken cancellationToken = default)
    {
        long start = _options.Time.GetTimestamp();
        while (true)
        {
            AcmeResponse r = await PostAsync(authorizationUrl, null, useKid: true, cancellationToken).ConfigureAwait(false);
            using JsonDocument doc = JsonIn.Parse(r.Body, "the authorization");
            AcmeAuthorization a = AcmeAuthorization.From(doc.RootElement, authorizationUrl);
            switch (a.Status)
            {
                case "valid":
                    return a;
                case "pending" or "processing":
                    await WaitAsync(r, start, "the authorization", cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    AcmeProblem? p = a.Challenges.Select(static c => c.Error).FirstOrDefault(static e => e is not null);
                    throw new EnrollmentException(EnrollmentFailure.Rejected, $"the authorization for {a.Identifier.Value} is {a.Status}" + (p is null ? string.Empty : $": {p.Type}"))
                    {
                        ProblemType = p?.Type,
                        Detail = p?.Detail,
                    };
            }
        }
    }

    /// <summary>Polls an order until its status is one of <paramref name="until"/> (RFC 8555 §7.4).</summary>
    /// <param name="orderUrl">The order's URL.</param>
    /// <param name="until">The statuses to stop at, for example <c>ready</c> or <c>valid</c>. <c>invalid</c> always stops it, as a failure.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <exception cref="EnrollmentException">The order became <c>invalid</c> or did not settle within <see cref="AcmeOptions.MaxWait"/>.</exception>
    public async ValueTask<AcmeOrder> WaitForOrderAsync(Uri orderUrl, IReadOnlyCollection<string> until, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(until);
        long start = _options.Time.GetTimestamp();
        while (true)
        {
            AcmeResponse r = await PostAsync(orderUrl, null, useKid: true, cancellationToken).ConfigureAwait(false);
            using JsonDocument doc = JsonIn.Parse(r.Body, "the order");
            AcmeOrder o = AcmeOrder.From(doc.RootElement, orderUrl);
            if (until.Contains(o.Status))
            {
                return o;
            }

            if (o.Status == "invalid")
            {
                throw new EnrollmentException(EnrollmentFailure.Rejected, "the order is invalid" + (o.Error is null ? string.Empty : $": {o.Error.Type}")) { ProblemType = o.Error?.Type, Detail = o.Error?.Detail };
            }

            await WaitAsync(r, start, "the order", cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Posts the CSR to the order's finalize URL (RFC 8555 §7.4) and waits for the certificate to be issued.</summary>
    /// <param name="order">The order, <c>ready</c>.</param>
    /// <param name="csr">The request; its names must be the order's identifiers. Build it with <see cref="CertificateSigningRequestBuilder"/>; any key type the CA accepts works, ML-DSA and composite ML-DSA included.</param>
    /// <param name="cancellationToken">Cancels the request and the wait.</param>
    /// <returns>The order in its final <c>valid</c> state, with <see cref="AcmeOrder.CertificateUrl"/>.</returns>
    public async ValueTask<AcmeOrder> FinalizeAsync(AcmeOrder order, CertificateSigningRequest csr, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        ArgumentNullException.ThrowIfNull(csr);
        string payload = "{\"csr\":\"" + Base64Url.Encode(csr.Encoded.Span) + "\"}";
        AcmeResponse r = await PostAsync(order.FinalizeUrl, payload, useKid: true, cancellationToken).ConfigureAwait(false);
        using JsonDocument doc = JsonIn.Parse(r.Body, "the order");
        AcmeOrder o = AcmeOrder.From(doc.RootElement, order.Url);
        return o.Status == "valid" && o.CertificateUrl is not null
            ? o
            : await WaitForOrderAsync(order.Url, ["valid"], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Downloads the issued certificate chain (RFC 8555 §7.4.2) and, when <see cref="AcmeOptions.FetchAlternateChains"/> is set, the chains it links as alternates.</summary>
    /// <param name="order">A <c>valid</c> order.</param>
    /// <param name="certificateKey">When given, the end-entity certificate must carry this public key, so a CA cannot hand back a certificate for a different key.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeCertificateResult> DownloadCertificateAsync(AcmeOrder order, PublicKeyInfo? certificateKey = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        Uri url = order.CertificateUrl ?? throw new EnrollmentException(EnrollmentFailure.NotSupported, "the order has no certificate yet");
        (AcmeCertificateChain main, IReadOnlyList<Uri> links) = await DownloadChainAsync(url, cancellationToken).ConfigureAwait(false);
        Check(main, certificateKey);
        var alternates = new List<AcmeCertificateChain>();
        if (_options.FetchAlternateChains)
        {
            foreach (Uri link in links.Take(_options.MaxAlternates))
            {
                (AcmeCertificateChain alt, _) = await DownloadChainAsync(link, cancellationToken).ConfigureAwait(false);
                Check(alt, certificateKey);
                alternates.Add(alt);
            }
        }

        return new AcmeCertificateResult(main, alternates, links);
    }

    /// <summary>Downloads one chain by URL (used for an alternate named in <see cref="AcmeCertificateResult.AlternateUrls"/>).</summary>
    /// <param name="chainUrl">The chain's URL.</param>
    /// <param name="certificateKey">The key the end-entity certificate must carry, or null.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<AcmeCertificateChain> DownloadChainAsync(Uri chainUrl, PublicKeyInfo? certificateKey, CancellationToken cancellationToken = default)
    {
        (AcmeCertificateChain c, _) = await DownloadChainAsync(chainUrl, cancellationToken).ConfigureAwait(false);
        Check(c, certificateKey);
        return c;
    }

    /// <summary>
    /// Revokes a certificate (RFC 8555 §7.6). With no <paramref name="certificateKey"/> the request is signed by the account (which must be the one that issued it, or hold
    /// authorizations for all its names); with the certificate's own key it is signed by that key, which needs no account.
    /// </summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="reason">The reason; null sends none.</param>
    /// <param name="certificateKey">The certificate's private key, to prove possession instead of using the account.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask RevokeCertificateAsync(Certificate certificate, AcmeRevocationReason? reason = null, ISigningKey? certificateKey = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        AcmeDirectory dir = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        string payload = "{\"certificate\":\"" + Base64Url.Encode(certificate.Encoded.Span) + "\"" + (reason is { } rr ? ",\"reason\":" + ((int)rr).ToString(CultureInfo.InvariantCulture) : string.Empty) + "}";
        if (certificateKey is null)
        {
            RequireAccount();
            await PostAsync(dir.RevokeCert, payload, useKid: true, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            if (!certificateKey.PublicKey.Equals(certificate.PublicKey))
            {
                throw new ArgumentException("the key is not the certificate's key", nameof(certificateKey));
            }

            await PostAsync(dir.RevokeCert, payload, useKid: false, cancellationToken, signWith: certificateKey).ConfigureAwait(false);
        }
    }

    /// <summary>The certificate identifier of RFC 9773 §4.1: the unpadded base64url of the authority key identifier, a dot, and the unpadded base64url of the serial number's DER content octets.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <exception cref="ArgumentException">The certificate has no authority key identifier.</exception>
    public static string CertificateId(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        AuthorityKeyIdentifier aki = certificate.AuthorityKeyIdentifier ?? throw new ArgumentException("the certificate has no authority key identifier", nameof(certificate));
        if (aki.KeyIdentifier.IsEmpty)
        {
            throw new ArgumentException("the authority key identifier has no keyIdentifier", nameof(certificate));
        }

        return Base64Url.Encode(aki.KeyIdentifier.Span) + "." + Base64Url.Encode(certificate.SerialNumber.Span);
    }

    /// <summary>Asks the CA when to renew a certificate (RFC 9773). This needs no account and no signature.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The window, or null when the CA does not offer renewal information or does not know the certificate (a 404).</returns>
    public async ValueTask<AcmeRenewalInfo?> GetRenewalInfoAsync(Certificate certificate, CancellationToken cancellationToken = default)
    {
        AcmeDirectory dir = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        if (dir.RenewalInfo is null)
        {
            return null;
        }

        string id = CertificateId(certificate);
        var url = new Uri(dir.RenewalInfo.AbsoluteUri.TrimEnd('/') + "/" + id);
        FetchResult r = await _fetcher.FetchAsync(new FetchRequest
        {
            Uri = url,
            Origin = OriginFor(url),
            MaxResponseBytes = _options.MaxResponseBytes,
            Headers = [new("Accept", "application/json")],
            KeepErrorBody = true,
        }, cancellationToken).ConfigureAwait(false);
        if (r.StatusCode == 404)
        {
            return null;
        }

        if (!r.IsSuccess)
        {
            throw EnrollmentHttp.TransportFailure(r, "asking for renewal information");
        }

        AcmeRenewalInfo info = AcmeRenewalInfo.Parse(r.Body);
        info.CertificateId = id;
        info.RetryAfter = EnrollmentHttp.RetryAfter(r.Headers, _options.Time.GetUtcNow(), TimeSpan.FromDays(1));
        return info;
    }

    private static void Check(AcmeCertificateChain chain, PublicKeyInfo? key)
    {
        // The issued certificate has to be for the key in the CSR: otherwise the CA, or whoever sits in between, could hand back someone else's certificate.
        if (key is not null && !chain.EndEntity.PublicKey.Equals(key))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the issued certificate does not carry the requested public key");
        }
    }

    private async ValueTask<(AcmeCertificateChain, IReadOnlyList<Uri>)> DownloadChainAsync(Uri url, CancellationToken cancellationToken)
    {
        AcmeResponse r = await PostAsync(url, null, useKid: true, cancellationToken, accept: "application/pem-certificate-chain").ConfigureAwait(false);
        AcmeCertificateChain chain = AcmeCertificateChain.Parse(r.Body, url);
        return (chain, AcmeLinks.Alternates(r.Headers, url));
    }

    private Uri RequireAccount() => AccountUrl ?? throw new InvalidOperationException("there is no account yet: call NewAccountAsync or UseAccount first");

    private UrlOrigin OriginFor(Uri url) =>
        url.Scheme == _directoryUrl.Scheme && string.Equals(url.Host, _directoryUrl.Host, StringComparison.OrdinalIgnoreCase) && url.Port == _directoryUrl.Port
            ? UrlOrigin.Caller
            : UrlOrigin.Certificate;

    private async ValueTask WaitAsync(AcmeResponse last, long start, string what, CancellationToken cancellationToken)
    {
        TimeSpan elapsed = _options.Time.GetElapsedTime(start);
        if (elapsed >= _options.MaxWait)
        {
            throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"{what} did not settle within {_options.MaxWait.TotalSeconds:0} seconds");
        }

        TimeSpan delay = EnrollmentHttp.RetryAfter(last.Headers, _options.Time.GetUtcNow(), _options.MaxRetryAfter) ?? _options.PollInterval;
        if (elapsed + delay > _options.MaxWait)
        {
            delay = _options.MaxWait - elapsed;
        }

        await Task.Delay(delay, _options.Time, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<string> TakeNonceAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _nonce, null) is { } n)
        {
            return n;
        }

        AcmeDirectory dir = await GetDirectoryAsync(cancellationToken).ConfigureAwait(false);
        // RFC 8555 §7.2: GET on newNonce answers 204 with a Replay-Nonce. Both 200 and 204 are accepted.
        FetchResult r = await _fetcher.FetchAsync(new FetchRequest
        {
            Uri = dir.NewNonce,
            Origin = OriginFor(dir.NewNonce),
            MaxResponseBytes = _options.MaxResponseBytes,
            KeepErrorBody = true,
        }, cancellationToken).ConfigureAwait(false);
        if (!r.IsSuccess)
        {
            throw EnrollmentHttp.TransportFailure(r, "fetching a nonce");
        }

        return ValidNonce(HeaderLookup.First(r.Headers, "Replay-Nonce")) ?? throw JsonIn.Bad("the newNonce response has no Replay-Nonce");
    }

    // RFC 8555 §6.5.1: a nonce is base64url; anything else would end up in a header we sign, so it is refused here.
    private static string? ValidNonce(string? nonce) => nonce is { Length: > 0 and <= 256 } && Base64Url.TryDecode(nonce, out _) ? nonce : null;

    private async ValueTask<AcmeResponse> PostAsync(Uri url, string? payload, bool useKid, CancellationToken cancellationToken, ISigningKey? signWith = null, string accept = "application/json")
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ISigningKey key = signWith ?? _accountKey;
            for (int attempt = 0; ; attempt++)
            {
                string nonce = await TakeNonceAsync(cancellationToken).ConfigureAwait(false);
                byte[] body = await Jws.SignAsync(key, url.AbsoluteUri, nonce, useKid ? RequireAccount() : null, payload, cancellationToken).ConfigureAwait(false);
                FetchResult r = await _fetcher.FetchAsync(new FetchRequest
                {
                    Uri = url,
                    Method = "POST",
                    Body = body,
                    Origin = OriginFor(url),
                    MaxResponseBytes = _options.MaxResponseBytes,
                    KeepErrorBody = true,
                    Headers = [new("Content-Type", JoseJson), new("Accept", accept)],
                }, cancellationToken).ConfigureAwait(false);
                if (r.StatusCode is null)
                {
                    throw EnrollmentHttp.TransportFailure(r, $"the request to {url}");
                }

                _nonce = ValidNonce(HeaderLookup.First(r.Headers, "Replay-Nonce"));
                if (r.IsSuccess)
                {
                    return new AcmeResponse(r.Body, r.Headers, ReadLocation(url, HeaderLookup.First(r.Headers, "Location")));
                }

                AcmeProblem problem = AcmeProblem.Read(r.Body);
                if (problem.Is("badNonce"))
                {
                    if (attempt >= _options.MaxBadNonceRetries)
                    {
                        throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"the server kept answering badNonce ({attempt + 1} attempts)") { ProblemType = problem.Type, Detail = problem.Detail, HttpStatus = r.StatusCode, Fetch = r };
                    }

                    continue;
                }

                throw new EnrollmentException(EnrollmentFailure.Rejected, $"the server refused the request ({r.StatusCode}): {problem.Type}")
                {
                    ProblemType = problem.Type,
                    Detail = problem.Detail,
                    HttpStatus = r.StatusCode,
                    Fetch = r,
                };
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    // The Location of a created account or order is used as the key id and as the next request's target, so it has to be an http(s) URL.
    private static Uri? ReadLocation(Uri request, string? location)
    {
        if (location is null)
        {
            return null;
        }

        return Uri.TryCreate(request, location, out Uri? u) && u.Scheme is "http" or "https" ? u : throw JsonIn.Bad("the Location header is not an http(s) URL");
    }

    private sealed record AcmeResponse(ReadOnlyMemory<byte> Body, IReadOnlyList<KeyValuePair<string, string>> Headers, Uri? Location);
}

/// <summary>A downloaded certificate: the chain the CA prefers, and the alternates it linked.</summary>
public sealed class AcmeCertificateResult
{
    internal AcmeCertificateResult(AcmeCertificateChain chain, IReadOnlyList<AcmeCertificateChain> alternates, IReadOnlyList<Uri> alternateUrls)
    {
        Chain = chain;
        Alternates = alternates;
        AlternateUrls = alternateUrls;
    }

    /// <summary>The preferred chain.</summary>
    public AcmeCertificateChain Chain { get; }

    /// <summary>The alternate chains, empty unless <see cref="AcmeOptions.FetchAlternateChains"/> was set.</summary>
    public IReadOnlyList<AcmeCertificateChain> Alternates { get; }

    /// <summary>The URLs of the alternates the CA offered (<c>Link: rel="alternate"</c>, RFC 8555 §7.4.2), fetched or not.</summary>
    public IReadOnlyList<Uri> AlternateUrls { get; }
}

internal static class AcmeLinks
{
    /// <summary>The <c>rel="alternate"</c> targets of the <c>Link</c> fields (RFC 8288), resolved against <paramref name="baseUri"/>; malformed members are skipped.</summary>
    internal static IReadOnlyList<Uri> Alternates(IReadOnlyList<KeyValuePair<string, string>> headers, Uri baseUri)
    {
        var list = new List<Uri>();
        foreach (KeyValuePair<string, string> h in headers)
        {
            if (!h.Key.Equals("Link", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (string member in SplitLinks(h.Value))
            {
                int lt = member.IndexOf('<', StringComparison.Ordinal);
                int gt = member.IndexOf('>', StringComparison.Ordinal);
                if (lt < 0 || gt < lt)
                {
                    continue;
                }

                string target = member[(lt + 1)..gt];
                string parameters = member[(gt + 1)..];
                bool alternate = parameters.Split(';').Select(static p => p.Trim()).Any(static p =>
                    p.StartsWith("rel=", StringComparison.OrdinalIgnoreCase) && p[4..].Trim('"').Split(' ').Contains("alternate", StringComparer.OrdinalIgnoreCase));
                if (alternate && Uri.TryCreate(baseUri, target, out Uri? u) && u.Scheme is "http" or "https" && !list.Contains(u))
                {
                    list.Add(u);
                }
            }
        }

        return list;
    }

    private static IEnumerable<string> SplitLinks(string value)
    {
        int start = 0;
        bool inUri = false;
        bool inQuote = false;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '"' && !inUri)
            {
                inQuote = !inQuote;
            }
            else if (c == '<' && !inQuote)
            {
                inUri = true;
            }
            else if (c == '>' && !inQuote)
            {
                inUri = false;
            }
            else if (c == ',' && !inUri && !inQuote)
            {
                yield return value[start..i];
                start = i + 1;
            }
        }

        yield return value[start..];
    }
}
