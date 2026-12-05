using System.Globalization;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>Choices for <see cref="EstClient"/>.</summary>
public sealed class EstOptions
{
    /// <summary>Sends the requests. Null makes one over <see cref="HttpTransport"/>. TLS server validation and TLS client authentication (RFC 7030 §3.3) are the transport's: see <see cref="HttpTransportOptions.ServerCertificateValidation"/> and <see cref="HttpTransportOptions.ClientCertificates"/>.</summary>
    public Fetcher? Fetcher { get; init; }

    /// <summary>The <c>Authorization</c> header to send for HTTP authentication (RFC 7030 §3.2.3), for example <c>Basic …</c>. Null sends none. It is never sent to another host if a redirect leaves it.</summary>
    public string? Authorization { get; init; }

    /// <summary>Accept a base URL that is not <c>https</c>. False by default: EST runs inside TLS (RFC 7030 §3.3), and over plain HTTP the <see cref="Authorization"/> header, the CA certificates and the issued certificate would travel unprotected. Meant for a test server on a loopback address.</summary>
    public bool AllowInsecureHttp { get; init; }

    /// <summary>The clock for <c>Retry-After</c> dates. Default: the system clock.</summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;

    /// <summary>The largest response read (default 4 MiB).</summary>
    public long MaxResponseBytes { get; init; } = 4L << 20;

    /// <summary>The most certificates read from a response (default 100).</summary>
    public int MaxCertificates { get; init; } = 100;
}

/// <summary>The answer to an enrolment request (RFC 7030 §4.2.3).</summary>
public sealed class EstEnrollmentResult
{
    internal EstEnrollmentResult(IReadOnlyList<Certificate> certificates, TimeSpan? retryAfter)
    {
        Certificates = certificates;
        RetryAfter = retryAfter;
    }

    /// <summary>The issued certificate first, then any others the server sent. Empty while <see cref="IsPending"/>.</summary>
    public IReadOnlyList<Certificate> Certificates { get; }

    /// <summary>The wait the server asked for with its <c>202</c> answer, or null when it issued the certificate.</summary>
    public TimeSpan? RetryAfter { get; }

    /// <summary>True when the server accepted the request but has not issued yet (HTTP 202): ask again with the same request after <see cref="RetryAfter"/>.</summary>
    public bool IsPending => Certificates.Count == 0;

    /// <summary>The issued certificate, or null while pending.</summary>
    public Certificate? Certificate => Certificates.Count > 0 ? Certificates[0] : null;
}

/// <summary>The answer to a server-side key generation request (RFC 7030 §4.4).</summary>
public sealed class EstServerKeyResult
{
    internal EstServerKeyResult(IReadOnlyList<Certificate> certificates, byte[] privateKeyInfo, bool wasEncrypted)
    {
        Certificates = certificates;
        PrivateKeyInfo = privateKeyInfo;
        WasEncrypted = wasEncrypted;
    }

    /// <summary>The issued certificate first.</summary>
    public IReadOnlyList<Certificate> Certificates { get; }

    /// <summary>The generated private key as a DER PKCS #8 PrivateKeyInfo. The caller owns it and wipes it.</summary>
    public byte[] PrivateKeyInfo { get; }

    /// <summary>True when the server sent the key wrapped in CMS (RFC 7030 §4.4.2) and it was unwrapped here.</summary>
    public bool WasEncrypted { get; }
}

/// <summary>One entry of the CSR attributes the server wants (RFC 7030 §4.5.2).</summary>
/// <param name="Oid">The attribute type or object identifier.</param>
/// <param name="Values">The encoded attribute values; empty when the server named only an OID.</param>
public sealed record EstCsrAttr(string Oid, IReadOnlyList<ReadOnlyMemory<byte>> Values);

/// <summary>
/// An EST client (RFC 7030) for the operations over a secured HTTP connection: CA certificates, enrolment, re-enrolment, server-side key generation and CSR attributes.
/// Nothing here opens a connection of its own; the caller's transport does TLS, including client certificates.
/// </summary>
/// <remarks>
/// The server's CA certificates from <see cref="GetCaCertificatesAsync"/> are returned, not trusted: pinning them (the bootstrap of RFC 7030 §4.1.3) is the caller's decision.
/// Channel binding (<c>tls-unique</c>, §3.5) needs the TLS connection, which an <see cref="ITransport"/> does not expose, so it is not offered.
/// </remarks>
public sealed class EstClient
{
    private readonly Uri _root;
    private readonly EstOptions _options;
    private readonly Fetcher _fetcher;

    /// <summary>Creates a client.</summary>
    /// <param name="baseUrl">The EST root, <c>https://host[:port]/.well-known/est</c>, with the optional label segment (§3.2.2) already appended.</param>
    /// <param name="options">Choices; null for the defaults.</param>
    public EstClient(Uri baseUrl, EstOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(baseUrl);
        _options = options ?? new EstOptions();
        if (baseUrl.Scheme != Uri.UriSchemeHttps && !_options.AllowInsecureHttp)
        {
            throw new ArgumentException("EST is spoken over https (RFC 7030 §3.3); EstOptions.AllowInsecureHttp lifts this for a test server.", nameof(baseUrl));
        }

        _root = new Uri(baseUrl.AbsoluteUri.TrimEnd('/') + "/");
        _fetcher = _options.Fetcher ?? new Fetcher(new HttpTransport(), new FetchOptions { MaxResponseBytes = _options.MaxResponseBytes });
    }

    /// <summary>Fetches the CA certificates (§4.1).</summary>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The certificates the server sent, unvalidated.</returns>
    public async ValueTask<IReadOnlyList<Certificate>> GetCaCertificatesAsync(CancellationToken cancellationToken = default)
    {
        FetchResult r = await SendAsync("cacerts", null, null, cancellationToken).ConfigureAwait(false);
        Require(r, "the CA certificates request");
        return ParseCertsOnly(r.Body, _options.MaxCertificates);
    }

    /// <summary>Enrols with a PKCS #10 request (§4.2.1). Authentication is the transport's (a client certificate) or <see cref="EstOptions.Authorization"/>.</summary>
    /// <param name="request">The request. Its signature proves possession of the key.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public ValueTask<EstEnrollmentResult> EnrollAsync(CertificateSigningRequest request, CancellationToken cancellationToken = default) =>
        EnrollCoreAsync("simpleenroll", request, cancellationToken);

    /// <summary>Renews with a PKCS #10 request (§4.2.2). The subject and subject alternative name must equal those of the certificate being renewed, and TLS client authentication uses that certificate.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public ValueTask<EstEnrollmentResult> ReenrollAsync(CertificateSigningRequest request, CancellationToken cancellationToken = default) =>
        EnrollCoreAsync("simplereenroll", request, cancellationToken);

    /// <summary>Asks the server to generate the key pair (§4.4).</summary>
    /// <param name="request">A request whose key is a placeholder; the server replaces it. It carries the subject and extensions.</param>
    /// <param name="decryptionKey">The key to unwrap a CMS-protected private key (§4.4.2 requires the request to name one in an attribute, and the server to use it); null when the server may send the key unprotected inside the TLS session.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="EnrollmentException">The answer is not the multipart response of §4.4.2, or the key is encrypted and no <paramref name="decryptionKey"/> was given.</exception>
    public async ValueTask<EstServerKeyResult> GenerateServerKeyAsync(CertificateSigningRequest request, CmsDecryptionKey? decryptionKey = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        FetchResult r = await SendAsync("serverkeygen", request.Encoded, "application/pkcs10", cancellationToken).ConfigureAwait(false);
        Require(r, "the server key generation request");
        string contentType = HeaderLookup.First(r.Headers, "Content-Type") ?? string.Empty;
        IReadOnlyList<EstPart> parts = EstMultipart.Parse(contentType, r.Body.Span, 8);
        IReadOnlyList<Certificate>? certs = null;
        byte[]? key = null;
        bool encrypted = false;
        foreach (EstPart p in parts)
        {
            string type = p.MediaType;
            if (type == "application/pkcs8")
            {
                key = DecodeBase64(p.Body, "the private key part");
            }
            else if (type == "application/pkcs7-mime" && p.Parameter("smime-type") == "server-generated-key")
            {
                byte[] der = DecodeBase64(p.Body, "the encrypted private key part");
                key = Unwrap(der, decryptionKey);
                encrypted = true;
            }
            else if (type == "application/pkcs7-mime")
            {
                certs = ParseCertsOnly(p.Body, _options.MaxCertificates);
            }
        }

        if (certs is null || certs.Count == 0 || key is null)
        {
            throw JsonIn.Bad("the server key generation response lacks the certificate or the key part");
        }

        return new EstServerKeyResult(certs, key, encrypted);
    }

    /// <summary>Fetches the attributes the server wants in a request (§4.5).</summary>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The attributes; empty when the server has none (HTTP 204 or 404, §4.5.2).</returns>
    public async ValueTask<IReadOnlyList<EstCsrAttr>> GetCsrAttributesAsync(CancellationToken cancellationToken = default)
    {
        FetchResult r = await SendAsync("csrattrs", null, null, cancellationToken).ConfigureAwait(false);
        if (r.StatusCode is 204 or 404 || (r.IsSuccess && r.Body.IsEmpty))
        {
            return [];
        }

        Require(r, "the CSR attributes request");
        return ParseCsrAttributes(DecodeBase64(r.Body.Span, "the CSR attributes"));
    }

    /// <summary>Reads an EST CSR attributes value: <c>CsrAttrs ::= SEQUENCE SIZE (0..MAX) OF AttrOrOID</c> (RFC 9908 §4.5.2, as RFC 7030 §4.5.2 defines it).</summary>
    /// <param name="der">The DER.</param>
    /// <exception cref="EnrollmentException">It is not a CsrAttrs.</exception>
    public static IReadOnlyList<EstCsrAttr> ParseCsrAttributes(ReadOnlySpan<byte> der)
    {
        var list = new List<EstCsrAttr>();
        try
        {
            var outer = new Asn1Reader(der, Asn1Rules.Ber);
            Asn1Reader seq = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            while (seq.HasData)
            {
                if (list.Count >= 256)
                {
                    throw new EnrollmentException(EnrollmentFailure.LimitExceeded, "more than 256 CSR attributes");
                }

                if (seq.PeekTag() == new Asn1Tag(Asn1Tags.ObjectIdentifier))
                {
                    list.Add(new EstCsrAttr(seq.ReadObjectIdentifier(), []));
                    continue;
                }

                Asn1Reader attr = seq.ReadSequence();
                string oid = attr.ReadObjectIdentifier();
                var values = new List<ReadOnlyMemory<byte>>();
                if (attr.HasData)
                {
                    Asn1Reader set = attr.ReadSet();
                    while (set.HasData)
                    {
                        values.Add(set.ReadEncodedValue().ToArray());
                    }
                }

                list.Add(new EstCsrAttr(oid, values));
            }
        }
        catch (Asn1ParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the CSR attributes are not valid ASN.1: " + ex.Message, ex);
        }

        return list;
    }

    /// <summary>Reads a certs-only CMS message, in DER or in the base64 text EST sends (§4.1.3).</summary>
    /// <param name="body">The response body.</param>
    /// <param name="maxCertificates">The most certificates accepted.</param>
    /// <exception cref="EnrollmentException">The body is not a SignedData holding certificates.</exception>
    public static IReadOnlyList<Certificate> ParseCertsOnly(ReadOnlyMemory<byte> body, int maxCertificates = 100)
    {
        byte[] der = DecodeBase64(body.Span, "the certificates");
        try
        {
            SignedData sd = SignedData.Parse(der);
            if (sd.Certificates.Count > maxCertificates)
            {
                throw new EnrollmentException(EnrollmentFailure.LimitExceeded, $"the response holds more than {maxCertificates} certificates");
            }

            return sd.Certificates.Count == 0 ? throw JsonIn.Bad("the CMS message holds no certificate") : sd.Certificates;
        }
        catch (CmsParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the response is not a certs-only CMS message: " + ex.Message, ex);
        }
        catch (X509ParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "a certificate in the response does not parse: " + ex.Message, ex);
        }
    }

    private static byte[] Unwrap(byte[] signedData, CmsDecryptionKey? key)
    {
        if (key is null)
        {
            throw new EnrollmentException(EnrollmentFailure.NotSupported, "the server sent the private key encrypted; pass the decryption key it was told to use");
        }

        try
        {
            // RFC 7030 §4.4.2: SignedData whose content is EnvelopedData holding the OneAsymmetricKey. The channel is authenticated by TLS; the outer signature is not checked here.
            SignedData sd = SignedData.Parse(signedData);
            EnvelopedData env = EnvelopedData.Parse(sd.EncapsulatedContent);
            return env.Decrypt(key);
        }
        catch (CmsParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the encrypted private key is not a CMS message: " + ex.Message, ex);
        }
    }

    private async ValueTask<EstEnrollmentResult> EnrollCoreAsync(string operation, CertificateSigningRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        FetchResult r = await SendAsync(operation, request.Encoded, "application/pkcs10", cancellationToken).ConfigureAwait(false);
        if (r.StatusCode == 202)
        {
            // RFC 7030 §4.2.3: the server needs more time; Retry-After says how long.
            TimeSpan wait = EnrollmentHttp.RetryAfter(r.Headers, _options.Time.GetUtcNow(), TimeSpan.FromDays(1)) ?? TimeSpan.Zero;
            return new EstEnrollmentResult([], wait);
        }

        Require(r, $"the {operation} request");
        IReadOnlyList<Certificate> certs = ParseCertsOnly(r.Body, _options.MaxCertificates);
        // The first certificate is the enrolled one (RFC 7030 §4.2.3); check that it is for the key we sent, not somebody else's.
        if (!certs[0].PublicKey.Equals(request.PublicKey))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the issued certificate does not carry the requested public key");
        }

        return new EstEnrollmentResult(certs, null);
    }

    private async ValueTask<FetchResult> SendAsync(string operation, ReadOnlyMemory<byte> body, string? contentType, CancellationToken cancellationToken)
    {
        var headers = new List<KeyValuePair<string, string>>();
        if (_options.Authorization is { } auth)
        {
            headers.Add(new("Authorization", auth));
        }

        bool post = contentType is not null;
        byte[] payload = [];
        if (post)
        {
            // RFC 7030 §4.2.1: the body is the base64 of the DER request.
            payload = Encoding.ASCII.GetBytes(Convert.ToBase64String(body.Span, Base64FormattingOptions.InsertLineBreaks).Replace("\n", "\r\n", StringComparison.Ordinal));
            headers.Add(new("Content-Type", contentType!));
            headers.Add(new("Content-Transfer-Encoding", "base64"));
        }

        return await _fetcher.FetchAsync(new FetchRequest
        {
            Uri = new Uri(_root, operation),
            Method = post ? "POST" : "GET",
            Body = payload,
            Headers = headers,
            Origin = UrlOrigin.Caller,
            MaxResponseBytes = _options.MaxResponseBytes,
            KeepErrorBody = true,
        }, cancellationToken).ConfigureAwait(false);
    }

    private static void Require(FetchResult r, string what)
    {
        if (r.IsSuccess)
        {
            return;
        }

        if (r.StatusCode is { } status)
        {
            // RFC 7030 §4.2.3: an error answer may carry text/plain explaining it; it is untrusted.
            throw new EnrollmentException(EnrollmentFailure.Rejected, $"{what} was refused with HTTP {status}")
            {
                HttpStatus = status,
                Detail = EnrollmentHttp.Utf8(r.Body),
                Fetch = r,
            };
        }

        throw EnrollmentHttp.TransportFailure(r, what);
    }

    /// <summary>Decodes the base64 body EST uses (§4.1.3), tolerating line breaks, and accepts a raw DER body for servers that skip the encoding.</summary>
    internal static byte[] DecodeBase64(ReadOnlySpan<byte> body, string what)
    {
        if (body.Length > 0 && body[0] == 0x30)
        {
            return body.ToArray();
        }

        try
        {
            string text = new([.. Encoding.ASCII.GetString(body).Where(static c => !char.IsWhiteSpace(c))]);
            return text.Length == 0 ? throw JsonIn.Bad($"{what} is empty") : Convert.FromBase64String(text);
        }
        catch (FormatException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, $"{what} is not base64", ex);
        }
    }
}

internal sealed class EstPart
{
    internal EstPart(string mediaType, IReadOnlyDictionary<string, string> parameters, byte[] body)
    {
        MediaType = mediaType;
        Parameters = parameters;
        Body = body;
    }

    internal string MediaType { get; }

    internal IReadOnlyDictionary<string, string> Parameters { get; }

    internal byte[] Body { get; }

    internal string? Parameter(string name) => Parameters.TryGetValue(name, out string? v) ? v : null;
}

internal static class EstMultipart
{
    /// <summary>A minimal multipart/mixed reader (RFC 2046 §5.1) for the §4.4.2 answer: boundary from the Content-Type, parts split on the delimiter lines, headers up to the first blank line.</summary>
    internal static IReadOnlyList<EstPart> Parse(string contentType, ReadOnlySpan<byte> body, int maxParts)
    {
        (string type, Dictionary<string, string> parameters) = ParseMediaType(contentType);
        if (type != "multipart/mixed" || !parameters.TryGetValue("boundary", out string? boundary) || boundary.Length is 0 or > 70)
        {
            throw JsonIn.Bad("the server key generation response is not multipart/mixed with a boundary");
        }

        string text = Encoding.Latin1.GetString(body);
        string delimiter = "--" + boundary;
        var parts = new List<EstPart>();
        int pos = text.IndexOf(delimiter, StringComparison.Ordinal);
        while (pos >= 0)
        {
            int after = pos + delimiter.Length;
            if (text.AsSpan(after).StartsWith("--", StringComparison.Ordinal))
            {
                break;
            }

            int next = text.IndexOf(delimiter, after, StringComparison.Ordinal);
            if (next < 0)
            {
                throw JsonIn.Bad("a multipart part is not closed");
            }

            if (parts.Count >= maxParts)
            {
                throw new EnrollmentException(EnrollmentFailure.LimitExceeded, "too many multipart parts");
            }

            string part = text[after..next].TrimStart(' ', '\t').TrimStart('\r').TrimStart('\n');
            int split = part.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            int skip = 4;
            if (split < 0)
            {
                split = part.IndexOf("\n\n", StringComparison.Ordinal);
                skip = 2;
            }

            if (split < 0)
            {
                throw JsonIn.Bad("a multipart part has no header block");
            }

            string headerBlock = part[..split];
            string content = part[(split + skip)..].TrimEnd('\r', '\n');
            string? partType = null;
            foreach (string line in headerBlock.Split('\n'))
            {
                string l = line.TrimEnd('\r');
                int colon = l.IndexOf(':', StringComparison.Ordinal);
                if (colon > 0 && l[..colon].Trim().Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    partType = l[(colon + 1)..].Trim();
                }
            }

            (string mt, Dictionary<string, string> ps) = ParseMediaType(partType ?? "text/plain");
            parts.Add(new EstPart(mt, ps, Encoding.Latin1.GetBytes(content)));
            pos = next;
        }

        return parts.Count == 0 ? throw JsonIn.Bad("the multipart response has no part") : parts;
    }

    internal static (string, Dictionary<string, string>) ParseMediaType(string value)
    {
        string[] pieces = value.Split(';');
        var parameters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < pieces.Length; i++)
        {
            int eq = pieces[i].IndexOf('=', StringComparison.Ordinal);
            if (eq > 0)
            {
                parameters[pieces[i][..eq].Trim()] = pieces[i][(eq + 1)..].Trim().Trim('"');
            }
        }

        return (pieces[0].Trim().ToLower(CultureInfo.InvariantCulture), parameters);
    }
}
