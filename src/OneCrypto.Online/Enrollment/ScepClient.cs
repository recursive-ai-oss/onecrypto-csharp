using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>What a SCEP server says it can do (<c>GetCACaps</c>, RFC 8894 §3.5.2).</summary>
public sealed class ScepCapabilities
{
    internal ScepCapabilities(IReadOnlyList<string> keywords) => Keywords = keywords;

    /// <summary>The capability keywords as sent, one per line.</summary>
    public IReadOnlyList<string> Keywords { get; }

    private bool Has(string k) => Keywords.Contains(k, StringComparer.OrdinalIgnoreCase);

    /// <summary>The server accepts PKIOperation as a POST body (<c>POSTPKIOperation</c>).</summary>
    public bool PostPkiOperation => Has("POSTPKIOperation") || Has("SCEPStandard");

    /// <summary>The server can renew with a certificate (<c>Renewal</c>).</summary>
    public bool Renewal => Has("Renewal") || Has("SCEPStandard");

    /// <summary>The server supports <c>GetNextCACert</c>.</summary>
    public bool GetNextCaCert => Has("GetNextCACert");

    /// <summary>The server can encrypt with AES (<c>AES</c>).</summary>
    public bool Aes => Has("AES") || Has("SCEPStandard");

    /// <summary>The server can encrypt with triple DES (<c>DES3</c>).</summary>
    public bool TripleDes => Has("DES3");

    /// <summary>The server can use SHA-256 (<c>SHA-256</c>).</summary>
    public bool Sha256 => Has("SHA-256") || Has("SCEPStandard");

    /// <summary>The server can use SHA-512 (<c>SHA-512</c>).</summary>
    public bool Sha512 => Has("SHA-512");

    /// <summary>The server can use SHA-1 (<c>SHA-1</c>).</summary>
    public bool Sha1 => Has("SHA-1");

    /// <summary>Reads the body of a <c>GetCACaps</c> answer: one keyword per line.</summary>
    /// <param name="body">The text.</param>
    public static ScepCapabilities Parse(ReadOnlySpan<byte> body)
    {
        var list = new List<string>();
        foreach (string line in Encoding.ASCII.GetString(body[..Math.Min(body.Length, 4096)]).Split('\n'))
        {
            string k = line.Trim();
            if (k.Length is > 0 and <= 64 && list.Count < 64)
            {
                list.Add(k);
            }
        }

        return new ScepCapabilities(list);
    }
}

/// <summary>The certificates a SCEP server hands out for itself (<c>GetCACert</c>, RFC 8894 §4.2), and which of them may answer for the CA.</summary>
/// <remarks>
/// <para>Fetched with a fingerprint, the certificate that has it is the CA, together with the CA certificates listed that were issued under it (RFC 8894 §2.2: intermediates
/// are vouched for by the signature above them). Another listed certificate may sign answers and receive requests only as a registration authority: in its validity period,
/// and either issued by one of those CA certificates with the extended key usage id-kp-cmcRA (1.3.6.1.5.5.7.3.28) or certificate request agent (1.3.6.1.4.1.311.20.2.1),
/// or named in <see cref="ScepOptions.RegistrationAuthoritySha256"/>. The rest are listed in <see cref="Certificates"/> and not believed.</para>
/// <para>Fetched without a fingerprint, or read with <see cref="ScepClient.ParseCaCertificates"/>, every listed certificate in its validity period is believed.</para>
/// </remarks>
public sealed class ScepCaCertificates
{
    private readonly IReadOnlyList<(Certificate Certificate, string Why)> _turnedDown;

    internal ScepCaCertificates(IReadOnlyList<Certificate> certificates)
        : this(certificates, certificates, certificates, [])
    {
    }

    private ScepCaCertificates(IReadOnlyList<Certificate> certificates, IReadOnlyList<Certificate> authorities, IReadOnlyList<Certificate> speakers, IReadOnlyList<(Certificate, string)> turnedDown)
    {
        Certificates = certificates;
        Authorities = authorities;
        Speakers = speakers;
        _turnedDown = turnedDown;
    }

    /// <summary>Everything the server sent: the CA certificate, or the CA and RA certificates. Being listed does not make a certificate trusted.</summary>
    public IReadOnlyList<Certificate> Certificates { get; }

    /// <summary>The CA certificate: the first believed one that is not an end-entity certificate, or the first believed one.</summary>
    public Certificate Ca => Certificates.FirstOrDefault(c => IsCaFlagged(c) && Authorities.Contains(c)) ?? Authorities[0];

    /// <summary>
    /// The certificate requests are encrypted to, chosen among the believed ones: an RSA certificate whose key usage allows key encipherment, the registration
    /// authority's before the CA's (RFC 8894 §2.2).
    /// </summary>
    public Certificate Recipient => Choose(Speakers);

    /// <summary>The certificates an issued certificate may be signed by.</summary>
    internal IReadOnlyList<Certificate> Authorities { get; }

    /// <summary>The certificates that may sign an answer and receive a request.</summary>
    internal IReadOnlyList<Certificate> Speakers { get; }

    private static bool IsCaFlagged(Certificate c) => c.TryGetExtension(out BasicConstraints? b) && b?.IsCA == true;

    private static bool IsRsa(Certificate c) => c.PublicKey.Algorithm.Oid == KnownOids.RsaEncryption;

    private static bool CanEncipher(Certificate c) => IsRsa(c) && EnrollmentAuthority.KeyUsageAllows(c, KeyUsages.KeyEncipherment);

    private Certificate Choose(IReadOnlyList<Certificate> usable) =>
        usable.FirstOrDefault(c => !IsCaFlagged(c) && CanEncipher(c))
        ?? usable.FirstOrDefault(CanEncipher)
        ?? usable.FirstOrDefault(static c => !IsCaFlagged(c))
        ?? (usable.Count > 0 ? usable[0] : Ca);

    /// <summary>Applies the caller's fingerprints to what the server listed.</summary>
    internal static ScepCaCertificates Judge(IReadOnlyList<Certificate> listed, ReadOnlySpan<byte> expectedSha256, IReadOnlyList<ReadOnlyMemory<byte>> registrationAuthorities, DateTimeOffset now)
    {
        Certificate? pinned = null;
        foreach (Certificate c in listed)
        {
            if (CryptographicOperations.FixedTimeEquals(c.ComputeFingerprint(HashAlgorithmName.SHA256), expectedSha256))
            {
                pinned = c;
                break;
            }
        }

        if (pinned is null)
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "no CA certificate matches the expected fingerprint");
        }

        if (!EnrollmentAuthority.InDate(pinned, now))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the certificate with the expected fingerprint is outside its validity period: " + EnrollmentAuthority.Describe(pinned));
        }

        List<Certificate> authorities = EnrollmentAuthority.Extend([pinned], listed, now);
        var speakers = new List<Certificate>(authorities);
        var turnedDown = new List<(Certificate, string)>();
        foreach (Certificate c in listed)
        {
            if (authorities.Any(a => EnrollmentAuthority.Same(a, c)))
            {
                continue;
            }

            if (!EnrollmentAuthority.InDate(c, now))
            {
                turnedDown.Add((c, "it is outside its validity period"));
                continue;
            }

            byte[] fingerprint = c.ComputeFingerprint(HashAlgorithmName.SHA256);
            if (registrationAuthorities.Any(f => f.Span.SequenceEqual(fingerprint)))
            {
                speakers.Add(c);
            }
            else if (!EnrollmentAuthority.IssuedBy(c, authorities))
            {
                turnedDown.Add((c, "the pinned CA did not issue it"));
            }
            else if (EnrollmentAuthority.HasUsage(c, EnrollmentAuthority.CmcRa, EnrollmentAuthority.CertificateRequestAgent))
            {
                speakers.Add(c);
            }
            else
            {
                turnedDown.Add((c, "it has no registration authority extended key usage"));
            }
        }

        // In the order the server listed them: the first believed CA is the one CertPoll and GetCert name as the issuer.
        return new ScepCaCertificates(listed, authorities, [.. listed.Where(speakers.Contains)], turnedDown);
    }

    /// <summary>The recipient at <paramref name="now"/>, or a refusal before anything is sent.</summary>
    internal Certificate RecipientAt(DateTimeOffset now)
    {
        List<Certificate> usable = [.. Speakers.Where(c => EnrollmentAuthority.InDate(c, now))];
        if (usable.Count == 0)
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the request was not sent: no listed certificate is in its validity period" + TurnedDown());
        }

        Certificate chosen = Choose(usable);
        // A listed end-entity certificate that was turned down may be the one that decrypts; a CA certificate not meant for encryption is no substitute for it.
        if (!EnrollmentAuthority.KeyUsageAllows(chosen, KeyUsages.KeyEncipherment) && _turnedDown.Any(t => !IsCaFlagged(t.Certificate)))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the request was not sent: no believed certificate may receive it" + TurnedDown());
        }

        return chosen;
    }

    /// <summary>For an error message: what was not believed, why, and what a caller can do about it.</summary>
    internal string TurnedDown()
    {
        if (_turnedDown.Count == 0)
        {
            return string.Empty;
        }

        string list = string.Concat(_turnedDown.Take(3).Select(static t => "; turned down " + EnrollmentAuthority.Describe(t.Certificate) + ": " + t.Why));
        if (_turnedDown.All(static t => IsCaFlagged(t.Certificate)))
        {
            return list + ". If the CA certificate was replaced, get the new fingerprint from the CA's operator";
        }

        return list + ". If one of them is your CA's registration authority certificate and is in its validity period, ask the CA's operator for its SHA-256 by a channel "
            + "you trust, compare, and add it to ScepOptions.RegistrationAuthoritySha256. Do not copy it from this message unconfirmed: the list came over an unprotected connection";
    }
}

/// <summary>How a SCEP transaction stands.</summary>
public enum ScepStatus
{
    /// <summary>The CA issued the certificate (pkiStatus SUCCESS).</summary>
    Success = 0,

    /// <summary>The CA has not decided; poll with <see cref="ScepClient.PollAsync"/> (pkiStatus PENDING).</summary>
    Pending = 3,

    /// <summary>The CA refused; see <see cref="ScepResult.FailInfo"/> (pkiStatus FAILURE).</summary>
    Failure = 2,
}

/// <summary>The reason of a SCEP failure (RFC 8894 §3.2.1.4.4).</summary>
public enum ScepFailInfo
{
    /// <summary>Unrecognised or unsupported algorithm.</summary>
    BadAlg = 0,

    /// <summary>Integrity check failed.</summary>
    BadMessageCheck = 1,

    /// <summary>The transaction was not permitted or supported.</summary>
    BadRequest = 2,

    /// <summary>The signingTime was not sufficiently close to the system time.</summary>
    BadTime = 3,

    /// <summary>No certificate could be identified matching the provided criteria.</summary>
    BadCertId = 4,
}

/// <summary>The outcome of one SCEP transaction message.</summary>
public sealed class ScepResult
{
    internal ScepResult(ScepStatus status, string transactionId)
    {
        Status = status;
        TransactionId = transactionId;
    }

    /// <summary>SUCCESS, PENDING or FAILURE.</summary>
    public ScepStatus Status { get; }

    /// <summary>The transaction identifier of the exchange.</summary>
    public string TransactionId { get; }

    /// <summary>On failure, the CA's reason; null when it gave none.</summary>
    public ScepFailInfo? FailInfo { get; internal set; }

    /// <summary>On success to an enrolment or <c>GetCert</c>: the certificate first, checked against the CA's key, then any others the answer carried, which are not checked.</summary>
    public IReadOnlyList<Certificate> Certificates { get; internal set; } = [];

    /// <summary>On success to <c>GetCRL</c>: the revocation list.</summary>
    public CertificateRevocationList? Crl { get; internal set; }

    /// <summary>The certificate the response was signed by (a believed CA or RA certificate, see <see cref="ScepCaCertificates"/>).</summary>
    public Certificate? Signer { get; internal set; }

    internal ScepPending? Pending { get; set; }
}

/// <summary>What <see cref="ScepClient.PollAsync"/> needs to ask again; kept inside a PENDING <see cref="ScepResult"/>.</summary>
internal sealed record ScepPending(string TransactionId, byte[] IssuerAndSubject, Certificate SignerCertificate, ISigningKey SignerKey, ScepCaCertificates Ca, ISigningKey DecryptionKey, PublicKeyInfo RequestedKey);

/// <summary>Choices for <see cref="ScepClient"/>.</summary>
public sealed class ScepOptions
{
    /// <summary>Sends the requests. Null makes one over <see cref="HttpTransport"/>.</summary>
    public Fetcher? Fetcher { get; init; }

    /// <summary>The CA identifier some servers use to tell CAs apart (the <c>message</c> parameter of <c>GetCACaps</c> and <c>GetCACert</c>, RFC 8894 §3.5.1). Null sends none.</summary>
    public string? CaIdentifier { get; init; }

    /// <summary>The largest response read (default 4 MiB).</summary>
    public long MaxResponseBytes { get; init; } = 4L << 20;

    /// <summary>Allow triple-DES content encryption when the server offers no AES (default false: such a server is refused).</summary>
    public bool AllowTripleDes { get; init; }

    /// <summary>Allow SHA-1 for the message signature when the server offers nothing stronger (default false).</summary>
    public bool AllowSha1 { get; init; }

    /// <summary>The clock for the validity of the transient self-signed certificate. Default: the system clock.</summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;

    /// <summary>
    /// SHA-256 fingerprints of registration authority certificates the caller has confirmed with the CA's operator. A listed certificate with one of them may sign answers
    /// and receive requests, while in its validity period, although it has no registration authority extended key usage or was not issued by the pinned CA (for example a
    /// self-signed decryption certificate). Used only when a CA fingerprint is given. Default empty.
    /// </summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> RegistrationAuthoritySha256 { get; init; } = [];

    /// <summary>Send the message by GET (base64 in the URL) even when the server accepts POST. Default false.</summary>
    public bool ForceGet { get; init; }
}

/// <summary>
/// A SCEP client (RFC 8894) on our CMS: the PKIMessage is a CMS SignedData whose content is an EnvelopedData for the CA, and the answer is a CertRep signed by the CA or RA.
/// </summary>
/// <remarks>
/// Trust starts with the CA certificate. Authenticate it out of band (RFC 8894 §4.2.1 and the fingerprint rule of §3.2.2): pass its SHA-256 fingerprint to
/// <see cref="GetCaCertificatesAsync"/>, which refuses a set that does not contain it. Responses are accepted only when signed by the CA or a registration authority it authorised
/// (see <see cref="ScepCaCertificates"/>), an issued certificate must be signed by the CA or an intermediate under it, the transaction
/// identifier matches, and <c>recipientNonce</c> equals the nonce that was sent. SCEP's key transport is RSAES-PKCS1-v1_5 (RFC 8894 §3.1); requests are encrypted with AES
/// (or triple DES only with <see cref="ScepOptions.AllowTripleDes"/>), and signed with SHA-256 or stronger unless <see cref="ScepOptions.AllowSha1"/> is set.
/// </remarks>
public sealed class ScepClient
{
    private const string MessageType = "2.16.840.1.113733.1.9.2";
    private const string PkiStatus = "2.16.840.1.113733.1.9.3";
    private const string FailInfoOid = "2.16.840.1.113733.1.9.4";
    private const string SenderNonce = "2.16.840.1.113733.1.9.5";
    private const string RecipientNonce = "2.16.840.1.113733.1.9.6";
    private const string TransactionIdOid = "2.16.840.1.113733.1.9.7";

    private readonly Uri _url;
    private readonly ScepOptions _options;
    private readonly Fetcher _fetcher;
    private ScepCapabilities? _capabilities;

    /// <summary>Creates a client.</summary>
    /// <param name="url">The SCEP server URL, for example <c>http://host/scep</c>; query parameters are added per operation.</param>
    /// <param name="options">Choices; null for the defaults.</param>
    public ScepClient(Uri url, ScepOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(url);
        _url = url;
        _options = options ?? new ScepOptions();
        _fetcher = _options.Fetcher ?? new Fetcher(new HttpTransport(), new FetchOptions { MaxResponseBytes = _options.MaxResponseBytes });
    }

    /// <summary>Asks what the server supports. An error answer or an empty one means no optional capability (RFC 8894 §3.5.2: servers that predate it answer 404 or 400).</summary>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<ScepCapabilities> GetCapabilitiesAsync(CancellationToken cancellationToken = default)
    {
        if (_capabilities is { } c)
        {
            return c;
        }

        FetchResult r = await GetAsync("GetCACaps", cancellationToken).ConfigureAwait(false);
        if (r.StatusCode is null)
        {
            throw EnrollmentHttp.TransportFailure(r, "GetCACaps");
        }

        _capabilities = r.IsSuccess ? ScepCapabilities.Parse(r.Body.Span) : new ScepCapabilities([]);
        return _capabilities;
    }

    /// <summary>Fetches the CA (and RA) certificates.</summary>
    /// <param name="expectedSha256">The SHA-256 fingerprint the caller got from the CA's operator. When given, the answer must contain a certificate with it, else <see cref="EnrollmentFailure.VerificationFailed"/>. Null skips the check: then anyone who can alter this one answer owns the enrolment. A fingerprint also restricts which of the other certificates are believed: see <see cref="ScepCaCertificates"/>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<ScepCaCertificates> GetCaCertificatesAsync(ReadOnlyMemory<byte> expectedSha256 = default, CancellationToken cancellationToken = default)
    {
        FetchResult r = await GetAsync("GetCACert", cancellationToken).ConfigureAwait(false);
        if (!r.IsSuccess)
        {
            throw r.StatusCode is { } s
                ? new EnrollmentException(EnrollmentFailure.Rejected, $"GetCACert was refused with HTTP {s}") { HttpStatus = s, Fetch = r }
                : EnrollmentHttp.TransportFailure(r, "GetCACert");
        }

        ScepCaCertificates ca = ParseCaCertificates(r.Body);
        return expectedSha256.IsEmpty ? ca : ScepCaCertificates.Judge(ca.Certificates, expectedSha256.Span, _options.RegistrationAuthoritySha256, _options.Time.GetUtcNow());
    }

    /// <summary>Reads a <c>GetCACert</c> body: one DER certificate, or a certs-only CMS message (RFC 8894 §4.2).</summary>
    /// <param name="body">The body.</param>
    /// <exception cref="EnrollmentException">It is neither.</exception>
    public static ScepCaCertificates ParseCaCertificates(ReadOnlyMemory<byte> body)
    {
        if (Certificate.TryParse(body, out Certificate? single) && single is not null)
        {
            return new ScepCaCertificates([single]);
        }

        IReadOnlyList<Certificate> list = EstClient.ParseCertsOnly(body, 20);
        return new ScepCaCertificates(list);
    }

    /// <summary>Requests a certificate (PKCSReq, RFC 8894 §3.3.1) with a first-time identity: a transient self-signed certificate over the request's key.</summary>
    /// <param name="ca">The pinned CA certificates from <see cref="GetCaCertificatesAsync"/>.</param>
    /// <param name="request">The PKCS #10 request; put the challenge password in it (RFC 8894 §3.2.2).</param>
    /// <param name="key">The private key of <paramref name="request"/>. SCEP needs an RSA key: it signs the message and decrypts the answer.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>SUCCESS with the certificate, PENDING (poll), or FAILURE.</returns>
    public async ValueTask<ScepResult> EnrollAsync(ScepCaCertificates ca, CertificateSigningRequest request, IRsaKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(key);
        Certificate transient = TransientCertificate(request, key);
        return await SendEnrollmentAsync(ca, request, transient, key, "19", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Renews with an existing certificate (RenewalReq, RFC 8894 §3.3.1.2): the message is signed by the certificate being renewed, the request carries the new key.</summary>
    /// <param name="ca">The pinned CA certificates.</param>
    /// <param name="request">The PKCS #10 request for the new key.</param>
    /// <param name="currentCertificate">The certificate being renewed.</param>
    /// <param name="currentKey">Its private key (RSA).</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public ValueTask<ScepResult> RenewAsync(ScepCaCertificates ca, CertificateSigningRequest request, Certificate currentCertificate, IRsaKey currentKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(currentCertificate);
        ArgumentNullException.ThrowIfNull(currentKey);
        return SendEnrollmentAsync(ca, request, currentCertificate, currentKey, "17", cancellationToken);
    }

    /// <summary>Asks again about a PENDING transaction (CertPoll, RFC 8894 §3.3.3).</summary>
    /// <param name="pending">A result whose <see cref="ScepResult.Status"/> is <see cref="ScepStatus.Pending"/>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async ValueTask<ScepResult> PollAsync(ScepResult pending, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pending);
        ScepPending p = pending.Pending ?? throw new ArgumentException("the result is not a pending transaction", nameof(pending));
        return await ExchangeAsync(p.Ca, "20", p.TransactionId, p.IssuerAndSubject, p.SignerCertificate, p.SignerKey, p.DecryptionKey, p.IssuerAndSubject, p.RequestedKey, default, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Fetches an issued certificate by issuer and serial number (GetCert, RFC 8894 §3.3.4).</summary>
    /// <param name="ca">The pinned CA certificates.</param>
    /// <param name="serial">The serial number's big-endian bytes.</param>
    /// <param name="signerCertificate">The certificate to sign with (an enrolled one, or a transient one).</param>
    /// <param name="signerKey">Its RSA key.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public ValueTask<ScepResult> GetCertificateAsync(ScepCaCertificates ca, ReadOnlyMemory<byte> serial, Certificate signerCertificate, IRsaKey signerKey, CancellationToken cancellationToken = default) =>
        QueryAsync(ca, "21", serial, signerCertificate, signerKey, cancellationToken);

    /// <summary>Fetches the CRL that covers a certificate (GetCRL, RFC 8894 §3.3.5).</summary>
    /// <param name="ca">The pinned CA certificates.</param>
    /// <param name="serial">The serial number of the certificate in question.</param>
    /// <param name="signerCertificate">The certificate to sign with.</param>
    /// <param name="signerKey">Its RSA key.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public ValueTask<ScepResult> GetCrlAsync(ScepCaCertificates ca, ReadOnlyMemory<byte> serial, Certificate signerCertificate, IRsaKey signerKey, CancellationToken cancellationToken = default) =>
        QueryAsync(ca, "22", serial, signerCertificate, signerKey, cancellationToken);

    private ValueTask<ScepResult> QueryAsync(ScepCaCertificates ca, string type, ReadOnlyMemory<byte> serial, Certificate signer, IRsaKey key, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ca);
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(key);
        // IssuerAndSerialNumber of the CA's certificate and the wanted serial (RFC 8894 §3.3.4).
        byte[] body = DerWriter.Sequence(ca.Ca.Subject.Encoded.ToArray(), DerWriter.UnsignedInteger(serial.Span));
        string txid = Convert.ToHexString(SHA256.HashData(body));
        return ExchangeAsync(ca, type, txid, body, signer, key, key, null, null, serial, cancellationToken);
    }

    private async ValueTask<ScepResult> SendEnrollmentAsync(ScepCaCertificates ca, CertificateSigningRequest request, Certificate signerCertificate, IRsaKey signerKey, string messageType, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ca);
        // The transaction identifier names the request's key, so a retry of the same request is the same transaction (RFC 8894 §3.2.1.1).
        string txid = Convert.ToHexString(SHA256.HashData(request.PublicKey.Encoded.Span));
        // CertPoll (RFC 8894 §3.3.3) is asked with the CA's issuer name and the request's subject.
        byte[] issuerAndSubject = DerWriter.Sequence(ca.Ca.Subject.Encoded.ToArray(), request.Subject.Encoded.ToArray());
        return await ExchangeAsync(ca, messageType, txid, request.Encoded.ToArray(), signerCertificate, signerKey, signerKey, issuerAndSubject, request.PublicKey, default, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<ScepResult> ExchangeAsync(ScepCaCertificates ca, string messageType, string transactionId, byte[] content, Certificate signerCertificate, ISigningKey signerKey, ISigningKey decryptionKey, byte[]? pollBody, PublicKeyInfo? requestedKey, ReadOnlyMemory<byte> serial, CancellationToken cancellationToken)
    {
        ScepCapabilities caps = await GetCapabilitiesAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = _options.Time.GetUtcNow();
        Certificate recipient = ca.RecipientAt(now);
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        byte[] message = BuildMessage(recipient, caps, messageType, transactionId, nonce, content, signerCertificate, signerKey);

        FetchResult r;
        if (caps.PostPkiOperation && !_options.ForceGet)
        {
            r = await _fetcher.FetchAsync(new FetchRequest
            {
                Uri = Operation("PKIOperation", null),
                Method = "POST",
                Body = message,
                Headers = [new("Content-Type", "application/x-pki-message")],
                Origin = UrlOrigin.Caller,
                MaxResponseBytes = _options.MaxResponseBytes,
                KeepErrorBody = true,
            }, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            // RFC 8894 §4.3 (and the original draft's GET): the message is base64 in the query, URL-encoded.
            r = await _fetcher.FetchAsync(new FetchRequest
            {
                Uri = Operation("PKIOperation", Uri.EscapeDataString(Convert.ToBase64String(message))),
                Origin = UrlOrigin.Caller,
                MaxResponseBytes = _options.MaxResponseBytes,
                KeepErrorBody = true,
            }, cancellationToken).ConfigureAwait(false);
        }

        if (!r.IsSuccess)
        {
            throw r.StatusCode is { } s
                ? new EnrollmentException(EnrollmentFailure.Rejected, $"PKIOperation was refused with HTTP {s}" + ca.TurnedDown()) { HttpStatus = s, Detail = EnrollmentHttp.Utf8(r.Body), Fetch = r }
                : EnrollmentHttp.TransportFailure(r, "PKIOperation");
        }

        ScepResult result = ParseResponse(r.Body, ca, transactionId, nonce, decryptionKey, messageType, requestedKey, serial.Span, _options.Time.GetUtcNow());
        if (result.Status == ScepStatus.Pending && pollBody is not null && requestedKey is not null)
        {
            result.Pending = new ScepPending(transactionId, pollBody, signerCertificate, signerKey, ca, decryptionKey, requestedKey);
        }

        return result;
    }

    private byte[] BuildMessage(Certificate recipient, ScepCapabilities caps, string messageType, string transactionId, byte[] nonce, byte[] content, Certificate signerCertificate, ISigningKey signerKey)
    {
        string? cipher = caps.Aes ? CmsOids.Aes256Cbc : _options.AllowTripleDes ? CmsOids.TripleDesCbc : null;
        if (cipher is null)
        {
            throw new EnrollmentException(EnrollmentFailure.NotSupported, "the server does not offer AES and triple DES is not allowed (ScepOptions.AllowTripleDes)");
        }

        string digest = caps.Sha256 ? KnownOids.Sha256 : caps.Sha512 ? KnownOids.Sha512 : _options.AllowSha1 && caps.Sha1 ? KnownOids.Sha1 : throw new EnrollmentException(EnrollmentFailure.NotSupported, "the server offers no hash stronger than MD5/SHA-1 and ScepOptions.AllowSha1 is not set");

        // RFC 8894 §3.3.2: the pkiMessage content is EnvelopedData for the CA (or RA), key transport RSAES-PKCS1-v1_5 (§3.1).
        EnvelopedData env = EnvelopedData.Create(
            content,
            [CmsRecipient.KeyTransport(recipient, KeyTransportScheme.Pkcs1V15)],
            new CmsEncryptOptions { ContentEncryption = cipher, AllowLegacy = true });

        var attrs = new List<CmsAttributeEntry>
        {
            CmsAttributeEntry.Create(MessageType, Printable(messageType)),
            CmsAttributeEntry.Create(TransactionIdOid, Printable(transactionId)),
            CmsAttributeEntry.Create(SenderNonce, DerWriter.OctetString(nonce)),
        };
        SignedData sd = SignedData.Create(
            env.Encoded.Span,
            [new CmsSignerSpec
            {
                Certificate = signerCertificate,
                Key = signerKey,
                DigestAlgorithm = digest,
                AdditionalSignedAttributes = attrs,
                SigningCertificate = EssSigningCertificate.None,
            }],
            new SignedDataOptions { IncludeSignerCertificates = true });
        return sd.Encoded.ToArray();
    }

    private static ScepResult ParseResponse(ReadOnlyMemory<byte> body, ScepCaCertificates ca, string transactionId, byte[] senderNonce, ISigningKey decryptionKey, string requestType, PublicKeyInfo? requestedKey, ReadOnlySpan<byte> serial, DateTimeOffset now)
    {
        SignedData sd;
        try
        {
            sd = SignedData.Parse(body);
        }
        catch (CmsParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the response is not a CMS SignedData: " + ex.Message, ex);
        }

        if (sd.Signers.Count != 1)
        {
            throw JsonIn.Bad("a CertRep has exactly one signer");
        }

        SignerInfo si = sd.Signers[0];
        var verifyOptions = new SignedDataVerifyOptions { ExtraCertificates = ca.Certificates, AnyOfKeyUsages = KeyUsages.None };
        // A FAILURE or PENDING CertRep has no content (RFC 8894 §3.3.2): its signature is over the digest of nothing.
        SignedDataReport report = sd.HasEncapsulatedContent ? sd.Verify(verifyOptions) : sd.Verify(ReadOnlySpan<byte>.Empty, verifyOptions);
        SignerReport sr = report.Signers[0];
        if (!sr.IsValid || sr.Certificate is null)
        {
            string why = string.Join("; ", sr.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported).Select(static c => c.Rule + ": " + c.Reason));
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the CertRep signature does not verify" + (why.Length > 0 ? " (" + why + ")" : string.Empty));
        }

        // The signer must be the CA or a registration authority it authorised: a valid signature by anybody else proves nothing about the CA.
        if (!ca.Speakers.Any(c => EnrollmentAuthority.Same(c, sr.Certificate)))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the CertRep is signed by a certificate that may not answer for the CA: " + EnrollmentAuthority.Describe(sr.Certificate) + ca.TurnedDown());
        }

        if (!EnrollmentAuthority.InDate(sr.Certificate, now))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the CertRep's signer certificate is outside its validity period: " + EnrollmentAuthority.Describe(sr.Certificate));
        }

        string type = Text(si, MessageType) ?? throw JsonIn.Bad("the CertRep has no messageType");
        if (type != "3")
        {
            throw JsonIn.Bad($"the response's messageType is {type}, not CertRep (3)");
        }

        string txid = Text(si, TransactionIdOid) ?? throw JsonIn.Bad("the CertRep has no transactionID");
        if (txid != transactionId)
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the CertRep answers another transaction");
        }

        byte[] recipientNonce = Octets(si, RecipientNonce) ?? throw JsonIn.Bad("the CertRep has no recipientNonce");
        if (!CryptographicOperations.FixedTimeEquals(recipientNonce, senderNonce))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the CertRep's recipientNonce is not the nonce that was sent");
        }

        string status = Text(si, PkiStatus) ?? throw JsonIn.Bad("the CertRep has no pkiStatus");
        var result = new ScepResult(status switch { "0" => ScepStatus.Success, "2" => ScepStatus.Failure, "3" => ScepStatus.Pending, _ => throw JsonIn.Bad($"unknown pkiStatus {status}") }, txid) { Signer = sr.Certificate };
        if (result.Status == ScepStatus.Failure)
        {
            string? fail = Text(si, FailInfoOid);
            result.FailInfo = fail is not null && int.TryParse(fail, out int f) && f is >= 0 and <= 4 ? (ScepFailInfo)f : null;
            return result;
        }

        if (result.Status == ScepStatus.Pending)
        {
            return result;
        }

        if (!sd.HasEncapsulatedContent || sd.EncapsulatedContent.IsEmpty)
        {
            throw JsonIn.Bad("a SUCCESS CertRep has no content");
        }

        byte[] inner;
        try
        {
            EnvelopedData env = EnvelopedData.Parse(sd.EncapsulatedContent);
            using CmsDecryptionKey dk = CmsDecryptionKey.FromKey(decryptionKey, null, ownsKey: false);
            inner = env.Decrypt(dk);
        }
        catch (CmsParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the CertRep content is not an EnvelopedData: " + ex.Message, ex);
        }
        catch (CryptographicException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the CertRep content does not decrypt with our key", ex);
        }

        try
        {
            SignedData degenerate = SignedData.Parse(inner);
            if (requestType == "22")
            {
                result.Crl = degenerate.Crls.Count > 0 ? degenerate.Crls[0] : throw JsonIn.Bad("the GetCRL answer holds no CRL");
            }
            else
            {
                result.Certificates = degenerate.Certificates.Count > 0
                    ? IssuedFirst(degenerate.Certificates, sd.Certificates, ca, requestedKey, serial, now)
                    : throw JsonIn.Bad("the answer holds no certificate");
            }
        }
        catch (CmsParseException ex)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, "the decrypted content is not a certs-only message: " + ex.Message, ex);
        }

        return result;
    }

    /// <summary>The certificate that was asked for, moved to the front, after checking that the CA issued it (RFC 8894 §2.2, §3.3.2.1).</summary>
    private static List<Certificate> IssuedFirst(IReadOnlyList<Certificate> answered, IReadOnlyList<Certificate> carried, ScepCaCertificates ca, PublicKeyInfo? requestedKey, ReadOnlySpan<byte> serial, DateTimeOffset now)
    {
        // An intermediate that issued it may come with the answer: it counts when the CA issued it in turn.
        List<Certificate> issuers = EnrollmentAuthority.Extend(ca.Authorities, answered.Concat(carried), now);
        Certificate? wanted;
        if (requestedKey is not null)
        {
            // A certificate for some other key is not the one that was asked for, and the caller would pair it with this key.
            List<Certificate> forKey = [.. answered.Where(c => c.PublicKey.Equals(requestedKey))];
            if (forKey.Count == 0)
            {
                throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "none of the issued certificates carries the requested public key");
            }

            wanted = forKey.FirstOrDefault(c => EnrollmentAuthority.IssuedBy(c, issuers));
        }
        else
        {
            Certificate? match = null;
            foreach (Certificate c in answered)
            {
                if (c.SerialNumber.Span.TrimStart((byte)0).SequenceEqual(serial.TrimStart((byte)0)))
                {
                    match = c;
                    break;
                }
            }

            match ??= answered[0];
            wanted = EnrollmentAuthority.IssuedBy(match, issuers) ? match : null;
        }

        if (wanted is null)
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the returned certificate was not issued by the CA or an intermediate under it; if the CA certificate was replaced, get the new fingerprint from the CA's operator");
        }

        return [wanted, .. answered.Where(c => !ReferenceEquals(c, wanted))];
    }

    private Certificate TransientCertificate(CertificateSigningRequest request, IRsaKey key)
    {
        // RFC 8894 §2.3: a client without a certificate signs with a self-signed one over the key it is enrolling.
        DateTimeOffset now = _options.Time.GetUtcNow();
        return CertificateBuilder.CreateSelfSigned(
            new CertificateOptions { Subject = request.Subject, PublicKey = key.PublicKey, NotBefore = now.AddMinutes(-5), NotAfter = now.AddDays(1) },
            X509Signer.FromKey(key));
    }

    private static byte[] Printable(string s) => DerWriter.Tlv(0x13, Encoding.ASCII.GetBytes(s));

    private static string? Text(SignerInfo si, string oid)
    {
        CmsAttributeEntry? e = si.FindSigned(oid);
        if (e is null || e.Values.Count != 1)
        {
            return null;
        }

        return Asn1Element.TryRead(e.Values[0], out Asn1Element el, out _, out _) && el.Tag.TagClass == Asn1TagClass.Universal && el.Tag.TagNumber is Asn1Tags.PrintableString or Asn1Tags.Utf8String or Asn1Tags.Ia5String
            ? Encoding.ASCII.GetString(el.Content.Span)
            : null;
    }

    private static byte[]? Octets(SignerInfo si, string oid)
    {
        CmsAttributeEntry? e = si.FindSigned(oid);
        return e is not null && e.Values.Count == 1 && Asn1Element.TryRead(e.Values[0], out Asn1Element el, out _, out _) && el.IsUniversal(Asn1Tags.OctetString) ? el.Content.ToArray() : null;
    }

    private async ValueTask<FetchResult> GetAsync(string operation, CancellationToken cancellationToken) =>
        await _fetcher.FetchAsync(new FetchRequest
        {
            Uri = Operation(operation, _options.CaIdentifier is { } id ? Uri.EscapeDataString(id) : null),
            Origin = UrlOrigin.Caller,
            MaxResponseBytes = _options.MaxResponseBytes,
            KeepErrorBody = true,
        }, cancellationToken).ConfigureAwait(false);

    private Uri Operation(string operation, string? message)
    {
        string baseUrl = _url.AbsoluteUri;
        char sep = baseUrl.Contains('?', StringComparison.Ordinal) ? '&' : '?';
        return new Uri(baseUrl + sep + "operation=" + operation + (message is null ? string.Empty : "&message=" + message));
    }
}
