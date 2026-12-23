using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Online.Enrollment;

/// <summary>Which certificate request message to send (RFC 4210 §5.3).</summary>
public enum CmpRequestType
{
    /// <summary>Initialization request (<c>ir</c>): the first certificate of an end entity, normally protected by a shared secret.</summary>
    Initialization = 0,

    /// <summary>Certification request (<c>cr</c>): a further certificate for an already enrolled entity.</summary>
    Certification = 1,

    /// <summary>Key update request (<c>kur</c>): a replacement for an existing certificate, protected by that certificate's key and naming it in an <c>oldCertID</c> control (RFC 9483 §4.1.3).</summary>
    KeyUpdate = 2,
}

/// <summary>Choices for <see cref="CmpClient"/>.</summary>
public sealed class CmpOptions
{
    /// <summary>How requests are protected and responses checked. Required.</summary>
    public required CmpProtection Protection { get; init; }

    /// <summary>Sends the requests. Null makes one over <see cref="HttpTransport"/>.</summary>
    public Fetcher? Fetcher { get; init; }

    /// <summary>The CA's name, sent as the header's <c>recipient</c> (RFC 9483 §3.1). Null sends the NULL-DN.</summary>
    public DistinguishedName? Recipient { get; init; }

    /// <summary>
    /// Whom a signature-protected response may be signed by. A certificate listed here may sign (with the digitalSignature key usage, if it has a key usage and is not a CA
    /// certificate; RFC 9483 §3.5). Any other signer needs a valid path to a CA certificate listed here, and must be a CA certificate itself or carry the extended key usage
    /// id-kp-cmcRA or id-kp-cmcCA (RFC 9810 §4.5), with digitalSignature if it has a key usage and is not a CA certificate. A server whose certificate has neither is accepted by listing that certificate. Not used for MAC protection.
    /// </summary>
    public IReadOnlyList<Certificate> TrustedServerCertificates { get; init; } = [];

    /// <summary>Ask the CA to skip the confirmation round (<c>implicitConfirm</c>, RFC 9810 §5.1.1.1). Default false: the client sends <c>certConf</c> and waits for <c>pkiconf</c>, so the CA learns that the certificate arrived intact.</summary>
    public bool ImplicitConfirm { get; init; }

    /// <summary>The header's <c>pvno</c>: 2 (RFC 4210, the default, understood everywhere) or 3 (RFC 9810).</summary>
    public int ProtocolVersion { get; init; } = 2;

    /// <summary>The longest the client waits in total for a <c>waiting</c> request to be granted (default 5 minutes).</summary>
    public TimeSpan MaxPollTime { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>The longest single wait between polls, whatever <c>checkAfter</c> asks (default 60 seconds).</summary>
    public TimeSpan MaxCheckAfter { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The largest response read (default 4 MiB).</summary>
    public long MaxResponseBytes { get; init; } = 4L << 20;

    /// <summary>The clock for message times and waits. Default: the system clock.</summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;
}

/// <summary>What to ask a CA for in a CRMF-based request.</summary>
public sealed class CmpCertificateRequest
{
    /// <summary>The requested subject.</summary>
    public required DistinguishedName Subject { get; init; }

    /// <summary>The key pair to certify. It signs the proof of possession (RFC 4211 §4.1), so it must be a signing key: RSA, ECDSA, EdDSA, ML-DSA or composite ML-DSA.</summary>
    public required ISigningKey Key { get; init; }

    /// <summary>Extensions to request (subjectAltName, keyUsage and so on).</summary>
    public IReadOnlyList<Extension> Extensions { get; init; } = [];

    /// <summary>For <see cref="CmpRequestType.KeyUpdate"/>: the certificate being replaced.</summary>
    public Certificate? OldCertificate { get; init; }
}

/// <summary>The end of a CMP certificate request.</summary>
public sealed class CmpCertificateResult
{
    internal CmpCertificateResult(CmpStatusInfo status, Certificate? certificate, IReadOnlyList<Certificate> caPublications, IReadOnlyList<Certificate> extraCertificates, bool confirmed, int polls)
    {
        Status = status;
        Certificate = certificate;
        CaPublications = caPublications;
        ExtraCertificates = extraCertificates;
        Confirmed = confirmed;
        Polls = polls;
    }

    /// <summary>The CA's final status.</summary>
    public CmpStatusInfo Status { get; }

    /// <summary>The issued certificate, null when the request was refused.</summary>
    public Certificate? Certificate { get; }

    /// <summary>The CA certificates the server published in <c>caPubs</c>: unauthenticated by themselves, so pin them yourself before trusting them.</summary>
    public IReadOnlyList<Certificate> CaPublications { get; }

    /// <summary>The certificates in the response's <c>extraCerts</c>, typically the chain.</summary>
    public IReadOnlyList<Certificate> ExtraCertificates { get; }

    /// <summary>True when the CA acknowledged the certificate (<c>pkiconf</c>) or agreed to implicit confirmation.</summary>
    public bool Confirmed { get; }

    /// <summary>How many <c>pollReq</c> messages were needed.</summary>
    public int Polls { get; }
}

/// <summary>Revocation reasons CMP can carry (RFC 5280 §5.3.1).</summary>
public enum CmpRevocationReason
{
    /// <summary>No reason (0).</summary>
    Unspecified = 0,

    /// <summary>The key was compromised (1).</summary>
    KeyCompromise = 1,

    /// <summary>The CA key was compromised (2).</summary>
    CaCompromise = 2,

    /// <summary>The affiliation changed (3).</summary>
    AffiliationChanged = 3,

    /// <summary>The certificate was superseded (4).</summary>
    Superseded = 4,

    /// <summary>The operation ceased (5).</summary>
    CessationOfOperation = 5,

    /// <summary>The certificate is on hold (6).</summary>
    CertificateHold = 6,

    /// <summary>A privilege was withdrawn (9).</summary>
    PrivilegeWithdrawn = 9,

    /// <summary>The attribute authority was compromised (10).</summary>
    AaCompromise = 10,
}

/// <summary>
/// A CMP client (RFC 4210, updated by RFC 9810, with the Lightweight CMP Profile of RFC 9483) over HTTP (RFC 6712). It sends <c>ir</c>, <c>cr</c>, <c>kur</c> and <c>p10cr</c>
/// requests, polls while the CA says <c>waiting</c>, confirms the certificate, and revokes. Every response is checked for transaction identifier, nonce echo and protection
/// before it is believed, and the issued certificate must carry the requested key.
/// </summary>
/// <remarks>
/// Not offered: encrypted certificates (<c>encryptedCert</c>; RFC 9483 §4.1.1 says a server uses them only when asked), the KEM-based proof of possession of RFC 9810 §5.2.8.3.4
/// (no CA to test against), and general messages. A key that cannot sign (ML-KEM, X25519) cannot be enrolled by <c>ir</c>/<c>cr</c>/<c>kur</c>.
/// </remarks>
public sealed class CmpClient
{
    private readonly Uri _url;
    private readonly CmpOptions _options;
    private readonly Fetcher _fetcher;

    /// <summary>Creates a client.</summary>
    /// <param name="url">The CMP server's HTTP URL (RFC 6712 §3.6; often with a path such as <c>/pkix/</c>).</param>
    /// <param name="options">Choices, including the protection.</param>
    public CmpClient(Uri url, CmpOptions options)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(options);
        _url = url;
        _options = options;
        _fetcher = options.Fetcher ?? new Fetcher(new HttpTransport(), new FetchOptions { MaxResponseBytes = options.MaxResponseBytes });
    }

    /// <summary>Requests a certificate with a CRMF request (RFC 4211): <c>ir</c>, <c>cr</c> or <c>kur</c>, with a signature proof of possession.</summary>
    /// <param name="type">Which message to send.</param>
    /// <param name="request">What to ask for.</param>
    /// <param name="cancellationToken">Cancels the exchange.</param>
    /// <exception cref="EnrollmentException">The CA refused (<see cref="EnrollmentFailure.Rejected"/>, with the failure bits in <see cref="EnrollmentException.ProblemType"/>), the response failed a check, or the exchange failed.</exception>
    public async ValueTask<CmpCertificateResult> RequestCertificateAsync(CmpRequestType type, CmpCertificateRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (type == CmpRequestType.KeyUpdate && request.OldCertificate is null)
        {
            throw new ArgumentException("a key update names the certificate it replaces", nameof(request));
        }

        byte[] certReq = BuildCertRequest(0, request, type);
        X509Signer popSigner = X509Signer.FromKey(request.Key);
        // RFC 4211 §4.1: with the subject and public key in the template, the proof of possession signs the DER of the CertRequest itself.
        byte[] popo = DerWriter.Tlv(0xA1, popSigner.SignatureAlgorithm.Encoded.ToArray(), CmpAsn.BitString(popSigner.Sign(certReq)));
        byte[] msg = DerWriter.Sequence(certReq, popo);
        int tag = type switch { CmpRequestType.Initialization => 0, CmpRequestType.Certification => 2, _ => 7 };
        byte[] body = DerWriter.Context(tag, DerWriter.Sequence(msg));
        return await RunAsync(body, tag, request.Key.PublicKey, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Requests a certificate with a PKCS #10 request (<c>p10cr</c>, RFC 4210 §5.3.4; the Lightweight Profile's alternative to CRMF).</summary>
    /// <param name="request">The request; its signature is the proof of possession.</param>
    /// <param name="cancellationToken">Cancels the exchange.</param>
    public async ValueTask<CmpCertificateResult> RequestCertificateAsync(CertificateSigningRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] body = DerWriter.Context(4, request.Encoded.ToArray());
        return await RunAsync(body, 4, request.PublicKey, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Asks the CA to revoke a certificate (<c>rr</c>, RFC 4210 §5.3.9). Protect with a MAC the CA knows, or sign with the certificate's own key or an authorised one.</summary>
    /// <param name="certificate">The certificate to revoke.</param>
    /// <param name="reason">The reason code.</param>
    /// <param name="cancellationToken">Cancels the exchange.</param>
    /// <returns>The CA's status for it; <see cref="CmpStatus.Accepted"/> or <see cref="CmpStatus.GrantedWithModifications"/> when revoked.</returns>
    public async ValueTask<CmpStatusInfo> RevokeAsync(Certificate certificate, CmpRevocationReason reason = CmpRevocationReason.Unspecified, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        // RFC 4211 §5: the template names the certificate by serial number [1] and issuer [3]; crlEntryDetails carries the reason (RFC 4210 §5.3.9).
        byte[] template = DerWriter.Sequence(
            DerWriter.Tlv(0x81, certificate.SerialNumber.ToArray()),
            DerWriter.Context(3, certificate.Issuer.Encoded.ToArray()));
        byte[] reasonExt = DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(CmpOids.ReasonCode), DerWriter.OctetString(DerWriter.Tlv(0x0A, [(byte)(int)reason]))));
        byte[] body = DerWriter.Context(11, DerWriter.Sequence(DerWriter.Sequence(template, reasonExt)));
        (CmpMessage response, _) = await ExchangeAsync(body, null, cancellationToken).ConfigureAwait(false);
        if (response.BodyType != CmpBodyType.RevocationResponse)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, $"expected a revocation response, got {response.BodyType}");
        }

        Asn1Element rp = Asn1Element.Read(response.BodyElement.Content, Asn1Rules.Der);
        List<Asn1Element> kids = CmpAsn.Kids(rp, 3);
        List<Asn1Element> statuses = kids.Count > 0 ? CmpAsn.Kids(kids[0], 4) : [];
        CmpStatusInfo status = statuses.Count > 0 ? CmpStatusInfo.Read(statuses[0]) : throw JsonIn.Bad("the revocation response has no status");
        if (!status.IsGranted && status.Status != CmpStatus.RevocationNotification && status.Status != CmpStatus.RevocationWarning)
        {
            throw Refused(status);
        }

        return status;
    }

    private async ValueTask<CmpCertificateResult> RunAsync(byte[] body, int requestTag, PublicKeyInfo requestedKey, CancellationToken cancellationToken)
    {
        int expectedTag = requestTag switch { 0 => 1, 2 => 3, 4 => 3, _ => 8 };
        // RFC 9483 §4.1.1: the certReqId of a certificate request is 0; a p10cr carries none, and its pollReq and certConf use -1.
        int certReqId = requestTag == 4 ? -1 : 0;
        (CmpMessage response, ExchangeState state) = await ExchangeAsync(body, null, cancellationToken).ConfigureAwait(false);
        int polls = 0;
        long start = _options.Time.GetTimestamp();
        while (true)
        {
            if (response.BodyType == CmpBodyType.PollResponse)
            {
                TimeSpan wait = ReadPollWait(response);
                if (_options.Time.GetElapsedTime(start) + wait > _options.MaxPollTime)
                {
                    throw new EnrollmentException(EnrollmentFailure.LimitExceeded, "the CA kept the request waiting past MaxPollTime");
                }

                await Task.Delay(wait, _options.Time, cancellationToken).ConfigureAwait(false);
                polls++;
                (response, state) = await ExchangeAsync(DerWriter.Context(25, DerWriter.Sequence(DerWriter.Sequence(CmpAsn.Integer(certReqId)))), state, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if ((int)response.BodyType != expectedTag && response.BodyType is not (CmpBodyType.InitializationResponse or CmpBodyType.CertificationResponse or CmpBodyType.KeyUpdateResponse))
            {
                throw new EnrollmentException(EnrollmentFailure.MalformedResponse, $"expected a certificate response, got {response.BodyType}");
            }

            CertResponse cr = ReadCertResponse(response);
            if (cr.Status.Status == CmpStatus.Waiting)
            {
                // RFC 4210 §5.3.22: "waiting" in a CertResponse means poll for it.
                if (_options.Time.GetElapsedTime(start) > _options.MaxPollTime)
                {
                    throw new EnrollmentException(EnrollmentFailure.LimitExceeded, "the CA kept the request waiting past MaxPollTime");
                }

                await Task.Delay(TimeSpan.FromSeconds(1), _options.Time, cancellationToken).ConfigureAwait(false);
                polls++;
                (response, state) = await ExchangeAsync(DerWriter.Context(25, DerWriter.Sequence(DerWriter.Sequence(CmpAsn.Integer(certReqId)))), state, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (!cr.Status.IsGranted)
            {
                throw Refused(cr.Status);
            }

            Certificate cert = cr.Certificate ?? throw new EnrollmentException(EnrollmentFailure.NotSupported, "the CA sent an encrypted certificate, which this client does not open");
            if (!cert.PublicKey.Equals(requestedKey))
            {
                await ConfirmAsync(cert, certReqId, accept: false, state, cancellationToken).ConfigureAwait(false);
                throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the issued certificate does not carry the requested public key");
            }

            bool confirmed;
            if (_options.ImplicitConfirm && response.ImplicitConfirm)
            {
                confirmed = true;
            }
            else
            {
                await ConfirmAsync(cert, certReqId, accept: true, state, cancellationToken).ConfigureAwait(false);
                confirmed = true;
            }

            return new CmpCertificateResult(cr.Status, cert, cr.CaPublications, response.ExtraCertificates, confirmed, polls);
        }
    }

    private async ValueTask ConfirmAsync(Certificate cert, int certReqId, bool accept, ExchangeState state, CancellationToken cancellationToken)
    {
        // RFC 4210 §5.3.18: certHash is the hash of the certificate, with the hash algorithm of its signature; a rejection carries status "rejection".
        byte[] hash = CryptographicOperations.HashData(CmpAsn.HashOf(cert), cert.Encoded.Span);
        byte[] status = accept ? [] : DerWriter.Sequence(CmpAsn.Integer((int)CmpStatus.Rejection));
        byte[] certStatus = DerWriter.Sequence(DerWriter.OctetString(hash), CmpAsn.Integer(certReqId), status);
        byte[] body = DerWriter.Context(24, DerWriter.Sequence(certStatus));
        (CmpMessage response, _) = await ExchangeAsync(body, state, cancellationToken).ConfigureAwait(false);
        if (response.BodyType != CmpBodyType.PkiConfirmation)
        {
            throw new EnrollmentException(EnrollmentFailure.MalformedResponse, $"expected pkiconf after certConf, got {response.BodyType}");
        }
    }

    private static TimeSpan ReadPollWait(CmpMessage response)
    {
        // PollRepContent ::= SEQUENCE OF SEQUENCE { certReqId, checkAfter INTEGER, reason OPTIONAL } (RFC 4210 §5.3.22).
        Asn1Element seq = Asn1Element.Read(response.BodyElement.Content, Asn1Rules.Der);
        List<Asn1Element> reps = CmpAsn.Kids(seq, 4);
        List<Asn1Element> f = reps.Count > 0 ? CmpAsn.Kids(reps[0], 3) : [];
        int seconds = f.Count > 1 ? Asn1Values.TrySmallInt(f[1]) : -1;
        return seconds < 0 ? throw JsonIn.Bad("a pollRep has no checkAfter") : TimeSpan.FromSeconds(seconds);
    }

    private static EnrollmentException Refused(CmpStatusInfo status) =>
        new(EnrollmentFailure.Rejected, $"the CA answered {status.Status}" + (status.Failures.Count > 0 ? " (" + string.Join(", ", status.Failures) + ")" : string.Empty))
        {
            ProblemType = status.Failures.Count > 0 ? string.Join(",", status.Failures) : status.Status.ToString(),
            Detail = string.Join("; ", status.StatusText),
        };

    private sealed record CertResponse(CmpStatusInfo Status, Certificate? Certificate, IReadOnlyList<Certificate> CaPublications);

    private static CertResponse ReadCertResponse(CmpMessage response)
    {
        // CertRepMessage ::= SEQUENCE { caPubs [1] SEQUENCE OF CMPCertificate OPTIONAL, response SEQUENCE OF CertResponse } (RFC 4210 §5.3.4).
        Asn1Element rep = Asn1Element.Read(response.BodyElement.Content, Asn1Rules.Der);
        List<Asn1Element> parts = CmpAsn.Kids(rep, 2);
        var ca = new List<Certificate>();
        Asn1Element? responses = null;
        foreach (Asn1Element p in parts)
        {
            if (p.IsContext(1))
            {
                foreach (Asn1Element c in CmpAsn.Kids(Asn1Element.Read(p.Content, Asn1Rules.Der), 64))
                {
                    ca.Add(Certificate.Parse(c.Encoded));
                }
            }
            else if (p.IsSequence)
            {
                responses = p;
            }
        }

        List<Asn1Element> list = responses is { } r ? CmpAsn.Kids(r, 16) : [];
        if (list.Count == 0)
        {
            throw JsonIn.Bad("the certificate response has no CertResponse");
        }

        List<Asn1Element> f = CmpAsn.Kids(list[0], 4);
        if (f.Count < 2)
        {
            throw JsonIn.Bad("a CertResponse has an id and a status");
        }

        CmpStatusInfo status = CmpStatusInfo.Read(f[1]);
        Certificate? cert = null;
        if (f.Count > 2 && f[2].IsSequence)
        {
            List<Asn1Element> pair = CmpAsn.Kids(f[2], 3);
            if (pair.Count > 0 && pair[0].IsContext(0))
            {
                cert = Certificate.Parse(CmpAsn.Inner(pair[0]));
            }
        }

        return new CertResponse(status, cert, ca);
    }

    private static byte[] BuildCertRequest(int id, CmpCertificateRequest request, CmpRequestType type)
    {
        var template = new List<byte[]>
        {
            DerWriter.Context(5, request.Subject.Encoded.ToArray()),
            DerWriter.Retag(request.Key.PublicKey.Encoded.ToArray(), 0xA6),
        };
        if (request.Extensions.Count > 0)
        {
            template.Add(DerWriter.Retag(DerWriter.Sequence([.. request.Extensions.Select(static e => e.Encoded.ToArray())]), 0xA9));
        }

        var parts = new List<byte[]> { CmpAsn.Integer(id), DerWriter.Sequence([.. template]) };
        if (type == CmpRequestType.KeyUpdate && request.OldCertificate is { } old)
        {
            // RFC 4211 §6.5 oldCertID control: CertId ::= SEQUENCE { issuer GeneralName, serialNumber INTEGER }; RFC 9483 §4.1.3 requires it in a kur.
            byte[] certId = DerWriter.Sequence(DerWriter.Context(4, old.Issuer.Encoded.ToArray()), DerWriter.UnsignedInteger(old.SerialNumber.Span));
            parts.Add(DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(CmpOids.OldCertId), certId)));
        }

        return DerWriter.Sequence([.. parts]);
    }

    private sealed record ExchangeState(byte[] TransactionId, byte[] LastSenderNonce);

    private async ValueTask<(CmpMessage, ExchangeState)> ExchangeAsync(byte[] body, ExchangeState? state, CancellationToken cancellationToken)
    {
        byte[] txid = state?.TransactionId ?? RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        DateTimeOffset now = _options.Time.GetUtcNow();

        // RFC 9483 §3.1: sender, recipient, messageTime, protectionAlg, senderKID, transactionID, senderNonce (and recipNonce echoing the CA's, once there was one).
        var protectedPartBuilder = new Func<AlgorithmIdentifier, byte[], DistinguishedName?, byte[]>((alg, kid, sender) =>
        {
            var h = new List<byte[]>
            {
                CmpAsn.Integer(_options.ProtocolVersion),
                CmpAsn.DirectoryName(sender),
                CmpAsn.DirectoryName(_options.Recipient),
                DerWriter.Context(0, CmpAsn.GeneralizedTime(now)),
                DerWriter.Context(1, alg.Encoded.ToArray()),
            };
            if (kid.Length > 0)
            {
                h.Add(DerWriter.Context(2, DerWriter.OctetString(kid)));
            }

            h.Add(DerWriter.Context(4, DerWriter.OctetString(txid)));
            h.Add(DerWriter.Context(5, DerWriter.OctetString(nonce)));
            if (state is not null && state.LastSenderNonce.Length > 0)
            {
                h.Add(DerWriter.Context(6, DerWriter.OctetString(state.LastSenderNonce)));
            }

            if (_options.ImplicitConfirm)
            {
                h.Add(DerWriter.Context(8, DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(CmpOids.ImplicitConfirm), DerWriter.Null()))));
            }

            return DerWriter.Sequence([.. h]);
        });
        // The protection algorithm (with a MAC's salt) sits in the header that is protected, so it is fixed first and the final bytes are protected with it.
        CmpProtection.Prepared prepared = _options.Protection.Prepare();
        byte[] header = protectedPartBuilder(prepared.Algorithm, prepared.SenderKeyId, prepared.Sender);
        byte[] protection = prepared.Compute(DerWriter.Sequence(header, body));
        IReadOnlyList<Certificate> extra = prepared.ExtraCertificates;

        var message = new List<byte[]> { header, body, DerWriter.Context(0, CmpAsn.BitString(protection)) };
        if (extra.Count > 0)
        {
            message.Add(DerWriter.Context(1, DerWriter.Sequence([.. extra.Select(static c => c.Encoded.ToArray())])));
        }

        byte[] wire = DerWriter.Sequence([.. message]);
        FetchResult r = await _fetcher.FetchAsync(new FetchRequest
        {
            Uri = _url,
            Method = "POST",
            Body = wire,
            // Each CMP message is sent on a connection of its own. A CMP request is not safe to send twice (it carries a fresh nonce and may revoke),
            // so the fetcher never repeats it, and a server that closed the previous exchange's kept-alive connection would otherwise reset the next
            // request on the dead pooled connection.
            Headers = [new("Content-Type", "application/pkixcmp"), new("Connection", "close")],
            Origin = UrlOrigin.Caller,
            MaxResponseBytes = _options.MaxResponseBytes,
            KeepErrorBody = true,
        }, cancellationToken).ConfigureAwait(false);
        if (!r.IsSuccess)
        {
            throw r.StatusCode is { } s
                ? new EnrollmentException(EnrollmentFailure.Rejected, $"the CMP server answered HTTP {s}") { HttpStatus = s, Detail = EnrollmentHttp.Utf8(r.Body), Fetch = r }
                : EnrollmentHttp.TransportFailure(r, "the CMP request");
        }

        CmpMessage response = CmpMessage.Parse(r.Body);
        if (!CryptographicOperations.FixedTimeEquals(response.TransactionId, txid))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the response belongs to another transaction");
        }

        // RFC 4210 §5.1.1: the recipient nonce of a response echoes the sender nonce of the request.
        if (response.BodyType != CmpBodyType.Error && !CryptographicOperations.FixedTimeEquals(response.RecipientNonce, nonce))
        {
            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the response's recipNonce is not the nonce that was sent");
        }

        if (!_options.Protection.VerifyResponse(response, _options.TrustedServerCertificates, _options.Time.GetUtcNow(), out string why, out _))
        {
            // An unprotected error message is allowed to be read (RFC 9483 §3.6 lets a CA send one when it cannot protect it) but never believed as success.
            if (response.BodyType == CmpBodyType.Error && response.Protection.Length == 0)
            {
                throw ReadError(response, unprotected: true);
            }

            throw new EnrollmentException(EnrollmentFailure.VerificationFailed, "the response's protection does not verify: " + why);
        }

        if (response.BodyType == CmpBodyType.Error)
        {
            throw ReadError(response, unprotected: false);
        }

        return (response, new ExchangeState(txid, response.SenderNonce));
    }

    private static EnrollmentException ReadError(CmpMessage response, bool unprotected)
    {
        Asn1Element seq = Asn1Element.Read(response.BodyElement.Content, Asn1Rules.Der);
        List<Asn1Element> f = CmpAsn.Kids(seq, 4);
        CmpStatusInfo status = f.Count > 0 ? CmpStatusInfo.Read(f[0]) : throw JsonIn.Bad("an error message has no status");
        EnrollmentException e = Refused(status);
        return new EnrollmentException(EnrollmentFailure.Rejected, e.Message + (unprotected ? " [unprotected error message]" : string.Empty)) { ProblemType = e.ProblemType, Detail = e.Detail };
    }
}
