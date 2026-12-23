using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>A SCEP server in a page, built on the library's own CMS and CA: enough to hold the client to RFC 8894's rules (signature, transaction id, nonce echo, pinned signer).</summary>
internal sealed class FakeScepServer : ITransport
{
    private const string MessageType = "2.16.840.1.113733.1.9.2";
    private const string PkiStatus = "2.16.840.1.113733.1.9.3";
    private const string FailInfo = "2.16.840.1.113733.1.9.4";
    private const string SenderNonce = "2.16.840.1.113733.1.9.5";
    private const string RecipientNonce = "2.16.840.1.113733.1.9.6";
    private const string TransactionId = "2.16.840.1.113733.1.9.7";

    private readonly RSA _caKey = RSA.Create(2048);
    private readonly CertificateAuthority _ca;
    private int _polls;
    private CertificateSigningRequest? _pending;

    public FakeScepServer(string capabilities = "POSTPKIOperation\nSHA-256\nAES\nRenewal", bool caMayDecrypt = false)
    {
        Capabilities = capabilities;
        X509Signer signer = X509Signer.FromRsa(_caKey, HashAlgorithmName.SHA256);
        _ca = caMayDecrypt
            ? new CertificateAuthority(CertificateBuilder.CreateSelfSigned(new CertificateOptions
            {
                Subject = DistinguishedName.Parse("CN=Fake SCEP CA"),
                PublicKey = signer.PublicKey,
                NotBefore = DateTimeOffset.UtcNow.AddDays(-1),
                NotAfter = DateTimeOffset.UtcNow.AddDays(3650),
                Extensions =
                [
                    Extension.Create(new BasicConstraints(true), true),
                    Extension.Create(new KeyUsageExtension(KeyUsages.KeyCertSign | KeyUsages.CrlSign | KeyUsages.DigitalSignature | KeyUsages.KeyEncipherment), true),
                ],
            }, signer), signer)
            : CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Fake SCEP CA"), signer, DateTimeOffset.UtcNow.AddDays(-1), TimeSpan.FromDays(3650));
    }

    public CertificateAuthority Authority => _ca;

    /// <summary>Certificates listed beside the CA in the answer to GetCACert.</summary>
    public List<Certificate> Listed { get; } = [];

    /// <summary>Who signs the answers, and may read requests, in place of the CA.</summary>
    public (Certificate Certificate, RSA Key)? Responder { get; set; }

    /// <summary>Who issues certificates, in place of the CA; its certificate goes with the answer.</summary>
    public CertificateAuthority? Issuer { get; set; }

    /// <summary>The certificate the last request was encrypted to.</summary>
    public Certificate? LastRecipient { get; private set; }

    public string Capabilities { get; }

    public Certificate Ca => _ca.Certificate;

    public RSA CaKey => _caKey;

    /// <summary>Answer the first enrolment with PENDING and the poll after it with SUCCESS.</summary>
    public bool PendFirst { get; set; }

    /// <summary>Answer every enrolment with FAILURE badRequest.</summary>
    public bool Refuse { get; set; }

    /// <summary>Leave the content out of an answer that has none (RFC 8894 §3.3.2), instead of sending an empty one.</summary>
    public bool OmitEmptyContent { get; set; }

    /// <summary>The digest of the answers' signatures.</summary>
    public string ReplyDigest { get; set; } = KnownOids.Sha256;

    /// <summary>Echo a wrong recipientNonce.</summary>
    public bool BreakNonce { get; set; }

    /// <summary>Sign the answer with a certificate that is not the CA's.</summary>
    public bool WrongSigner { get; set; }

    /// <summary>Answer an enrolment with SUCCESS but with no certificate for the requested key.</summary>
    public bool WrongKey { get; set; }

    public List<string> Operations { get; } = [];

    public string? LastMessageType { get; private set; }

    public Certificate? Issued { get; private set; }

    public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
    {
        string query = request.Uri.Query;
        string op = System.Web.HttpUtility.ParseQueryString(query)["operation"] ?? string.Empty;
        Operations.Add(request.Method + " " + op);
        Reply reply = op switch
        {
            "GetCACaps" => Reply.Ok(Encoding.ASCII.GetBytes(Capabilities), "text/plain"),
            "GetCACert" => Listed.Count == 0
                ? Reply.Ok(_ca.Certificate.Encoded.ToArray(), "application/x-x509-ca-cert")
                : Reply.Ok(Degenerate([.. Listed, _ca.Certificate], []), "application/x-x509-ca-ra-cert"),
            "PKIOperation" => PkiOperation(request, query),
            _ => Reply.Code(400),
        };
        return ValueTask.FromResult(new TransportResponse(reply.Status, [new("Content-Type", "application/x-pki-message")], new MemoryStream(reply.Body)));
    }

    private Reply PkiOperation(TransportRequest request, string query)
    {
        byte[] body = request.Method == "POST" ? request.Body.ToArray() : Convert.FromBase64String(System.Web.HttpUtility.ParseQueryString(query)["message"]!);
        SignedData sd = SignedData.Parse(body);
        SignerInfo si = sd.Signers[0];
        SignedDataReport report = sd.Verify(new SignedDataVerifyOptions { AnyOfKeyUsages = KeyUsages.None });
        Assert.True(report.IsValid, "the request's signature must verify");
        string type = Text(si, MessageType);
        string txid = Text(si, TransactionId);
        byte[] nonce = Octets(si, SenderNonce);
        LastMessageType = type;
        Certificate client = sd.Certificates[0];

        byte[] inner = Open(EnvelopedData.Parse(sd.EncapsulatedContent));
        if (Refuse)
        {
            return Rep(client, txid, nonce, "2", "2", null);
        }

        if (type is "19" or "17")
        {
            if (PendFirst && _polls == 0)
            {
                _polls++;
                _pending = CertificateSigningRequest.Parse(inner);
                Issued = null;
                return Rep(client, txid, nonce, "3", null, null);
            }

            CertificateSigningRequest csr = CertificateSigningRequest.Parse(inner);
            Issued = (Issuer ?? _ca).Issue(csr, new CertificateIssueOptions { Profile = CertificateProfile.TlsClient, NotBefore = DateTimeOffset.UtcNow.AddMinutes(-1), Validity = TimeSpan.FromDays(30) });
            return Rep(client, txid, nonce, "0", null, Degenerate(WrongKey ? [_ca.Certificate] : Chain(Issued), []));
        }

        if (type == "20")
        {
            if (_pending is not null && Issued is null)
            {
                Issued = (Issuer ?? _ca).Issue(_pending, new CertificateIssueOptions { Profile = CertificateProfile.TlsClient, NotBefore = DateTimeOffset.UtcNow.AddMinutes(-1), Validity = TimeSpan.FromDays(30) });
            }

            return Issued is null ? Rep(client, txid, nonce, "2", "4", null) : Rep(client, txid, nonce, "0", null, Degenerate(Chain(Issued), []));
        }

        if (type == "21")
        {
            return Rep(client, txid, nonce, "0", null, Degenerate([Issued ?? _ca.Certificate], []));
        }

        CertificateRevocationList crl = _ca.IssueCrl(new CrlIssueOptions { ThisUpdate = DateTimeOffset.UtcNow.AddMinutes(-1), NextUpdate = DateTimeOffset.UtcNow.AddDays(1), Number = 1 });
        return Rep(client, txid, nonce, "0", null, Degenerate([], [crl]));
    }

    private Certificate[] Chain(Certificate issued) => Issuer is null ? [issued, _ca.Certificate] : [_ca.Certificate, Issuer.Certificate, issued];

    private byte[] Open(EnvelopedData enveloped)
    {
        try
        {
            using CmsDecryptionKey own = CmsDecryptionKey.FromRsa(_caKey, _ca.Certificate);
            byte[] content = enveloped.Decrypt(own);
            LastRecipient = _ca.Certificate;
            return content;
        }
        catch (Exception ex) when (ex is CryptographicException or CmsParseException && Responder is not null)
        {
            using CmsDecryptionKey other = CmsDecryptionKey.FromRsa(Responder.Value.Key, Responder.Value.Certificate);
            byte[] content = enveloped.Decrypt(other);
            LastRecipient = Responder.Value.Certificate;
            return content;
        }
    }

    private Reply Rep(Certificate client, string txid, byte[] senderNonce, string status, string? fail, byte[]? degenerate)
    {
        byte[] content = [];
        if (degenerate is not null)
        {
            content = EnvelopedData.Create(degenerate, [CmsRecipient.KeyTransport(client, KeyTransportScheme.Pkcs1V15)], new CmsEncryptOptions { ContentEncryption = CmsOids.Aes256Cbc, AllowLegacy = true }).Encoded.ToArray();
        }

        var attrs = new List<CmsAttributeEntry>
        {
            CmsAttributeEntry.Create(MessageType, Printable("3")),
            CmsAttributeEntry.Create(PkiStatus, Printable(status)),
            CmsAttributeEntry.Create(TransactionId, Printable(txid)),
            CmsAttributeEntry.Create(RecipientNonce, DerWriter.OctetString(BreakNonce ? RandomNumberGenerator.GetBytes(16) : senderNonce)),
            CmsAttributeEntry.Create(SenderNonce, DerWriter.OctetString(RandomNumberGenerator.GetBytes(16))),
        };
        if (fail is not null)
        {
            attrs.Add(CmsAttributeEntry.Create(FailInfo, Printable(fail)));
        }

        Certificate signerCert = _ca.Certificate;
        ISigningKey signerKey = PrivateKey.FromRsa(_caKey);
        if (WrongSigner)
        {
            // The impostor signs with a key that matches its own certificate.
            var impostorKey = RSA.Create(2048);
            CertificateAuthority otherCa = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Impostor"), X509Signer.FromRsa(impostorKey, HashAlgorithmName.SHA256), DateTimeOffset.UtcNow.AddDays(-1), TimeSpan.FromDays(30));
            signerCert = otherCa.Certificate;
            signerKey = PrivateKey.FromRsa(impostorKey);
        }

        if (Responder is { } responder)
        {
            signerCert = responder.Certificate;
            signerKey = PrivateKey.FromRsa(responder.Key);
        }

        SignedData sd = SignedData.Create(content,
            [new CmsSignerSpec { Certificate = signerCert, Key = signerKey, DigestAlgorithm = ReplyDigest, AdditionalSignedAttributes = attrs, SigningCertificate = EssSigningCertificate.None }],
            new SignedDataOptions { Certificates = [signerCert], Detached = OmitEmptyContent && content.Length == 0 });
        return Reply.Ok(sd.Encoded.ToArray(), "application/x-pki-message");
    }

    private static byte[] Printable(string s) => DerWriter.Tlv(0x13, Encoding.ASCII.GetBytes(s));

    private static string Text(SignerInfo si, string oid) => Encoding.ASCII.GetString(Asn1Element.Read(si.FindSigned(oid)!.Values[0]).Content.Span);

    private static byte[] Octets(SignerInfo si, string oid) => Asn1Element.Read(si.FindSigned(oid)!.Values[0]).Content.ToArray();

    /// <summary>A certs-only (degenerate) SignedData (RFC 8894 §3.3.2): no signers, no content.</summary>
    internal static byte[] Degenerate(IEnumerable<Certificate> certs, IEnumerable<CertificateRevocationList> crls)
    {
        byte[] certSet = DerWriter.Tlv(0xA0, [.. certs.Select(static c => c.Encoded.ToArray())]);
        var parts = new List<byte[]>
        {
            DerWriter.SignedInteger(1),
            DerWriter.Set(),
            DerWriter.Sequence(DerWriter.Oid(CmsOids.Data)),
            certSet,
        };
        CertificateRevocationList[] list = [.. crls];
        if (list.Length > 0)
        {
            parts.Add(DerWriter.Tlv(0xA1, [.. list.Select(static c => c.Encoded.ToArray())]));
        }

        parts.Add(DerWriter.Set());
        byte[] signedData = DerWriter.Sequence([.. parts]);
        return DerWriter.Sequence(DerWriter.Oid(CmsOids.SignedData), DerWriter.Context(0, signedData));
    }
}

public sealed class ScepClientTests
{
    private static readonly Uri Url = new("http://scep.test/scep");

    private static (ScepClient Client, FakeScepServer Server) Make(Action<FakeScepServer>? configure = null, bool forceGet = false, string? capabilities = null)
    {
        var server = capabilities is null ? new FakeScepServer() : new FakeScepServer(capabilities);
        configure?.Invoke(server);
        var client = new ScepClient(Url, new ScepOptions { Fetcher = new Fetcher(server, new FetchOptions { Cache = null }), ForceGet = forceGet });
        return (client, server);
    }

    private static (CertificateSigningRequest Csr, IRsaKey Key, RSA Rsa) NewRequest(string cn = "device-1")
    {
        var rsa = RSA.Create(2048);
        IRsaKey key = PrivateKey.FromRsa(rsa);
        CertificateSigningRequest csr = CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = DistinguishedName.Parse("CN=" + cn) }, X509Signer.FromKey(key));
        return (csr, key, rsa);
    }

    [Fact]
    public async Task EnrolsAndReceivesTheCertificateOverPost()
    {
        (ScepClient client, FakeScepServer server) = Make();
        ScepCapabilities caps = await client.GetCapabilitiesAsync();
        Assert.True(caps.PostPkiOperation && caps.Aes && caps.Sha256 && caps.Renewal);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync(server.Ca.ComputeFingerprint(HashAlgorithmName.SHA256));
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            ScepResult r = await client.EnrollAsync(ca, csr, key);
            Assert.Equal(ScepStatus.Success, r.Status);
            Assert.True(r.Certificates[0].PublicKey.Equals(key.PublicKey));
            Assert.Equal("19", server.LastMessageType);
            Assert.Contains("POST PKIOperation", server.Operations);
        }
    }

    [Fact]
    public async Task UsesGetWhenTheServerHasNoPost()
    {
        (ScepClient client, FakeScepServer server) = Make(capabilities: "AES\nSHA-256");
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            ScepResult r = await client.EnrollAsync(ca, csr, key);
            Assert.Equal(ScepStatus.Success, r.Status);
            Assert.Contains("GET PKIOperation", server.Operations);
        }
    }

    [Fact]
    public async Task APendingTransactionIsPolledToSuccess()
    {
        (ScepClient client, FakeScepServer server) = Make(s => s.PendFirst = true);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            ScepResult pending = await client.EnrollAsync(ca, csr, key);
            Assert.Equal(ScepStatus.Pending, pending.Status);
            ScepResult done = await client.PollAsync(pending);
            Assert.Equal(ScepStatus.Success, done.Status);
            Assert.Equal("20", server.LastMessageType);
            Assert.Equal(pending.TransactionId, done.TransactionId);
        }
    }

    [Fact]
    public async Task ASuccessWithoutACertificateForTheRequestedKeyIsRefused()
    {
        (ScepClient client, _) = Make(s => s.WrongKey = true);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.EnrollAsync(ca, csr, key));
            Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
        }
    }

    [Fact]
    public async Task AFailureCarriesItsReason()
    {
        (ScepClient client, _) = Make(s => s.Refuse = true);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            ScepResult r = await client.EnrollAsync(ca, csr, key);
            Assert.Equal(ScepStatus.Failure, r.Status);
            Assert.Equal(ScepFailInfo.BadRequest, r.FailInfo);
            Assert.Empty(r.Certificates);
        }
    }

    [Fact]
    public async Task RenewalIsSignedByTheCurrentCertificateAndGetCertAndGetCrlWork()
    {
        (ScepClient client, FakeScepServer server) = Make();
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            ScepResult first = await client.EnrollAsync(ca, csr, key);
            Certificate current = first.Certificates[0];
            (CertificateSigningRequest csr2, IRsaKey key2, RSA rsa2) = NewRequest();
            using (rsa2)
            {
                ScepResult renewed = await client.RenewAsync(ca, csr2, current, key);
                Assert.Equal(ScepStatus.Success, renewed.Status);
                Assert.Equal("17", server.LastMessageType);
                Assert.True(renewed.Certificates[0].PublicKey.Equals(key2.PublicKey));
            }

            ScepResult got = await client.GetCertificateAsync(ca, current.SerialNumber, current, key);
            Assert.Equal(ScepStatus.Success, got.Status);
            Assert.Equal("21", server.LastMessageType);
            ScepResult crl = await client.GetCrlAsync(ca, current.SerialNumber, current, key);
            Assert.NotNull(crl.Crl);
        }
    }

    [Fact]
    public async Task ARecipientNonceThatIsNotOursIsRefused()
    {
        (ScepClient client, _) = Make(s => s.BreakNonce = true);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.EnrollAsync(ca, csr, key));
            Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
            Assert.Contains("recipientNonce", ex.Message);
        }
    }

    [Fact]
    public async Task AnAnswerSignedBySomeoneOtherThanThePinnedCaIsRefused()
    {
        (ScepClient client, _) = Make(s => s.WrongSigner = true);
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.EnrollAsync(ca, csr, key));
            Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
        }
    }

    [Fact]
    public async Task ACaCertificateThatMissesTheExpectedFingerprintIsRefused()
    {
        (ScepClient client, _) = Make();
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.GetCaCertificatesAsync(SHA256.HashData("not it"u8)));
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
    }

    [Fact]
    public async Task AServerWithoutAesIsRefusedUnlessTripleDesIsAllowed()
    {
        (ScepClient client, _) = Make(capabilities: "SHA-256\nPOSTPKIOperation");
        ScepCaCertificates ca = await client.GetCaCertificatesAsync();
        (CertificateSigningRequest csr, IRsaKey key, RSA rsa) = NewRequest();
        using (rsa)
        {
            EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.EnrollAsync(ca, csr, key));
            Assert.Equal(EnrollmentFailure.NotSupported, ex.Failure);
        }
    }

    [Fact]
    public void ParsesCaCertificateAnswersAndRejectsGarbage()
    {
        (_, FakeScepServer server) = Make();
        Assert.Single(ScepClient.ParseCaCertificates(server.Ca.Encoded).Certificates);
        Assert.Equal(2, ScepClient.ParseCaCertificates(FakeScepServer.Degenerate([server.Ca, server.Ca], [])).Certificates.Count);
        Assert.Throws<EnrollmentException>(() => ScepClient.ParseCaCertificates(new byte[] { 1, 2, 3 }));
        Assert.Equal(2, ScepCapabilities.Parse("AES\nSHA-256\n\n"u8).Keywords.Count);
    }
}
