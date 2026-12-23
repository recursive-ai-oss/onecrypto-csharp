using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>Who may protect a CMP response with a signature (RFC 9483 §3.5, RFC 9810 §4.5).</summary>
public sealed class CmpAuthorityTests
{
    private static readonly TestCa Root = AuthorityKit.Root("cmp root");
    private static readonly TestCa Issuing = AuthorityKit.Intermediate(Root, "cmp issuing");

    private enum Call
    {
        Initialization,
        Certification,
        KeyUpdate,
        Pkcs10,
        Revocation,
    }

    private static (Certificate Certificate, X509Signer Signer) Signer(string kind)
    {
        (Certificate Certificate, RSA Key) Leaf(string? purpose, TestCa issuer, bool expired = false, KeyUsages usage = KeyUsages.DigitalSignature) =>
            AuthorityKit.Leaf(issuer, "cmp server", purpose, usage, expired);

        (Certificate Certificate, RSA Key) e;
        switch (kind)
        {
            case "root":
                return (Root.Certificate, Root.Signer);
            case "issuing":
                return (Issuing.Certificate, Issuing.Signer);
            case "cmc-ra":
                e = Leaf(AuthorityKit.CmcRa, Issuing);
                break;
            case "cmc-ca":
                e = Leaf(AuthorityKit.CmcCa, Root);
                break;
            case "no-usage":
                e = Leaf(null, Root);
                break;
            case "client-auth":
                e = Leaf(AuthorityKit.ClientAuth, Root);
                break;
            case "expired":
                e = Leaf(AuthorityKit.CmcRa, Root, expired: true);
                break;
            default:
                e = Leaf(AuthorityKit.CmcRa, Root, usage: KeyUsages.KeyEncipherment);
                break;
        }

        return (e.Certificate, X509Signer.FromRsa(e.Key, HashAlgorithmName.SHA256));
    }

    /// <summary>Answers each request as a CA would, protected by the signer chosen for that exchange.</summary>
    private sealed class FakeCmpServer(Certificate issued, Func<int, (Certificate Certificate, X509Signer Signer)> signerFor, bool waitOnce) : ITransport
    {
        private int _exchanges;
        private bool _waited = !waitOnce;

        public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
        {
            CmpMessage m = CmpMessage.Parse(request.Body);
            (Certificate certificate, X509Signer signer) = signerFor(_exchanges++);
            byte[] body = Answer(m.BodyType);
            byte[] header = DerWriter.Sequence(
                CmpAsn.Integer(2),
                CmpAsn.DirectoryName(certificate.Subject),
                CmpAsn.DirectoryName(null),
                DerWriter.Context(1, signer.SignatureAlgorithm.Encoded.ToArray()),
                DerWriter.Context(4, DerWriter.OctetString(m.TransactionId)),
                DerWriter.Context(5, DerWriter.OctetString(RandomNumberGenerator.GetBytes(16))),
                DerWriter.Context(6, DerWriter.OctetString(m.SenderNonce)));
            byte[] signature = signer.Sign(DerWriter.Sequence(header, body));
            byte[] wire = DerWriter.Sequence(
                header,
                body,
                DerWriter.Context(0, CmpAsn.BitString(signature)),
                DerWriter.Context(1, DerWriter.Sequence(certificate.Encoded.ToArray(), Issuing.Certificate.Encoded.ToArray())));
            return ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/pkixcmp")], new MemoryStream(wire)));
        }

        private byte[] Answer(CmpBodyType asked)
        {
            byte[] accepted = DerWriter.Sequence(CmpAsn.Integer(0));
            int id = asked == CmpBodyType.Pkcs10Request ? -1 : 0;
            switch ((int)asked)
            {
                case 11:
                    return DerWriter.Context(12, DerWriter.Sequence(DerWriter.Sequence(accepted)));
                case 24:
                    return DerWriter.Context(19, DerWriter.Null());
            }

            if (!_waited)
            {
                _waited = true;
                byte[] waiting = DerWriter.Sequence(CmpAsn.Integer((int)CmpStatus.Waiting));
                return Reply((int)asked, DerWriter.Sequence(CmpAsn.Integer(id), waiting));
            }

            int tag = (int)asked == 25 ? 0 : (int)asked;
            return Reply(tag, DerWriter.Sequence(CmpAsn.Integer(id), accepted, DerWriter.Sequence(DerWriter.Context(0, issued.Encoded.ToArray()))));
        }

        private static byte[] Reply(int asked, byte[] certResponse) =>
            DerWriter.Context(asked switch { 0 => 1, 7 => 8, _ => 3 }, DerWriter.Sequence(DerWriter.Sequence(certResponse)));
    }

    private static async Task RunAsync(Call call, Func<int, (Certificate, X509Signer)> signerFor, IReadOnlyList<Certificate> trusted, bool waitOnce = false)
    {
        (Certificate current, RSA currentKey) = AuthorityKit.Leaf(Issuing, "client", usage: KeyUsages.DigitalSignature);
        var key = RecursiveAI.OneCrypto.Keys.PrivateKey.FromRsa(currentKey);
        var server = new FakeCmpServer(current, signerFor, waitOnce);
        var client = new CmpClient(new Uri("https://cmp.test/"), new CmpOptions
        {
            Protection = CmpProtection.Signature(current, key),
            Fetcher = new Fetcher(server, new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }),
            TrustedServerCertificates = trusted,
        });
        var wanted = new CmpCertificateRequest { Subject = current.Subject, Key = key, OldCertificate = current };
        if (call == Call.Revocation)
        {
            Assert.True((await client.RevokeAsync(current)).IsGranted);
            return;
        }

        CmpCertificateResult r = call == Call.Pkcs10
            ? await client.RequestCertificateAsync(CertificateSigningRequestBuilder.Create(new CertificateSigningRequestOptions { Subject = current.Subject }, X509Signer.FromKey(key)))
            : await client.RequestCertificateAsync((CmpRequestType)(int)call, wanted);
        Assert.True(r.Confirmed);
    }

    private static async Task RefusedAsync(Call call, Func<int, (Certificate, X509Signer)> signerFor, IReadOnlyList<Certificate> trusted, bool waitOnce = false)
    {
        EnrollmentException ex = await Assert.ThrowsAsync<EnrollmentException>(() => RunAsync(call, signerFor, trusted, waitOnce));
        Assert.Equal(EnrollmentFailure.VerificationFailed, ex.Failure);
    }

    [Theory]
    [InlineData("cmc-ra")]
    [InlineData("cmc-ca")]
    [InlineData("root")]
    [InlineData("issuing")]
    public async Task TheCaAndItsRoleCertificatesAnswerEveryRequest(string kind)
    {
        (Certificate, X509Signer) signer = Signer(kind);
        foreach (Call call in Enum.GetValues<Call>())
        {
            await RunAsync(call, _ => signer, [Root.Certificate]);
        }
    }

    [Theory]
    [InlineData("no-usage")]
    [InlineData("client-auth")]
    [InlineData("expired")]
    [InlineData("no-digital-signature")]
    public async Task AnotherCertificateOfTheCaIsRefusedForEveryRequest(string kind)
    {
        (Certificate, X509Signer) signer = Signer(kind);
        foreach (Call call in Enum.GetValues<Call>())
        {
            await RefusedAsync(call, _ => signer, [Root.Certificate]);
        }
    }

    [Theory]
    [InlineData("no-usage")]
    [InlineData("client-auth")]
    public async Task AListedServerCertificateNeedsNoRole(string kind)
    {
        (Certificate Certificate, X509Signer) signer = Signer(kind);
        foreach (Call call in Enum.GetValues<Call>())
        {
            await RunAsync(call, _ => signer, [signer.Certificate]);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryLaterResponseIsHeldToTheSameRule(bool waitOnce)
    {
        (Certificate, X509Signer) good = Signer("cmc-ra"), other = Signer("no-usage");
        // With a wait: the answer to pollReq. Without: the pkiconf that answers certConf.
        await RefusedAsync(Call.Initialization, n => n == 0 ? good : other, [Root.Certificate], waitOnce);
        await RunAsync(Call.Initialization, _ => good, [Root.Certificate], waitOnce);
    }
}
