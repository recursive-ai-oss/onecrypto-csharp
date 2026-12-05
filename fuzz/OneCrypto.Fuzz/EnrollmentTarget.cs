using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Fuzz;

/// <summary>
/// What an enrolment server may send, as one fuzz target (<c>enroll</c>). Byte 0 picks the reader: the ACME JSON documents (directory, order, authorization, challenge,
/// account, problem, renewal information, certificate chain), a CMP response taken through a whole <c>ir</c> exchange, the SCEP capabilities and CA certificate answers, or the EST
/// certificate, CSR-attribute and multipart answers. Nothing may throw except <see cref="EnrollmentException"/> and the typed parse exceptions of the models.
/// </summary>
internal static class EnrollmentTarget
{
    private static readonly Lazy<ISigningKey> Key = new(() => PrivateKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true));

    private sealed class Answer(byte[] body) : ITransport
    {
        public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/pkixcmp")], new MemoryStream(body, writable: false)));
    }

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 1)
        {
            return;
        }

        int which = data[0] % 12;
        byte[] body = data[1..].ToArray();
        try
        {
            switch (which)
            {
                case 0: AcmeDirectory.Parse(body); break;
                case 1: AcmeRenewalInfo.Parse(body); break;
                case 2: AcmeCertificateChain.Parse(body); break;
                case 3: AcmeProblem.Read(body); break;
                case 4: Json(body, static (e, u) => AcmeOrder.From(e, u)); break;
                case 5: Json(body, static (e, u) => AcmeAuthorization.From(e, u)); break;
                case 6: Json(body, static (e, u) => AcmeAccount.From(e, u)); break;
                case 7: Json(body, static (e, _) => AcmeChallenge.From(e)); break;
                case 8:
                {
                    var client = new CmpClient(new Uri("http://cmp.test/"), new CmpOptions
                    {
                        Protection = CmpProtection.PasswordBasedMac("s"u8.ToArray(), "r"u8.ToArray(), 2),
                        Fetcher = new Fetcher(new Answer(body), new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }),
                        MaxPollTime = TimeSpan.FromMilliseconds(50),
                        MaxCheckAfter = TimeSpan.Zero,
                    });
                    _ = CmpMessage.TryParse(body, out _);
                    client.RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = DistinguishedName.Parse("CN=fuzz"), Key = Key.Value }).AsTask().GetAwaiter().GetResult();
                    break;
                }

                case 9: ScepCapabilities.Parse(body); ScepClient.ParseCaCertificates(body); break;
                case 10: EstClient.ParseCertsOnly(body); EstClient.ParseCsrAttributes(body); break;
                default: EstMultipart.Parse("multipart/mixed; boundary=B", body, 8); break;
            }
        }
        catch (EnrollmentException)
        {
        }
        catch (X509ParseException)
        {
        }
    }

    private static void Json(byte[] body, Action<JsonElement, Uri> read)
    {
        using JsonDocument doc = JsonIn.Parse(body, "fuzz document");
        read(doc.RootElement, new Uri("https://acme.test/x"));
    }

    public static IEnumerable<byte[]> Seeds()
    {
        byte[] Make(int which, string body) => [(byte)which, .. Encoding.UTF8.GetBytes(body)];
        yield return Make(0, "{\"newNonce\":\"https://a.test/n\",\"newAccount\":\"https://a.test/a\",\"newOrder\":\"https://a.test/o\",\"revokeCert\":\"https://a.test/r\",\"keyChange\":\"https://a.test/k\",\"meta\":{\"termsOfService\":\"data:text/plain,x\",\"externalAccountRequired\":true}}");
        yield return Make(1, "{\"suggestedWindow\":{\"start\":\"2026-01-01T00:00:00Z\",\"end\":\"2026-01-02T00:00:00Z\"}}");
        yield return Make(3, "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"x\",\"subproblems\":[{\"type\":\"urn:ietf:params:acme:error:malformed\"}]}");
        yield return Make(4, "{\"status\":\"pending\",\"identifiers\":[{\"type\":\"dns\",\"value\":\"a.test\"}],\"authorizations\":[\"https://a.test/z\"],\"finalize\":\"https://a.test/f\"}");
        yield return Make(5, "{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"a.test\"},\"challenges\":[{\"type\":\"http-01\",\"url\":\"https://a.test/c\",\"status\":\"pending\",\"token\":\"abc\"}]}");
        yield return Make(6, "{\"status\":\"valid\",\"contact\":[\"mailto:a@b.test\"]}");
        yield return Make(7, "{\"type\":\"dns-01\",\"url\":\"https://a.test/c\",\"status\":\"valid\",\"token\":\"abc\"}");
        yield return Make(9, "POSTPKIOperation\nAES\nSHA-256\nRenewal\n");
        yield return [10, 0x30, 0x03, 0x02, 0x01, 0x00];
        yield return Make(11, "--B\r\nContent-Type: application/pkcs8\r\n\r\nQUJD\r\n--B--\r\n");
    }
}
