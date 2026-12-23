using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>
/// PBMAC1 protection (RFC 9483 §3.1, RFC 8018 §7.1) has no server oracle: OpenSSL's CMP mock server treats a PBMAC1 request as signature-protected. The MAC is checked here
/// against an independent computation from the BCL's PBKDF2 and HMAC over the bytes the message says were protected.
/// </summary>
public sealed class CmpProtectionTests
{
    private static CmpMessage CaptureRequest(CmpProtection protection)
    {
        CmpMessage? captured = null;
        var net = new FakeNetwork(req =>
        {
            captured = CmpMessage.Parse(req.Body);
            return Reply.Code(500);
        });
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec);
        var client = new CmpClient(new Uri("https://cmp.test/"), new CmpOptions { Protection = protection, Fetcher = new Fetcher(net, new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }) });
        Assert.ThrowsAsync<EnrollmentException>(async () => await client.RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = DistinguishedName.Parse("CN=cmp device"), Key = key })).GetAwaiter().GetResult();
        return captured!;
    }

    [Fact]
    public void ACmpMessageAsksForItsOwnConnection()
    {
        // A CMP request is never repeated by the fetcher, so it must not travel on a pooled connection the server may have closed.
        var net = new FakeNetwork(_ => Reply.Code(500));
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec);
        var client = new CmpClient(new Uri("https://cmp.test/"), new CmpOptions { Protection = CmpProtection.PasswordBasedMac("secret"u8.ToArray(), "ref1"u8.ToArray()), Fetcher = new Fetcher(net, new FetchOptions { Guard = NetworkGuard.AllowAll, Cache = null }) });
        Assert.ThrowsAsync<EnrollmentException>(async () => await client.RequestCertificateAsync(CmpRequestType.Initialization, new CmpCertificateRequest { Subject = DistinguishedName.Parse("CN=cmp device"), Key = key })).GetAwaiter().GetResult();
        Assert.Contains(net.Requests.Single().Headers, h => h.Key == "Connection" && h.Value == "close");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(10_000)]
    public void Pbmac1RequestsCarryAMacAnyPbkdf2AndHmacComputesAgain(int iterations)
    {
        byte[] secret = "shared-secret"u8.ToArray();
        CmpMessage m = CaptureRequest(CmpProtection.Pbmac1(secret, "ref-1"u8.ToArray(), iterations));
        Assert.Equal("1.2.840.113549.1.5.14", m.ProtectionAlgorithm!.Oid);
        Asn1Element p = Asn1Element.Read(m.ProtectionAlgorithm.Parameters);
        List<Asn1Element> top = CmpAsn.Kids(p, 4);
        List<Asn1Element> kdf = CmpAsn.Kids(top[0], 4);
        Assert.Equal("1.2.840.113549.1.5.12", Asn1Values.TryOid(kdf[0]));
        List<Asn1Element> pbkdf2 = CmpAsn.Kids(kdf[1], 5);
        byte[] salt = pbkdf2[0].Content.ToArray();
        int count = Asn1Values.TrySmallInt(pbkdf2[1]);
        int keyLength = Asn1Values.TrySmallInt(pbkdf2[2]);
        Assert.Equal(iterations, count);
        Assert.Equal(32, keyLength);
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(secret, salt, count, HashAlgorithmName.SHA256, keyLength);
        byte[] expected = HMACSHA256.HashData(key, m.ProtectedPart);
        Assert.Equal(expected, m.Protection);
        Assert.Equal("ref-1"u8.ToArray(), m.SenderKeyId);
    }

    [Fact]
    public void APasswordBasedMacRequestIsTheRfc4210Construction()
    {
        byte[] secret = "shared-secret"u8.ToArray();
        CmpMessage m = CaptureRequest(CmpProtection.PasswordBasedMac(secret, "ref-2"u8.ToArray(), 500));
        Assert.Equal("1.2.840.113533.7.66.13", m.ProtectionAlgorithm!.Oid);
        List<Asn1Element> pbm = CmpAsn.Kids(Asn1Element.Read(m.ProtectionAlgorithm.Parameters), 4);
        byte[] salt = pbm[0].Content.ToArray();
        Assert.Equal(500, Asn1Values.TrySmallInt(pbm[2]));
        // RFC 4210 §5.1.3.1: key = H(secret || salt), then H again for each remaining iteration.
        byte[] k = SHA256.HashData([.. secret, .. salt]);
        for (int i = 1; i < 500; i++)
        {
            k = SHA256.HashData(k);
        }

        Assert.Equal(HMACSHA256.HashData(k, m.ProtectedPart), m.Protection);
    }

    [Fact]
    public void ASignerCertificateIssuedByAPinnedCaMustBeInsideItsValidityPeriod()
    {
        using var caEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leafEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey caKey = PrivateKey.FromECDsa(caEc);
        using ISigningKey leafKey = PrivateKey.FromECDsa(leafEc);
        var from = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Certificate ca = CertificateBuilder.CreateSelfSigned(
            new CertificateOptions { Subject = DistinguishedName.Parse("CN=cmp ca"), NotBefore = from.AddYears(-1), NotAfter = from.AddYears(10), Extensions = [Extension.Create(new BasicConstraints(true), true)] }, X509Signer.FromKey(caKey));
        Certificate leaf = CertificateBuilder.Create(
            new CertificateOptions { Subject = DistinguishedName.Parse("CN=cmp server"), PublicKey = leafKey.PublicKey, NotBefore = from, NotAfter = from.AddDays(30), Extensions = [Extension.Create(new ExtendedKeyUsage([AuthorityKit.CmcRa]), false)] }, ca, X509Signer.FromKey(caKey));

        // A message the server key signed, with the server certificate in extraCerts.
        CmpProtection protection = CmpProtection.Signature(leaf, leafKey, []);
        CmpMessage m = CaptureRequest(protection);

        Assert.True(protection.VerifyResponse(m, [ca], from.AddDays(10), out string reason, out _), reason);
        Assert.False(protection.VerifyResponse(m, [ca], from.AddDays(31), out reason, out _));
        Assert.Contains("validity", reason, StringComparison.Ordinal);
        Assert.False(protection.VerifyResponse(m, [ca], from.AddDays(-1), out _, out _));
        // Pinning the server certificate itself is the caller's own decision and does not age out.
        Assert.True(protection.VerifyResponse(m, [leaf], from.AddDays(400), out reason, out _), reason);
    }
}
