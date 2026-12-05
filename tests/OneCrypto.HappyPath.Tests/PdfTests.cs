using OnePdf;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;

namespace OneCrypto.HappyPath.Tests;

public class PdfTests
{
    [Theory]
    [InlineData("standard")]
    [InlineData("cnsa2")]
    [InlineData("permissive")]
    public async Task SignLtaAndValidateRoundTrip(string which)
    {
        CryptoPolicy policy = which switch { "cnsa2" => CryptoPolicy.Cnsa2, "permissive" => CryptoPolicy.Permissive, _ => CryptoPolicy.Standard };
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        using PkiIdentity ca = Pki.CreateCa("Test CA", policy, time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", policy, time);
        using PkiIdentity tsaId = Pki.IssueTimeStamping(ca, "Test TSA", policy, time);
        var transport = new LocalTsaTransport(Kit.Authority(ca, tsaId, policy), time);
        var tsa = new TsaClient(new Fetcher(transport, new FetchOptions { Cache = null }), new Uri("https://tsa.example.test/"));
        var validation = new PadesValidationData
        {
            TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
            Revocation = new RevocationData { Crls = [Pki.Revoke(ca, [], policy: policy, time: time)] },
            ReferenceTime = now.AddMinutes(2),
            Policy = policy,
        };

        using var output = new MemoryStream();
        PadesSignResult result;
        using (PdfDocument doc = PdfDocument.Open(Kit.OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
        {
            result = await doc.SignLtaAsync(output, signer, tsa.GetTimestampAsync, validation, policy, time);
        }

        Assert.Equal(PadesLevel.LongTermArchive, result.Level);
        Assert.True(transport.Requests >= 2, "a signature time-stamp and a document time-stamp");

        using PdfDocument signed = PdfDocument.Open(output.ToArray());
        PadesReport report = signed.Validate([ca.Certificate], policy, new FixedTime(now.AddMinutes(2)));
        // OnePDF's own check (the "onepdf" rule) does not know post-quantum algorithms in the version this library builds on, so for those policies every other rule
        // must hold and that one is the known exception; for classical keys the whole report is valid.
        string[] failed = [.. report.Signatures.SelectMany(static s => s.Checks).Where(static c => c.Status is RecursiveAI.OneCrypto.CmsCheckStatus.Failed or RecursiveAI.OneCrypto.CmsCheckStatus.Unsupported).Select(static c => c.Rule + ": " + c.Reason)];
        if (which == "permissive")
        {
            Assert.True(report.AllValid, string.Join("; ", failed));
            Assert.Contains(report.Signatures, static s => s.Level == PadesLevel.LongTermArchive);
        }
        else
        {
            Assert.All(failed, static f => Assert.StartsWith("onepdf:", f));
        }


        // Nobody is trusted unless named.
        Assert.False(signed.Validate([], policy, new FixedTime(now.AddMinutes(2))).AllValid);
    }

    [Fact]
    public async Task RevocationDataIssuedBeforeTheSignatureTimeStampDoesNotReachLongTerm()
    {
        // A CRL issued one second before the signature time-stamp cannot show the certificate was not revoked at that time (the past-time model), so the
        // signature stays at B-T. A sample that made its CRL and then signed in the next second hit this about once in ten runs.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var early = new FixedTime(now.AddMinutes(-1));
        var time = new FixedTime(now);
        CryptoPolicy policy = CryptoPolicy.Permissive;
        using PkiIdentity ca = Pki.CreateCa("Test CA", policy, early);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", policy, early);
        using PkiIdentity tsaId = Pki.IssueTimeStamping(ca, "Test TSA", policy, early);
        var transport = new LocalTsaTransport(Kit.Authority(ca, tsaId, policy), time);
        var tsa = new TsaClient(new Fetcher(transport, new FetchOptions { Cache = null }), new Uri("https://tsa.example.test/"));
        var validation = new PadesValidationData
        {
            TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
            Revocation = new RevocationData { Crls = [Pki.Revoke(ca, [], policy: policy, time: new FixedTime(now.AddSeconds(-1)))] },
            ReferenceTime = now.AddMinutes(2),
            Policy = policy,
        };

        using var output = new MemoryStream();
        using (PdfDocument doc = PdfDocument.Open(Kit.OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
        {
            await doc.SignLtaAsync(output, signer, tsa.GetTimestampAsync, validation, policy, time);
        }

        using PdfDocument signed = PdfDocument.Open(output.ToArray());
        PadesReport report = signed.Validate([ca.Certificate], policy, new FixedTime(now.AddMinutes(2)));
        Assert.DoesNotContain(report.Signatures, static s => s.Level >= PadesLevel.LongTerm);
    }

    [Fact]
    public void TheSynchronousTwinAgreesWithThePadesCallItForwardsTo()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        CryptoPolicy classical = CryptoPolicy.Permissive;
        using PkiIdentity ca = Pki.CreateCa("Test CA", classical, time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", classical, time);
        using PkiIdentity tsaId = Pki.IssueTimeStamping(ca, "Test TSA", classical, time);
        TimeStampAuthorityHandler handler = new(Kit.Authority(ca, tsaId, classical), time);
        PadesTimestampFunction ts = (request, _) => ValueTask.FromResult(handler.Handle(request));
        PadesValidationData validation = new()
        {
            TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
            Revocation = new RevocationData { Crls = [Pki.Revoke(ca, [], policy: classical, time: time)] },
            ReferenceTime = now.AddMinutes(2),
            Policy = classical,
        };

        using var viaHappyPath = new MemoryStream();
        using (PdfDocument doc = PdfDocument.Open(Kit.OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
        {
            Assert.Equal(PadesLevel.LongTermArchive, doc.SignLta(viaHappyPath, signer, ts, validation, classical, time).Level);
        }

        using var viaLayers = new MemoryStream();
        using (PdfDocument doc = PdfDocument.Open(Kit.OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
        {
            Assert.Equal(PadesLevel.LongTermArchive, doc.SignPadesArchive(viaLayers, signer.SigningKey!, signer.Certificate, signer.Chain,
                new PadesSignOptions { Timestamp = ts, Policy = classical, ReferenceTime = now }, validation).Level);
        }

        PadesReport a = PdfDocument.Open(viaHappyPath.ToArray()).Validate([ca.Certificate], classical, new FixedTime(now.AddMinutes(2)));
        PadesReport b = PdfDocument.Open(viaLayers.ToArray()).VerifyPades(new PadesVerifyOptions { TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)], ReferenceTime = now.AddMinutes(2), Policy = classical });
        Assert.Equal(b.Signatures.Select(static s => (s.Level, s.IsValid)), a.Signatures.Select(static s => (s.Level, s.IsValid)));
    }

    private sealed class TimeStampAuthorityHandler(RecursiveAI.OneCrypto.Tsp.TimeStampAuthority authority, TimeProvider time)
    {
        public byte[] Handle(RecursiveAI.OneCrypto.Tsp.TimeStampRequest request) => authority.Handle(request.Encoded, time.GetUtcNow()).Encoded.ToArray();
    }
}
