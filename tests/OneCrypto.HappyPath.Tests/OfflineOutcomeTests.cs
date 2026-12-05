using OnePdf;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace OneCrypto.HappyPath.Tests;

/// <summary>Offline verification cannot know whether a certificate was revoked, so no surface calls such a chain valid: it reports revocation unknown and keeps every rule's detail.</summary>
public class OfflineOutcomeTests
{
    private static readonly byte[] Data = "offline outcome"u8.ToArray();

    [Fact]
    public void CmsVerifyWithoutRevocationDataIsRevocationUnknownNotValid()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", null, time);
        byte[] message = Cms.Sign(Data, signer, null, time);

        SignedDataReport report = Cms.Verify(message, [ca.Certificate], null, null, time);
        Assert.Equal(VerificationOutcome.RevocationUnknown, report.Outcome);
        Assert.False(report.IsValid);
        SignerReport one = Assert.Single(report.Signers);
        Assert.Equal(VerificationOutcome.RevocationUnknown, one.Outcome);
        Assert.False(one.IsValid);

        // Every rule keeps its detail: the signature held, and only the chain check says what is missing.
        Assert.Equal(CmsCheckStatus.Passed, one.Find("signature")!.Status);
        CmsCheck chain = one.Find("chain")!;
        Assert.Equal(CmsCheckStatus.RevocationUnknown, chain.Status);
        Assert.Contains("revocation", chain.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(ValidationVerdict.Valid, one.Chain!.Verdict);
    }

    [Fact]
    public void CmsVerifyWithACrlThatCoversThePathIsValid()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", null, time);
        SignedData message = SignedData.Parse(Cms.Sign(Data, signer, null, time));

        DateTimeOffset now = time.GetUtcNow();
        var options = new SignedDataVerifyOptions
        {
            ReferenceTime = now,
            Chain = new ValidationOptions
            {
                TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
                ReferenceTime = now,
                Revocation = new RevocationData { Crls = [Pki.Revoke(ca, [], time: time)] },
            },
        };
        SignedDataReport report = message.Verify(options);
        Assert.Equal(VerificationOutcome.Valid, report.Outcome);
        Assert.True(report.IsValid);
    }

    [Fact]
    public void ARevokedSignerIsInvalidNotRevocationUnknown()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", null, time);
        SignedData message = SignedData.Parse(Cms.Sign(Data, signer, null, time));

        DateTimeOffset now = time.GetUtcNow();
        SignedDataReport report = message.Verify(new SignedDataVerifyOptions
        {
            ReferenceTime = now,
            Chain = new ValidationOptions
            {
                TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
                ReferenceTime = now,
                Revocation = new RevocationData { Crls = [Pki.Revoke(ca, [signer.Certificate], time: time)] },
            },
        });
        Assert.Equal(VerificationOutcome.Invalid, report.Outcome);
    }

    [Fact]
    public void PkiValidateIsRevocationUnknownUntilACrlSettlesIt()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        using PkiIdentity server = Pki.IssueTlsServer(ca, "www.example.test", null, time);

        ValidationReport offline = Pki.Validate(server.Certificate, [ca.Certificate], null, null, time);
        Assert.Equal(ValidationVerdict.Valid, offline.Verdict);
        Assert.Equal(VerificationOutcome.RevocationUnknown, offline.Outcome);
        Assert.False(offline.RevocationEstablished);

        var crl = new[] { Pki.Revoke(ca, [], time: time) };
        ValidationReport settled = Pki.Validate(server.Certificate, [ca.Certificate], null, crl, null, time);
        Assert.Equal(VerificationOutcome.Valid, settled.Outcome);

        ValidationReport revoked = Pki.Validate(server.Certificate, [ca.Certificate], null, [Pki.Revoke(ca, [server.Certificate], time: time)], null, time);
        Assert.Equal(VerificationOutcome.Invalid, revoked.Outcome);

        // A trust anchor alone has nothing to revoke.
        Assert.Equal(VerificationOutcome.Valid, Pki.Validate(ca.Certificate, [ca.Certificate], null, null, time).Outcome);
    }

    [Fact]
    public async Task TsaVerifyWithAnchorsIsRevocationUnknownAndTheTokenIsStillGranted()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        using PkiIdentity tsa = Pki.IssueTimeStamping(ca, "Test TSA", null, time);
        var fetcher = new Fetcher(new LocalTsaTransport(Kit.Authority(ca, tsa), TimeProvider.System), new FetchOptions { Cache = null });

        TimestampResult result = await Tsa.StampAsync(Data, new Uri("https://tsa.example.test/"), [ca.Certificate], fetcher);
        Assert.True(result.IsGranted, result.Reason);
        Assert.Equal(VerificationOutcome.RevocationUnknown, result.Report!.Outcome);
        Assert.False(result.Report.IsValid);
        Assert.Equal(CmsCheckStatus.RevocationUnknown, result.Report.Find("trust")!.Status);

        // Nothing but the token's own rules were asked: no anchors, no revocation question.
        TimeStampReport bare = Tsa.Verify(result.Token, Data);
        Assert.Equal(VerificationOutcome.Valid, bare.Outcome);
        Assert.True(bare.IsValid);

        // A token over other data is invalid whatever the revocation status.
        Assert.Equal(VerificationOutcome.Invalid, Tsa.Verify(result.Token, [.. Data, (byte)'!'], [ca.Certificate]).Outcome);
    }

    [Fact]
    public void PdfValidateWithoutRevocationDataIsRevocationUnknownAndKeepsItsLevel()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        CryptoPolicy classical = CryptoPolicy.Permissive;
        using PkiIdentity ca = Pki.CreateCa("Test CA", classical, time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", classical, time);
        using var output = new MemoryStream();
        using (PdfDocument doc = PdfDocument.Open(Kit.OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
        {
            doc.SignPades(output, signer.SigningKey!, signer.Certificate, signer.Chain, new PadesSignOptions { ReferenceTime = now, Policy = classical });
        }

        PadesReport report = PdfDocument.Open(output.ToArray()).Validate([ca.Certificate], classical, new FixedTime(now.AddMinutes(1)));
        Assert.Equal(VerificationOutcome.RevocationUnknown, report.Outcome);
        Assert.False(report.AllValid);
        PadesSignatureReport sig = Assert.Single(report.Signatures);
        Assert.False(sig.IsValid);
        Assert.Equal(CmsCheckStatus.RevocationUnknown, sig.Find("chain")!.Status);
        Assert.NotEqual(PadesLevel.None, sig.Level);
    }
}
