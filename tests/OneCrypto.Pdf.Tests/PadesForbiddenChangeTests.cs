using OnePdf;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Pdf.Tests;

/// <summary>What a certification or a field lock forbids is refused with nothing written, and what they allow still raises a file to every level.</summary>
public sealed class PadesForbiddenChangeTests : IDisposable
{
    private static readonly PadesKit Kit = PadesKit.Shared;
    private readonly string _dir = Directory.CreateTempSubdirectory("onecrypto-forbidden-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static PadesSignOptions Basic(PdfSigningOptions? pdf = null) => new() { ReferenceTime = Kit.Now, Pdf = pdf };

    private static PadesSignOptions Certified => Basic(new PdfSigningOptions { Certify = PdfCertificationLevel.NoChanges });

    // The first document time-stamp field takes the name Timestamp1.
    private static PadesSignOptions LockingTheTimestamp => Basic(new PdfSigningOptions { FieldLock = new PdfSignatureLock(PdfLockAction.Include, ["Timestamp1"], null) });

    private static RevocationData Revocation(DateTimeOffset at, TestSigner s) => PadesKit.Merge(Kit.Crls(at), Kit.Ocsp(at, s.Certificate, Kit.TsaCertificate));

    private static PadesAugmentOptions Step(PadesLevel level, TestSigner s, DateTimeOffset at) => new()
    {
        Level = level,
        Timestamp = Kit.Tsa(at),
        ValidationData = level >= PadesLevel.LongTerm ? Kit.Validation(at, Revocation(at, s)) : null,
    };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnHonestFileIsRaisedAndRenewedAndBothVerdictsAcceptItsSignature(bool certified)
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        DateTimeOffset at = Kit.Now;
        byte[] pdf = PadesRoundTripTests.Sign(signer, certified ? Certified : Basic());

        foreach ((PadesLevel level, DateTimeOffset when) in new[] { (PadesLevel.Timestamped, at), (PadesLevel.LongTerm, at), (PadesLevel.LongTermArchive, at), (PadesLevel.LongTermArchive, at.AddDays(30)) })
        {
            pdf = await PadesAugmenter.AugmentAsync(pdf, Step(level, signer, when));
            PadesSignatureReport first = PadesRoundTripTests.Verify(pdf, Kit.Verify(when.AddHours(1))).Signatures[0];
            Assert.True(first.IsSound(), $"{level}: " + string.Join("; ", first.Checks.Where(static c => c.Status == CmsCheckStatus.Failed).Select(static c => c.Rule + ": " + c.Reason)));
            Assert.Equal(level, first.Level);

            using PdfDocument doc = PdfDocument.Open(pdf);
            SignatureValidationResult etsi = doc.ValidateEtsiAt([Kit.Root.Certificate], when.AddHours(1)).Signatures[0];
            // Without the validation data of B-LT there is no revocation status to pass on.
            if (level >= PadesLevel.LongTerm)
            {
                Assert.True(etsi.Indication == ValidationIndication.TotalPassed, $"{level}: {etsi.Indication} {etsi.SubIndication} {etsi.Reason}");
            }
            else
            {
                Assert.True(etsi.Indication != ValidationIndication.TotalFailed, $"{level}: {etsi.Reason}");
            }
        }
    }

    [Fact]
    public void ACertificationThatForbidsChangesRefusesAnotherSignatureAndNothingIsWritten()
    {
        byte[] pdf = PadesRoundTripTests.Sign(Kit.Signer(KeyKind.P256), Certified);
        TestSigner second = Kit.Signer(KeyKind.P384);

        using var output = new MemoryStream();
        using (PdfDocument doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true }))
        {
            var refused = Assert.Throws<PdfSigningException>(() => doc.SignPades(output, second.Key, second.Certificate, second.Chain, Basic()));
            Assert.Equal(PdfSigningError.CertificationForbidsChanges, refused.Reason);
        }

        using (PdfDocument doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true }))
        {
            var refused = Assert.Throws<PdfSigningException>(() => PadesTwoPhase.Prepare(doc, output, second.Certificate, second.Chain, Kit.Now, Basic()));
            Assert.Equal(PdfSigningError.CertificationForbidsChanges, refused.Reason);
        }

        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task AFieldLockOnTheTimestampFieldRefusesTheArchiveLevelAndNothingIsWritten()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        byte[] longTerm = await PadesAugmenter.AugmentAsync(PadesRoundTripTests.Sign(signer, LockingTheTimestamp), Step(PadesLevel.LongTerm, signer, Kit.Now));

        var refused = await Assert.ThrowsAsync<PadesException>(async () => await PadesAugmenter.AugmentAsync(longTerm, Step(PadesLevel.LongTermArchive, signer, Kit.Now)));
        Assert.Equal(PadesError.UnsupportedFile, refused.Reason);
        Assert.Contains("lock", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("AllowBreakingCertification", refused.Message, StringComparison.Ordinal);

        using var output = new MemoryStream();
        using PdfDocument doc = PdfDocument.Open(PadesKit.Pdf(), new PdfOpenOptions { AllowEditing = true });
        refused = Assert.Throws<PadesException>(() => doc.SignPadesArchive(output, signer.Key, signer.Certificate, signer.Chain,
            new PadesSignOptions { ReferenceTime = Kit.Now, Timestamp = Kit.Tsa(Kit.Now), Pdf = LockingTheTimestamp.Pdf }, Kit.Validation(Kit.Now, Revocation(Kit.Now, signer))));
        Assert.Equal(PadesError.UnsupportedFile, refused.Reason);
        Assert.Equal(0, output.Length);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReSigningAFileCertifiedAgainstChangesIsRefused(bool force)
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        string path = Path.Combine(_dir, "doc.pdf");
        string cert = Path.Combine(_dir, "signer.pem");
        File.WriteAllBytes(path, PadesRoundTripTests.Sign(signer, Certified));
        File.WriteAllText(cert, signer.Certificate.ToPem());

        FixOutcome o = Fix.Run(
            new FixRequest
            {
                AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = path, Now = Kit.Now, VerifyCertificates = [cert],
                Force = force, ForceReason = force ? "approved" : null,
            },
            new PdfFixHandler());

        Assert.False(o.Ran);
        Assert.Equal(FixFailure.UnsupportedInput, o.Failure);
        Assert.Contains("doc.pdf", o.Refusal, StringComparison.Ordinal);
        Assert.Contains("permission level 1", o.Refusal, StringComparison.Ordinal);
        Assert.DoesNotContain("AllowBreakingCertification", o.Refusal, StringComparison.Ordinal);
        Assert.Equal(2, Directory.GetFiles(_dir).Length);
    }
}
