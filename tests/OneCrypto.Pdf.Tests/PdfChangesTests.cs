using System.Security.Cryptography;
using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.Pdf.Tests;

/// <summary>Which of OnePDF's answers on later revisions count as a pass.</summary>
public class PdfChangesTests
{
    [Theory]
    [InlineData(PdfSignatureCoverage.WholeDocument, "Permitted")]
    [InlineData(PdfSignatureCoverage.EarlierRevisionAllowedChanges, "Permitted")]
    [InlineData(PdfSignatureCoverage.EarlierRevisionDisallowedChanges, "Refused")]
    [InlineData(PdfSignatureCoverage.Unknown, "NotChecked")]
    [InlineData((PdfSignatureCoverage)99, "NotChecked")]
    public void OnlyTheKnownGoodCoveragesPass(PdfSignatureCoverage coverage, string expected) =>
        Assert.Equal(expected, PdfChanges.Judge(coverage, []).ToString());

    [Fact]
    public void WithTheComparisonOffAFileWithLaterRevisionsIsNotValid()
    {
        PadesKit kit = PadesKit.Shared;
        byte[] signed = PadesRoundTripTests.Sign(kit.Signer(KeyKind.P256), new PadesSignOptions { Level = PadesLevel.Basic });
        PadesVerifyOptions off = kit.Verify(kit.Now.AddHours(1), kit.Crls(kit.Now), static o => new PadesVerifyOptions
        {
            TrustAnchors = o.TrustAnchors,
            Intermediates = o.Intermediates,
            ReferenceTime = o.ReferenceTime,
            Revocation = o.Revocation,
            AnalyzeModifications = false,
        });
        PadesSignatureReport untouched = Assert.Single(PadesRoundTripTests.Verify(signed, off).Signatures);
        Assert.True(untouched.IsValid);
        Assert.Null(untouched.Find("changes"));

        using var doc = PdfDocument.Open(signed, new PdfOpenOptions { AllowEditing = true });
        doc.InsertBlankPage(1, 612, 792);
        using var ms = new MemoryStream();
        doc.SaveIncremental(ms);
        PadesSignatureReport one = Assert.Single(PadesRoundTripTests.Verify(ms.ToArray(), off).Signatures);
        Assert.Equal(CmsCheckStatus.Unsupported, one.Find("changes")!.Status);
        Assert.False(one.IsValid);

        PadesSignatureReport on = Assert.Single(PadesRoundTripTests.Verify(ms.ToArray(), kit.Verify(kit.Now.AddHours(1))).Signatures);
        Assert.Equal(CmsCheckStatus.Failed, on.Find("changes")!.Status);
        Assert.False(on.IsValid);
    }

    [Theory]
    [InlineData(KeyKind.Rsa2048, null)]
    [InlineData(KeyKind.Ed25519, CmsCheckStatus.Unsupported)]
    public void ALaterVisibleSignatureCountsOnlyWhenOnePdfCanCheckIt(KeyKind later, CmsCheckStatus? expected)
    {
        PadesKit kit = PadesKit.Shared;
        byte[] first = PadesRoundTripTests.Sign(kit.Signer(KeyKind.P256), new PadesSignOptions { Level = PadesLevel.Basic });
        byte[] both = PadesRoundTripTests.Sign(kit.Signer(later), new PadesSignOptions
        {
            Level = PadesLevel.Basic,
            Pdf = new PdfSigningOptions { PageIndex = 0, Rectangle = new PdfRectangle(300, 100, 560, 160), SignerName = "Second" },
        }, first);

        PadesSignatureReport one = PadesRoundTripTests.Verify(both, kit.Verify(kit.Now.AddHours(1), kit.Crls(kit.Now))).Signatures[0];
        Assert.Equal(expected, one.Find("changes")?.Status);
        Assert.Equal(expected is null, one.IsValid);
        if (expected is not null)
        {
            Assert.Contains("could not check", one.Find("onepdf")!.Reason, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void ASignatureTheBridgeDoesNotEvaluateHasUnknownRevocation()
    {
        PadesKit kit = PadesKit.Shared;
        TestSigner signer = kit.Signer(KeyKind.P256);
        PadesSignatureReport one = Assert.Single(PadesRoundTripTests.Verify(Pkcs7Sha1(signer), kit.Verify(kit.Now.AddHours(1), kit.Crls(kit.Now))).Signatures);
        Assert.Equal(PadesSignatureKind.Other, one.Kind);
        Assert.True(one.OnePdf.IsValid, string.Join("; ", one.OnePdf.Warnings));
        Assert.Equal(VerificationOutcome.RevocationUnknown, one.Outcome);
        Assert.False(one.IsValid);
        Assert.Equal(CmsCheckStatus.RevocationUnknown, one.Find("chain")!.Status);
    }

    /// <summary>An adbe.pkcs7.sha1 signature (ISO 32000-2 §12.8.3.3): the CMS carries the SHA-1 digest of the byte ranges as its content.</summary>
    private static byte[] Pkcs7Sha1(TestSigner signer)
    {
        using var doc = PdfDocument.Open(PadesKit.Pdf(), new PdfOpenOptions { AllowEditing = true });
        using var ms = new MemoryStream();
        PdfSignaturePlaceholder hole = doc.AddSignaturePlaceholder(ms, new PdfSigningOptions { SubFilter = "adbe.pkcs7.sha1" }, 8192);
        byte[] file = ms.ToArray();
        byte[] digest = CryptographicOperations.HashData(HashAlgorithmName.SHA1, [.. file.AsSpan(0, checked((int)hole.HoleStart)), .. file.AsSpan(checked((int)hole.HoleEnd))]);
        var spec = new CmsSignerSpec { Certificate = signer.Certificate, Key = signer.Key, SignatureSpec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA256), DigestAlgorithm = "2.16.840.1.101.3.4.2.1" };
        SignedData cms = SignedData.Create(digest, [spec], new SignedDataOptions { Certificates = signer.Chain });
        PdfSignatureHole.Fill(ms, hole.HoleStart, hole.HoleEnd, cms.Encoded.Span);
        return ms.ToArray();
    }

    [Fact]
    public void ARefusalThatOnlyComesFromNotBeingAbleToCheckIsNotChecked()
    {
        Assert.Equal(PadesChangeStatus.NotChecked, PdfChanges.Judge(PdfSignatureCoverage.EarlierRevisionDisallowedChanges, [], couldNotCheck: true));
        Assert.Equal(PadesChangeStatus.Permitted, PdfChanges.Judge(PdfSignatureCoverage.WholeDocument, [], couldNotCheck: true));
    }

    [Fact]
    public void EveryListedChangeHasToBeAllowed()
    {
        PdfSignatureChange[] changes = [new(7, PdfChangeCategory.ValidationData, true, "store"), new(8, PdfChangeCategory.Other, false, "something")];
        Assert.Equal(PadesChangeStatus.Refused, PdfChanges.Judge(PdfSignatureCoverage.EarlierRevisionAllowedChanges, changes));
        Assert.Equal(PadesChangeStatus.Permitted, PdfChanges.Judge(PdfSignatureCoverage.EarlierRevisionAllowedChanges, changes[..1]));
    }
}
