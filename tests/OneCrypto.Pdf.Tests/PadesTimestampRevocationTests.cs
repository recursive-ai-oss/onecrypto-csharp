using System.Security.Cryptography;
using System.Text;
using OnePdf;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.Pdf.Tests;

/// <summary>Signature time-stamps in PDF signatures: an authority revoked later, further time-stamps, and the byte ranges that count when one is added.</summary>
public class PadesTimestampRevocationTests
{
    private static readonly PadesKit Kit = PadesKit.Shared;

    private static byte[] Sign(TestSigner signer, PadesLevel level, byte[]? input = null) =>
        PadesRoundTripTests.Sign(signer, new PadesSignOptions { Level = level, ReferenceTime = Kit.Now, Timestamp = Kit.Tsa(Kit.Now) }, input);

    private static PadesSignatureReport Verify(byte[] pdf, DateTimeOffset at, RevocationData? revocation = null)
    {
        PadesVerifyOptions options = Kit.Verify(at, revocation);
        return PadesRoundTripTests.Verify(pdf, options).Signatures[0];
    }

    [Fact]
    public void ATimeStampFromAnAuthorityLaterRevokedIsSetAside()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        byte[] pdf = Sign(signer, PadesLevel.Timestamped);
        DateTimeOffset at = Kit.Now.AddDays(20);
        PadesSignatureReport clean = Verify(pdf, at, Kit.Crls(at));
        Assert.Equal(PadesLevel.Timestamped, clean.Level);

        CertificateRevocationList revoked = Kit.Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = at,
            NextUpdate = at.AddDays(30),
            Number = 9,
            Revoked = [new RevokedCertificateInfo(Kit.TsaCertificate.SerialNumberValue, Kit.Now.AddDays(10), RevocationReason.KeyCompromise)],
        });
        PadesSignatureReport r = Verify(pdf, at, new RevocationData { Crls = [.. Kit.Crls(Kit.Now).Crls, revoked, .. Kit.Crls(at).Crls.Skip(1)] });
        Assert.True(r.IsValid, string.Join("; ", r.Checks.Select(static c => c.Rule + " " + c.Status + " " + c.Reason)));
        Assert.Null(r.ProofOfExistence);
        Assert.Equal(PadesLevel.Basic, r.Level);
        Assert.Equal(CmsCheckStatus.Warning, r.Find("signature-timestamp")!.Status);
    }

    // EN 319 102-1 section 5.6.2: a list issued after the time the file's own data speaks of, reporting a later compromise, does not undo a
    // signature a time-stamp proves older than it.
    [Theory]
    [InlineData(PadesLevel.LongTermArchive, 10, true)]
    [InlineData(PadesLevel.LongTermArchive, -1, false)]
    [InlineData(PadesLevel.Basic, 10, false)]
    public void ASignerRevokedAfterTheProvenTimeStaysValid(PadesLevel level, int revokedDays, bool valid)
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        PadesValidationData data = Kit.Validation(Kit.Now, PadesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, signer.Certificate, Kit.TsaCertificate)));
        byte[] pdf = PadesRoundTripTests.Sign(signer, new PadesSignOptions { Level = level, ReferenceTime = Kit.Now, Timestamp = Kit.Tsa(Kit.Now), ValidationData = data });
        DateTimeOffset at = Kit.Now.AddDays(20);
        CertificateRevocationList revoked = Kit.Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = at,
            NextUpdate = at.AddDays(30),
            Number = 9,
            Revoked = [new RevokedCertificateInfo(signer.Certificate.SerialNumberValue, Kit.Now.AddDays(revokedDays), RevocationReason.KeyCompromise)],
        });
        PadesSignatureReport r = Verify(pdf, at, new RevocationData { Crls = [revoked, .. Kit.Crls(at).Crls.Skip(1)] });
        Assert.True(valid == r.IsValid, string.Join("; ", r.Checks.Select(static c => c.Rule + " " + c.Status + " " + c.Reason)));
    }

    private static OcspBasicResponse Revoked(Certificate certificate, DateTimeOffset when)
    {
        var source = new InMemoryRevocationSource(TimeSpan.FromDays(2));
        source.SetRevoked(certificate.SerialNumber.Span, when, RevocationReason.KeyCompromise);
        var responder = new OcspResponder(new OcspResponderOptions { Issuer = Kit.Intermediate.Certificate, ResponderCertificate = Kit.Intermediate.Certificate, Signer = Kit.InterSigner, Source = source });
        OcspRequest request = OcspRequestBuilder.Create(new OcspRequestOptions { Requests = [OcspCertId.Create(certificate, Kit.Intermediate.Certificate)] });
        return responder.Handle(request.Encoded, Kit.Now).BasicResponse!;
    }

    // A revocation or a good answer that travels in the signature's own CMS counts, in both places CMS keeps them (RFC 5940, EN 319 122-1).
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void AnOcspAnswerInTheSignaturesCmsCounts(bool inAttribute, bool revoked)
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        byte[] pdf = Sign(signer, PadesLevel.Timestamped);
        OcspBasicResponse answer = revoked
            ? Revoked(signer.Certificate, Kit.Now.AddDays(-1))
            : Kit.Ocsp(Kit.Now, signer.Certificate).OcspResponses[0];
        using (PdfDocument doc = PdfDocument.Open(pdf))
        {
            PdfSignature s = doc.GetSignatures()[0];
            Assert.True(SignedData.TryParse(s.Contents, out SignedData? cms, null, allowTrailingZeros: true));
            SignedData changed = inAttribute
                ? cms!.WithUnsignedAttribute(0, CadesAttributes.RevocationValues([], [answer.Encoded]))
                : cms!.WithValidationData(null, [CadesAttributes.OcspRevocationChoice(answer)]);
            byte[] hex = Encoding.ASCII.GetBytes(Convert.ToHexString(changed.Encoded.Span));
            long hole = s.ByteRange![1] + 1;
            Assert.True(hex.Length <= s.ByteRange[2] - hole - 1);
            hex.CopyTo(pdf, (int)hole);
        }

        // Revoked: alone, and beside the caller's lists that do not name it. Good: it is all that speaks for the signer.
        DateTimeOffset at = Kit.Now.AddDays(1);
        RevocationData[] supplied = revoked ? [new RevocationData(), Kit.Crls(at)] : [PadesKit.Merge(Kit.Ocsp(Kit.Now, Kit.TsaCertificate), new RevocationData { Crls = [Kit.Crls(Kit.Now).Crls[1]] })];
        foreach (RevocationData data in supplied)
        {
            PadesSignatureReport r = Verify(pdf, at, data);
            Assert.True(revoked != r.IsValid, data.Crls.Count + " lists: " + r.Outcome + " " + r.Level + ": " + string.Join("; ", r.Checks.Select(static c => c.Rule + " " + c.Status + " " + c.Reason)));
        }
    }

    // ETSI validation reads the data kept only under the signature's /VRI entry (EN 319 142-1 section 5.4.2): good lists there settle the status, and a revocation there counts.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EtsiValidationReadsDataKeptOnlyUnderVri(bool revoked)
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        byte[] pdf = Sign(signer, PadesLevel.Timestamped);
        List<CertificateRevocationList> crls = [.. Kit.Crls(Kit.Now).Crls];
        if (revoked)
        {
            crls[0] = Kit.Intermediate.IssueCrl(new CrlIssueOptions
            {
                ThisUpdate = Kit.Now,
                NextUpdate = Kit.Now.AddDays(30),
                Number = 9,
                Revoked = [new RevokedCertificateInfo(signer.Certificate.SerialNumberValue, Kit.Now.AddDays(-1), RevocationReason.KeyCompromise)],
            });
        }

        using var doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true });
        var lists = new PdfArray();
        foreach (CertificateRevocationList crl in crls)
        {
            lists.Append(doc.AddObject(doc.CreateStream(crl.Encoded.ToArray())));
        }

        var entry = new PdfDictionary();
        entry.SetEntry("CRL", lists);
        var vri = new PdfDictionary();
        vri.SetEntry(PdfLayout.VriKey(doc.GetSignatures()[0].Contents.ToArray()), entry);
        var dss = new PdfDictionary();
        dss.SetEntry("VRI", vri);
        doc.Catalog.SetEntry("DSS", doc.AddObject(dss));
        using var ms = new MemoryStream();
        doc.SaveIncremental(ms);

        using PdfDocument file = PdfDocument.Open(ms.ToArray());
        SignatureValidationResult r = Assert.Single(file.ValidateEtsiAt([Kit.Root.Certificate], Kit.Now.AddHours(1)).Signatures);
        if (revoked)
        {
            Assert.Equal(ValidationSubIndication.RevokedNoPoe, r.SubIndication);
        }
        else
        {
            Assert.True(r.Indication == ValidationIndication.TotalPassed, r + " " + r.Reason);
        }
    }

    [Fact]
    public void FurtherSignatureTimeStampsAreCheckedAndListed()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        byte[] pdf = Sign(signer, PadesLevel.Timestamped);
        using (PdfDocument doc = PdfDocument.Open(pdf))
        {
            PdfSignature s = doc.GetSignatures()[0];
            Assert.True(SignedData.TryParse(s.Contents, out SignedData? cms, null, allowTrailingZeros: true));
            CmsAttributeEntry stamp = cms!.Signers[0].FindUnsigned("1.2.840.113549.1.9.16.2.14")!;
            byte[] der = cms.WithUnsignedAttribute(0, stamp).Encoded.ToArray();
            long hole = s.ByteRange![1] + 1;
            byte[] hex = Encoding.ASCII.GetBytes(Convert.ToHexString(der));
            Assert.True(hex.Length <= s.ByteRange[2] - hole - 1);
            hex.CopyTo(pdf, (int)hole);
        }

        PadesSignatureReport r = Verify(pdf, Kit.Now.AddHours(1), Kit.Crls(Kit.Now));
        Assert.True(r.IsValid, string.Join("; ", r.Checks.Select(static c => c.Rule + " " + c.Status + " " + c.Reason)));
        Assert.Equal(2, r.Timestamps.Count);
        Assert.Equal(CmsCheckStatus.Warning, r.Find("further-signature-timestamps")!.Status);
    }

    [Fact]
    public async Task AByteRangeThatDoesNotFitTheFileCoversNoLaterSignature()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        byte[] pdf = Sign(signer, PadesLevel.Basic, Sign(signer, PadesLevel.Basic));

        // The first signature gets a sub-filter that is not stamped and a byte range that reaches past the end of the file.
        Patch(pdf, "/ETSI.CAdES.detached", "/adbe.pkcs7.sha1");
        int range = Encoding.Latin1.GetString(pdf).IndexOf("/ByteRange", StringComparison.Ordinal);
        int open = Array.IndexOf(pdf, (byte)'[', range), close = Array.IndexOf(pdf, (byte)']', range);
        string huge = "0 1 2 99999999";
        Assert.True(huge.Length < close - open);
        Encoding.ASCII.GetBytes(huge.PadRight(close - open - 1)).CopyTo(pdf, open + 1);

        byte[] stamped = await PadesAugmenter.AugmentAsync(pdf, new PadesAugmentOptions { Level = PadesLevel.Timestamped, Timestamp = Kit.Tsa(Kit.Now) });
        using PdfDocument doc = PdfDocument.Open(stamped);
        PdfSignature later = Assert.Single(doc.GetSignatures(), static x => x.SubFilter == "ETSI.CAdES.detached");
        Assert.True(SignedData.TryParse(later.Contents, out SignedData? cms, null, allowTrailingZeros: true));
        Assert.True(cms!.Signers[0].FindUnsigned("1.2.840.113549.1.9.16.2.14") is not null, string.Join(" | ", doc.GetSignatures().Select(static x => x.SubFilter + " [" + string.Join(" ", x.ByteRange ?? []) + "]")));
        Assert.NotNull(cms.Signers[0].FindUnsigned("1.2.840.113549.1.9.16.2.14"));
    }

    // A signature time-stamp and a document time-stamp whose imprints name SHAKE256 (RFC 8702) are judged, not thrown on.
    [Fact]
    public void EtsiValidationJudgesAShake256ImprintInEitherTimeStamp()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        PadesValidationData data = Kit.Validation(Kit.Now, PadesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, signer.Certificate, Kit.TsaCertificate)));
        byte[] pdf = PadesRoundTripTests.Sign(signer, new PadesSignOptions { Level = PadesLevel.LongTermArchive, ReferenceTime = Kit.Now, Timestamp = Kit.Tsa(Kit.Now), ValidationData = data });
        byte[] sha256 = Convert.FromHexString("0609608648016503040201");
        int patched = 0;
        using (PdfDocument doc = PdfDocument.Open(pdf))
        {
            foreach (PdfSignature s in doc.GetSignatures())
            {
                byte[] cms = s.Contents.ToArray();
                for (int i = 0; i + sha256.Length + 4 < cms.Length; i++)
                {
                    int next = i + sha256.Length;
                    if (cms.AsSpan(i, sha256.Length).SequenceEqual(sha256) && cms.AsSpan(next + (cms[next] == 5 ? 2 : 0)).StartsWith((ReadOnlySpan<byte>)[4, 32]))
                    {
                        cms[next - 1] = 12;
                        patched++;
                    }
                }

                Encoding.ASCII.GetBytes(Convert.ToHexString(cms)).CopyTo(pdf, (int)s.ByteRange![1] + 1);
            }
        }

        Assert.True(patched >= 2);
        using PdfDocument changed = PdfDocument.Open(pdf);
        var result = Assert.Single(changed.ValidateEtsiAt([Kit.Root.Certificate], Kit.Now.AddDays(1)).Signatures);
        Assert.NotEqual(RecursiveAI.OneCrypto.AdES.Validation.ValidationIndication.TotalFailed, result.Indication);
    }

    // EN 319 102-1 §5.6.2.2.4: a B-LT signature whose signer has expired is judged with the list issued after its time-stamp and before the expiry.
    [Fact]
    public void EtsiValidationPassesALongTermSignatureWhoseSignerHasExpired()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256, "short-lived", Kit.Now.AddDays(-100), TimeSpan.FromDays(102));
        // The later lists serve for the time-stamp authority and the CA; issued after the expiry, they no longer speak for the signer.
        PadesValidationData data = Kit.Validation(Kit.Now, PadesKit.Merge(Kit.Crls(Kit.Now), Kit.Crls(Kit.Now.AddDays(20))));
        byte[] pdf = PadesRoundTripTests.Sign(signer, new PadesSignOptions { Level = PadesLevel.LongTerm, ReferenceTime = Kit.Now, Timestamp = Kit.Tsa(Kit.Now), ValidationData = data });

        using PdfDocument doc = PdfDocument.Open(pdf);
        var result = Assert.Single(doc.ValidateEtsiAt([Kit.Root.Certificate], Kit.Now.AddDays(40)).Signatures);
        Assert.True(result.IsValid, result.ToString());
    }

    private static void Patch(byte[] file, string from, string to)
    {
        int at = Encoding.Latin1.GetString(file).IndexOf(from, StringComparison.Ordinal);
        Assert.True(at >= 0 && to.Length <= from.Length);
        Encoding.ASCII.GetBytes(to.PadRight(from.Length)).CopyTo(file, at);
    }
}

/// <summary>ETSI validation of an Ed448 signature gives a result (RFC 8419).</summary>
public class PdfEtsiEd448Tests
{
    [Fact]
    public void AnEd448SignatureGetsAVerdict()
    {
        PadesKit kit = PadesKit.Shared;
        byte[] pdf = PadesRoundTripTests.Sign(kit.Signer(KeyKind.Ed448), new PadesSignOptions { Level = PadesLevel.Basic, ReferenceTime = kit.Now });
        using var doc = OnePdf.PdfDocument.Open(pdf);
        PdfEtsiReport report = doc.ValidateEtsi([kit.Root.Certificate], time: new Fixed(kit.Now));
        // Without revocation data a signature of any algorithm is Indeterminate / TRY_LATER; what matters here is that the signature itself was checked.
        var result = Assert.Single(report.Signatures);
        Assert.True(result.SubIndication == RecursiveAI.OneCrypto.AdES.Validation.ValidationSubIndication.TryLater, result.Indication + " " + result.SubIndication);
    }

    private sealed class Fixed(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
