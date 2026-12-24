using OnePdf;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Pdf.Tests;

/// <summary>A PDF is re-signed only when every signature on it is the caller's or one the caller vouches for, unless forced.</summary>
public sealed class ReSignVouchingPdfTests : IDisposable
{
    private static readonly PadesKit Kit = PadesKit.Shared;
    private readonly string _dir = Directory.CreateTempSubdirectory("onecrypto-resign-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static PadesSignOptions Basic => new() { Level = PadesLevel.Basic, ReferenceTime = Kit.Now };

    private static byte[] Signed() => PadesRoundTripTests.Sign(Kit.Signer(KeyKind.P256), Basic);

    private string Write(string name, byte[] bytes)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private string Cert(string name, Certificate c) => Write(name, System.Text.Encoding.ASCII.GetBytes(c.ToPem()));

    private FixOutcome ReSign(byte[] pdf, string? vouched = null, string? force = null) => Fix.Run(
        new FixRequest
        {
            AllowUnencryptedKey = true, Verb = FixVerb.ReSign,
            Path = Write("doc.pdf", pdf),
            Now = Kit.Now,
            VerifyCertificates = vouched is null ? [] : [vouched],
            Force = force is not null,
            ForceReason = force,
        },
        new PdfFixHandler());

    [Fact]
    public void ASignatureNobodyVouchesForIsRefusedAndTheRefusalNamesFileAndSigner()
    {
        TestSigner signer = Kit.Signer(KeyKind.P256);
        FixOutcome o = ReSign(Signed());
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
        Assert.Contains("doc.pdf", o.Refusal, StringComparison.Ordinal);
        Assert.Contains(signer.Certificate.Subject.ToString(), o.Refusal, StringComparison.Ordinal);
        Assert.Contains("--verify-cert", o.Refusal, StringComparison.Ordinal);
    }

    [Fact]
    public void TheSignersCertificateOrItsIssuingCaVouchesAndARootFurtherUpDoesNot()
    {
        byte[] pdf = Signed();
        FixOutcome own = ReSign(pdf, Cert("signer.pem", Kit.Signer(KeyKind.P256).Certificate));
        Assert.True(own.Ran, own.Refusal);
        FixOutcome issuer = ReSign(pdf, Cert("inter.pem", Kit.Intermediate.Certificate));
        Assert.True(issuer.Ran, issuer.Refusal);
        Assert.False(ReSign(pdf, Cert("root.pem", Kit.Root.Certificate)).Ran);
    }

    [Fact]
    public void ForcingWithAReasonRecordsTheReasonAndTheSigner()
    {
        FixOutcome o = ReSign(Signed(), force: "approved in ticket 4711");
        Assert.True(o.Ran, o.Refusal);
        Assert.Contains(o.Result!.Items, i => i.Description.Contains("ticket 4711", StringComparison.Ordinal)
            && i.Description.Contains(Kit.Signer(KeyKind.P256).Certificate.Subject.ToString(), StringComparison.Ordinal));
    }

    [Fact]
    public async Task AVouchedLongTermArchiveFileIsStillReSigned()
    {
        TestSigner signer = Kit.Signer(KeyKind.Rsa2048);
        byte[] bb = PadesRoundTripTests.Sign(signer, Basic);
        byte[] blta = await PadesAugmenter.AugmentAsync(bb, new PadesAugmentOptions
        {
            Level = PadesLevel.LongTermArchive,
            Timestamp = Kit.Tsa(Kit.Now),
            ValidationData = Kit.Validation(Kit.Now, PadesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, signer.Certificate, Kit.TsaCertificate))),
        });
        FixOutcome o = ReSign(blta, Cert("signer.pem", signer.Certificate));
        Assert.True(o.Ran, o.Refusal);

        // And with a renewed archive time-stamp on top.
        byte[] renewed = await PadesAugmenter.AugmentAsync(blta, new PadesAugmentOptions
        {
            Level = PadesLevel.LongTermArchive,
            Timestamp = Kit.Tsa(Kit.Now.AddDays(30)),
            ValidationData = Kit.Validation(Kit.Now.AddDays(30), PadesKit.Merge(Kit.Crls(Kit.Now.AddDays(30)), Kit.Ocsp(Kit.Now.AddDays(30), signer.Certificate, Kit.TsaCertificate))),
        });
        FixOutcome again = ReSign(renewed, Cert("signer.pem", signer.Certificate));
        Assert.True(again.Ran, again.Refusal);
    }

    [Fact]
    public async Task ALongTermArchiveFileWithCrossReferenceStreamsIsStillReSigned()
    {
        TestSigner signer = Kit.Signer(KeyKind.Rsa2048);
        byte[] packed;
        using (PdfDocument doc = PdfDocument.Open(PadesKit.Pdf(), new PdfOpenOptions { AllowEditing = true }))
        using (var ms = new MemoryStream())
        {
            doc.Save(ms, new PdfSaveOptions { XrefFormat = PdfXrefFormat.Stream });
            packed = ms.ToArray();
        }

        byte[] blta = await PadesAugmenter.AugmentAsync(PadesRoundTripTests.Sign(signer, Basic, packed), new PadesAugmentOptions
        {
            Level = PadesLevel.LongTermArchive,
            Timestamp = Kit.Tsa(Kit.Now),
            ValidationData = Kit.Validation(Kit.Now, PadesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, signer.Certificate, Kit.TsaCertificate))),
        });
        FixOutcome o = ReSign(blta, Cert("signer.pem", signer.Certificate));
        Assert.True(o.Ran, o.Refusal);
    }

    [Fact]
    public async Task AFileWhoseFormDictionarySitsInTheCatalogIsStillReSigned()
    {
        TestSigner signer = Kit.Signer(KeyKind.Rsa2048);
        byte[] plain = PadesKit.Pdf();
        byte[] withForm;
        using (PdfDocument doc = PdfDocument.Open(plain, new PdfOpenOptions { AllowEditing = true }))
        using (var ms = new MemoryStream())
        {
            var form = new PdfDictionary();
            form.SetEntry("Fields", new PdfArray());
            doc.Catalog.SetEntry("AcroForm", form);
            doc.Save(ms);
            withForm = ms.ToArray();
        }

        byte[] blta = await PadesAugmenter.AugmentAsync(PadesRoundTripTests.Sign(signer, Basic, withForm), new PadesAugmentOptions
        {
            Level = PadesLevel.LongTermArchive,
            Timestamp = Kit.Tsa(Kit.Now),
            ValidationData = Kit.Validation(Kit.Now, PadesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, signer.Certificate, Kit.TsaCertificate))),
        });
        FixOutcome o = ReSign(blta, Cert("signer.pem", signer.Certificate));
        Assert.True(o.Ran, o.Refusal);
    }

    [Fact]
    public void ADocumentChangedAfterTheVouchedSignatureIsRefused()
    {
        byte[] changed;
        using (PdfDocument doc = PdfDocument.Open(Signed(), new PdfOpenOptions { AllowEditing = true }))
        using (var ms = new MemoryStream())
        {
            doc.Catalog.SetEntry("Added", doc.AddObject(new PdfDictionary()));
            doc.SaveIncremental(ms);
            changed = ms.ToArray();
        }

        FixOutcome o = ReSign(changed, Cert("signer.pem", Kit.Signer(KeyKind.P256).Certificate));
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
    }

    private FixOutcome ReSignByCa(byte[] pdf, bool force, bool apply, string vouched)
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(
            DistinguishedName.Parse("CN=My CA"), X509Signer.FromECDsa(key), Kit.Now.AddDays(-30), TimeSpan.FromDays(3650));
        return Fix.Run(
            new FixRequest
            {
                AllowUnencryptedKey = true, Verb = FixVerb.ReSign,
                Path = Write("doc.pdf", pdf),
                Now = Kit.Now,
                Apply = apply,
                CaCertificate = Cert("ca.pem", ca.Certificate),
                CaKey = Write("ca.key.pem", System.Text.Encoding.ASCII.GetBytes(RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.FromAsymmetricAlgorithm(key).ToPem())),
                VerifyCertificates = [vouched],
                Force = force,
                ForceReason = force ? "approved in ticket 4711" : null,
            },
            new PdfFixHandler());
    }

    private void AssertNothingIssued(FixOutcome o)
    {
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
        Assert.Contains("doc.pdf", o.Refusal, StringComparison.Ordinal);
        Assert.Contains("--signer-cert and --signer-key", o.Refusal, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(_dir, "*.pq.*"));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public void TheCaDoesNotCertifyTheNamesOfASignerNobodyVouchesFor(bool force, bool apply) =>
        AssertNothingIssued(ReSignByCa(Signed(), force, apply, Cert("other.pem", Kit.Signer(KeyKind.Rsa2048).Certificate)));

    [Fact]
    public void TheCaDoesNotCertifyTheNamesOfASignatureThatDoesNotVerify()
    {
        byte[] pdf = Signed();
        int at = pdf.AsSpan().IndexOf("Hello, signature"u8);
        pdf[at] = (byte)'J';
        AssertNothingIssued(ReSignByCa(pdf, force: true, apply: true, Cert("signer.pem", Kit.Signer(KeyKind.P256).Certificate)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheCaCertifiesTheNamesOfAVouchedSigner(bool force)
    {
        Certificate old = Kit.Signer(KeyKind.P256).Certificate;
        FixOutcome o = ReSignByCa(Signed(), force, apply: true, Cert("inter.pem", Kit.Intermediate.Certificate));
        Assert.True(o.Ran, o.Refusal);
        Certificate issued = Certificate.FromPem(File.ReadAllText(Path.Combine(_dir, "doc.pq.signer.pem")));
        Assert.Equal(old.Subject.ToString(), issued.Subject.ToString());
    }

    [Fact]
    public void TheCaCertifiesTheNamesOfTheAcceptedSignerNotOfTheFirstSignature()
    {
        TestSigner first = Kit.Signer(KeyKind.Rsa2048);
        TestSigner second = Kit.Signer(KeyKind.P256);
        byte[] twice;
        using (PdfDocument doc = PdfDocument.Open(PadesRoundTripTests.Sign(first, Basic), new PdfOpenOptions { AllowEditing = true }))
        using (var ms = new MemoryStream())
        {
            doc.SignPades(ms, second.Key, second.Certificate, second.Chain, Basic);
            twice = ms.ToArray();
        }

        FixOutcome o = ReSignByCa(twice, force: true, apply: true, Cert("second.pem", second.Certificate));
        Assert.True(o.Ran, o.Refusal);
        Certificate issued = Certificate.FromPem(File.ReadAllText(Path.Combine(_dir, "doc.pq.signer.pem")));
        Assert.Equal(second.Certificate.Subject.ToString(), issued.Subject.ToString());
        Assert.NotEqual(first.Certificate.Subject.ToString(), issued.Subject.ToString());
    }
}
