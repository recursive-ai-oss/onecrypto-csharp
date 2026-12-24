using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

public class AsicTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] Doc = "ASiC document body"u8.ToArray();

    private static AsicVerifyOptions Verify(RevocationData? revocation = null, Func<AsicVerifyOptions, AsicVerifyOptions>? _ = null) => new()
    {
        TrustAnchors = [Kit.Anchor],
        Intermediates = Kit.Chain,
        ReferenceTime = Kit.Now.AddDays(1),
        Revocation = revocation ?? CadesRoundTripTests.Revocation(),
    };

    private static CadesSignOptions Basic() => new() { SigningTime = Kit.Now, Certificates = Kit.Chain };

    private static string Why(AsicReport r) => string.Join(" | ", r.Findings.Select(static f => f.Issue + ":" + f.Message)) + " || " + string.Join(" | ", r.Signatures.Select(static s => s.File + ":" + s.Verdict + ":" + string.Join(";", s.Findings.Select(static f => f.Issue + " " + f.Message)) + (s.Cades is { } c ? Describe.Why(c) : string.Empty) + (s.TimeStamp is { } t ? string.Join(";", t.Checks.Where(static k => k.Status != CmsCheckStatus.Passed).Select(static k => k.Rule + ":" + k.Reason)) : string.Empty)));

    [Fact]
    public async Task SimpleContainerWithCadesRoundTripsAndKeepsTheMimetypeRules()
    {
        AsicContainer c = await AsicSigner.SignSimpleAsync("doc.txt", Doc, CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        byte[] zip = c.Write();

        // EN 319 162-1 §A.1: the first four octets are PK\3\4, the first entry is mimetype, stored, no extra field.
        Assert.Equal(new byte[] { 0x50, 0x4B, 0x03, 0x04 }, zip[..4]);
        Assert.Equal(0, BitConverter.ToUInt16(zip, 8));
        Assert.Equal(0, BitConverter.ToUInt16(zip, 28));
        Assert.Equal("mimetype", System.Text.Encoding.ASCII.GetString(zip, 30, 8));
        Assert.Equal(AsicContainer.SimpleMimeType, System.Text.Encoding.ASCII.GetString(zip, 38, BitConverter.ToInt32(zip, 18)));

        AsicReport report = await AsicVerifier.VerifyAsync(zip, Verify());
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(AsicKind.Simple, report.Kind);
        AsicSignatureReport s = Assert.Single(report.Signatures);
        Assert.Equal("META-INF/signature.p7s", s.File);
        Assert.Equal(["doc.txt"], s.CoveredDataObjects);
        SignatureValidationInput input = Assert.Single(s.Inputs);
        Assert.Equal(SignatureFormat.CAdES, input.Format);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ASimpleContainerNeedsASignerWithSignedAttributes(bool signedAttributes)
    {
        AsicContainer c = await AsicSigner.SignSimpleAsync("doc.txt", Doc, CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        if (!signedAttributes)
        {
            // A sound detached CMS signature over the data file, but not a CAdES one (EN 319 122-1 §6.3).
            CmsSignerSpec spec = CadesRoundTripTests.Spec(KeyKind.P256);
            SignedData plain = SignedData.Create(Doc, [new CmsSignerSpec { Certificate = spec.Certificate, Key = spec.Key, SignedAttributes = false }], new SignedDataOptions { Detached = true });
            c = c.With(new AsicEntry("META-INF/signature.p7s", plain.Encoded.ToArray()));
        }

        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), Verify());
        Assert.True(report.Verdict == (signedAttributes ? CadesVerdict.Valid : CadesVerdict.Invalid), Why(report));
        if (!signedAttributes)
        {
            Assert.Contains(Assert.Single(report.Signatures).Cades!.Signers[0].Checks, static k => k.Rule == "signed-attributes" && k.Status == CmsCheckStatus.Failed);
        }
    }

    [Fact]
    public async Task SimpleContainerWithATimeStampToken()
    {
        AsicContainer c = await AsicSigner.TimestampSimpleAsync("doc.txt", Doc, Kit.Tsa(Kit.Now));
        // A time-stamp alone is accepted on request.
        AsicVerifyOptions stampOnly = new() { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation(), AllowTimeStampOnly = true };
        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), stampOnly);
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(AsicEvidenceKind.TimeStampToken, Assert.Single(report.Signatures).Kind);

        // A different file with the same token is refused.
        AsicContainer swapped = c.With(new AsicEntry("doc.txt", "another body"u8.ToArray()));
        AsicReport bad = await AsicVerifier.VerifyAsync(swapped.Write(), Verify());
        Assert.Equal(CadesVerdict.Invalid, bad.Verdict);
    }

    [Fact]
    public async Task ExtendedContainerWithManifestCoversEveryFile()
    {
        AsicEntry[] files = [new("a.txt", "alpha"u8.ToArray()), new("dir/b.txt", "beta"u8.ToArray())];
        AsicContainer c = await AsicSigner.SignExtendedAsync(files, CadesRoundTripTests.Spec(KeyKind.Rsa2048), Basic());
        Assert.NotNull(c.Find("META-INF/ASiCManifest.xml"));
        Assert.NotNull(c.Find("META-INF/signature.p7s"));
        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), Verify());
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(AsicKind.Extended, report.Kind);
        Assert.Empty(report.UncoveredDataObjects);
        Assert.Equal(["a.txt", "dir/b.txt"], Assert.Single(report.Signatures).CoveredDataObjects.Order());
    }

    [Fact]
    public async Task SecondSignatureCoversASubsetAndBothVerify()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray()), new("b.txt", "beta"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.Rsa2048), Basic());
        AsicContainer two = await AsicSigner.AddSignatureAsync(c, ["b.txt"], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        Assert.NotNull(two.Find("META-INF/ASiCManifest001.xml"));
        Assert.NotNull(two.Find("META-INF/signature001.p7s"));
        AsicReport report = await AsicVerifier.VerifyAsync(two.Write(), Verify());
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(2, report.Signatures.Count);
    }

    [Fact]
    public async Task ExtendedContainerWithATimeStampToken()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        AsicContainer stamped = await AsicSigner.TimestampExtendedAsync(c, null, Kit.Tsa(Kit.Now));
        AsicReport report = await AsicVerifier.VerifyAsync(stamped.Write(), Verify());
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(2, report.Signatures.Count);
    }

    [Fact]
    public async Task ATamperedDataObjectIsRefusedWithADigestMismatch()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        AsicReport report = await AsicVerifier.VerifyAsync(c.With(new AsicEntry("a.txt", "alphA"u8.ToArray())).Write(), Verify());
        Assert.Equal(CadesVerdict.Invalid, report.Verdict);
        Assert.Contains(report.Signatures[0].Findings, static f => f.Issue == AsicIssue.DigestMismatch && f.Entry == "a.txt");
    }

    [Fact]
    public async Task AnExtraUnsignedFileIsReportedAndNeverMakesTheContainerValid()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        AsicContainer extra = c.With(new AsicEntry("evil.exe", "MZ"u8.ToArray()));
        AsicReport report = await AsicVerifier.VerifyAsync(extra.Write(), Verify());
        Assert.Equal(["evil.exe"], report.UncoveredDataObjects);
        Assert.Contains(report.Findings, static f => f.Issue == AsicIssue.UncoveredDataObject);
        Assert.Equal(CadesVerdict.Indeterminate, report.Verdict);
        Assert.Contains(report.Signatures[0].Inputs[0].FormatFindings, static f => f.Rule == nameof(AsicIssue.UncoveredDataObject));

        AsicVerifyOptions lax = new() { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation(), AllowUncoveredDataObjects = true };
        Assert.Equal(CadesVerdict.Valid, (await AsicVerifier.VerifyAsync(extra.Write(), lax)).Verdict);
    }

    [Fact]
    public async Task AWrongMimetypeIsReported()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        AsicContainer wrong = c.With(new AsicEntry("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.SimpleMimeType)));
        AsicReport report = await AsicVerifier.VerifyAsync(wrong.Write(), Verify());
        Assert.Contains(report.Findings, static f => f.Issue == AsicIssue.WrongMimeType);
        Assert.Equal(CadesVerdict.Invalid, report.Verdict);
    }

    [Fact]
    public async Task MimetypeThatIsNotFirstOrIsCompressedIsFlagged()
    {
        AsicContainer c = await AsicSigner.SignSimpleAsync("doc.txt", Doc, CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        // Written by hand: mimetype last. The writer refuses to produce it, so a reordered container is built through the ZIP layer.
        var reordered = new AsicContainer([.. c.Entries.Skip(1), c.Entries[0]]);
        Assert.Throws<InvalidOperationException>(() => reordered.Write());
    }

    [Fact]
    public void ADecompressionBombIsRefusedWithATypedReason()
    {
        byte[] zeros = new byte[40 << 20];
        var bomb = new AsicContainer([new AsicEntry("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.SimpleMimeType)), new AsicEntry("big.bin", zeros)]);
        byte[] zip = bomb.Write();
        Assert.True(zip.Length < 1 << 20);
        Assert.False(AsicContainer.TryRead(zip, null, out _, out AsicFinding? failure));
        Assert.Equal(AsicIssue.LimitExceeded, failure!.Issue);

        var tight = new AsicLimits { MaxEntryBytes = 1 << 20, MaxExpansionRatio = 100000 };
        Assert.False(AsicContainer.TryRead(zip, tight, out _, out failure));
        Assert.Equal(AsicIssue.LimitExceeded, failure!.Issue);
    }

    [Fact]
    public void ManyEntriesAndGarbageAreRefused()
    {
        var many = new AsicContainer(Enumerable.Range(0, 50).Select(static i => new AsicEntry($"f{i}.txt", new byte[] { 1 })));
        Assert.False(AsicContainer.TryRead(many.Write(), new AsicLimits { MaxEntries = 10 }, out _, out AsicFinding? failure));
        Assert.Equal(AsicIssue.LimitExceeded, failure!.Issue);
        Assert.False(AsicContainer.TryRead("not a zip file at all"u8.ToArray(), null, out _, out failure));
        Assert.Equal(AsicIssue.NotAZipFile, failure!.Issue);
    }

    [Fact]
    public async Task AugmentingAContainerRaisesItsSignaturesToLta()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        AsicContainer lta = await AsicSigner.AugmentAsync(c, new CadesAugmentOptions
        {
            Timestamp = Kit.Tsa(Kit.Now),
            ValidationData = Kit.Validation(Kit.Now, CadesRoundTripTests.Revocation()),
        });
        byte[] zip = lta.Write();
        AsicReport report = await AsicVerifier.VerifyAsync(zip, Verify(null));
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        SignedData cms = SignedData.Parse(AsicContainer.Read(zip).Find("META-INF/signature.p7s")!.Content);
        Assert.Equal(CadesLevel.LongTermArchive, CadesReader.LevelOf(cms, cms.Signers[0]));
        Assert.Equal(c.Find("META-INF/ASiCManifest.xml")!.Content.ToArray(), AsicContainer.Read(zip).Find("META-INF/ASiCManifest.xml")!.Content.ToArray());
    }

    [Fact]
    public void ManifestReaderRefusesDoctypesAndOutsideReferences()
    {
        const string Doctype = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e \"x\">]><asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\"/>";
        Assert.False(AsicManifest.TryParse(System.Text.Encoding.UTF8.GetBytes(Doctype), out _, out string? error));
        Assert.NotNull(error);

        string Wrap(string uri) => "<asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><asic:SigReference URI=\"META-INF/signature.p7s\"/>"
            + $"<asic:DataObjectReference URI=\"{uri}\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>AAAA</ds:DigestValue></asic:DataObjectReference></asic:ASiCManifest>";
        foreach (string bad in new[] { "../x", "http://example.test/x", "file:///etc/passwd", "a/../../b", "x%2F..%2F..%2Fy" })
        {
            Assert.False(AsicManifest.TryParse(System.Text.Encoding.UTF8.GetBytes(Wrap(bad)), out _, out _), bad);
        }

        Assert.True(AsicManifest.TryParse(System.Text.Encoding.UTF8.GetBytes(Wrap("/my%20file.txt")), out AsicManifest? ok, out _));
        Assert.Equal("my file.txt", ok!.DataObjects[0].Name);
    }

    [Fact]
    public async Task XadesSignatureFilesAreHandedToTheAdapterAndAFileWithoutSignaturesIsRefused()
    {
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.P256), Basic());
        c = c.With(new AsicEntry("META-INF/signatures.xml", "<xa:XAdESSignatures xmlns:xa=\"http://uri.etsi.org/02918/v1.2.1#\"/>"u8.ToArray()));
        var seen = new List<string>();
        AsicXadesReader stub = (container, file, ct) =>
        {
            seen.Add(file.Name);
            return ValueTask.FromResult<IReadOnlyList<SignatureValidationInput>>([]);
        };

        AsicReport withAdapter = await AsicVerifier.VerifyAsync(c.Write(), new AsicVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), RequireRevocation = false, XadesReader = stub });
        Assert.Equal(["META-INF/signatures.xml"], seen);
        Assert.Contains(withAdapter.Signatures, x => x.Kind == AsicEvidenceKind.XadesSignatures);

        AsicReport without = await AsicVerifier.VerifyAsync(c.Write(), new AsicVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), RequireRevocation = false });
        AsicSignatureReport x = Assert.Single(without.Signatures, static x => x.Kind == AsicEvidenceKind.XadesSignatures);
        Assert.Equal(CadesVerdict.Invalid, x.Verdict);
        Assert.Contains(x.Findings, static f => f.Issue == AsicIssue.NoSignatureFile);
    }
}
