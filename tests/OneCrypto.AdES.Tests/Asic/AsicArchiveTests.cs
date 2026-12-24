using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

/// <summary>ASiCArchiveManifest chains (ETSI EN 319 162-1 §A.7, §4.3.4, §4.4.5): writing, renewal, validation and tampering.</summary>
public class AsicArchiveTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;

    private static AsicVerifyOptions Verify(DateTimeOffset at, RevocationData? revocation = null, bool stampOnly = false) => new()
    {
        AllowTimeStampOnly = stampOnly,
        TrustAnchors = [Kit.Anchor],
        Intermediates = Kit.Chain,
        ReferenceTime = at,
        Revocation = revocation ?? CadesRoundTripTests.Revocation(),
    };

    private static RevocationData Fresh(DateTimeOffset at) =>
        AdesKit.Merge(CadesRoundTripTests.Revocation(), Kit.Crls(at), Kit.Ocsp(at, Kit.Signer(KeyKind.Rsa2048).Certificate, Kit.TsaCertificate));

    private static AsicArchiveOptions Archive(DateTimeOffset at, bool collect = true) => new()
    {
        Timestamp = Kit.Tsa(at),
        ValidationData = collect ? Kit.Validation(at, Fresh(at)) : null,
    };

    private static async Task<AsicContainer> ExtendedAsync() =>
        await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray()), new("b.txt", "beta"u8.ToArray())], CadesRoundTripTests.Spec(KeyKind.Rsa2048),
            new CadesSignOptions { Level = CadesLevel.Timestamped, SigningTime = Kit.Now, Certificates = Kit.Chain, Timestamp = Kit.Tsa(Kit.Now) });

    private static string Why(AsicReport r) => string.Join(" | ", r.Findings.Select(static f => f.Issue + ":" + f.Message)) + " ## " + string.Join(" | ", r.ArchiveTimeStamps.SelectMany(static a => a.TimeStamp.Checks.Where(static c => c.Status != CmsCheckStatus.Passed).Select(c => a.TimeStampFile + " " + c.Rule + ":" + c.Status + ":" + c.Reason))) + " || " + string.Join(" | ", r.Signatures.Select(static s => s.File + ":" + s.Verdict + ":" + string.Join(";", s.Validations.Select(static v => v.Indication + "/" + v.SubIndication + " " + v.Reason))));

    [Fact]
    public async Task AnExtendedContainerGetsAnArchiveManifestAndItsTokenAndVerifiesAsLongTerm()
    {
        AsicContainer c = await AsicArchive.AddAsync(await ExtendedAsync(), Archive(Kit.Now));

        Assert.NotNull(c.Find(AsicArchive.CurrentName));
        Assert.NotNull(c.Find("META-INF/timestamp001.tst"));
        Assert.True(AsicManifest.TryParse(c.Find(AsicArchive.CurrentName)!.Content.Span, out AsicManifest? m, out _));
        Assert.Equal("META-INF/timestamp001.tst", m!.SignatureFile);
        // §A.7 point 1 b: the data, the signature, the manifest and the signature's own time-stamps are all digested.
        string[] names = [.. m.DataObjects.Select(static d => d.Name)];
        Assert.Contains("a.txt", names);
        Assert.Contains("b.txt", names);
        Assert.Contains("META-INF/signature.p7s", names);
        Assert.Contains("META-INF/ASiCManifest.xml", names);
        Assert.DoesNotContain(m.DataObjects, static d => d.Rootfile);

        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), Verify(Kit.Now.AddDays(1)));
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        AsicArchiveTimeStampReport ats = Assert.Single(report.ArchiveTimeStamps);
        Assert.Equal("META-INF/timestamp001.tst", ats.TimeStampFile);
        Assert.True(ats.TimeStamp.IsValid);
        AsicSignatureReport sig = Assert.Single(report.Signatures);
        Assert.Equal("META-INF/signature.p7s", sig.File);
        Assert.Equal(AsicEvidenceKind.CadesSignature, sig.Kind);
        Assert.Single(sig.Validations);
    }

    [Fact]
    public async Task ARenewalAddsAChainLinkedByRootfileAndKeepsEarlierEvidenceUntouched()
    {
        AsicContainer first = await AsicArchive.AddAsync(await ExtendedAsync(), Archive(Kit.Now));
        DateTimeOffset later = Kit.Now.AddDays(30);
        AsicContainer second = await AsicArchive.AddAsync(first, Archive(later));

        // §A.7 point 2 a: the old manifest is renamed, the signature and the first token stay as they were.
        Assert.NotNull(second.Find("META-INF/ASiCArchiveManifest001.xml"));
        Assert.True(first.Find(AsicArchive.CurrentName)!.Content.Span.SequenceEqual(second.Find("META-INF/ASiCArchiveManifest001.xml")!.Content.Span));
        Assert.True(first.Find("META-INF/signature.p7s")!.Content.Span.SequenceEqual(second.Find("META-INF/signature.p7s")!.Content.Span));
        // §A.7 point 2: the token on the last manifest now carries the data to validate it; its signed part is the same.
        Assert.True(SignedData.TryParse(first.Find("META-INF/timestamp001.tst")!.Content, out SignedData? before, null, allowTrailingZeros: true));
        Assert.True(SignedData.TryParse(second.Find("META-INF/timestamp001.tst")!.Content, out SignedData? after, null, allowTrailingZeros: true));
        Assert.True(before!.EncapsulatedContent.Span.SequenceEqual(after!.EncapsulatedContent.Span));
        Assert.True(after.Certificates.Count >= before.Certificates.Count);
        Assert.NotEmpty(after.RevocationElements);
        Assert.NotNull(second.Find("META-INF/timestamp002.tst"));

        Assert.True(AsicManifest.TryParse(second.Find(AsicArchive.CurrentName)!.Content.Span, out AsicManifest? m, out _));
        AsicDataObjectReference root = Assert.Single(m!.DataObjects, static d => d.Rootfile);
        Assert.Equal("META-INF/ASiCArchiveManifest001.xml", root.Name);
        Assert.Contains(m.DataObjects, static d => d.Name == "META-INF/timestamp001.tst");

        AsicReport report = await AsicVerifier.VerifyAsync(second.Write(), Verify(later.AddDays(1), Fresh(later)));
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(2, report.ArchiveTimeStamps.Count);
        Assert.True(report.ArchiveTimeStamps[0].GenerationTime < report.ArchiveTimeStamps[1].GenerationTime);

        // A third link.
        AsicContainer third = await AsicArchive.AddAsync(second, Archive(later.AddDays(30)));
        Assert.NotNull(third.Find("META-INF/ASiCArchiveManifest002.xml"));
        AsicReport r3 = await AsicVerifier.VerifyAsync(third.Write(), Verify(later.AddDays(31), Fresh(later.AddDays(30))));
        Assert.True(r3.Verdict == CadesVerdict.Valid, Why(r3));
        Assert.Equal(3, r3.ArchiveTimeStamps.Count);
    }

    // A CRL the caller supplies that was issued after the token: fresh at the validation time, as it is for an archive time-stamp (EN 319 102-1 §5.6.2.1).
    [Fact]
    public async Task ATimeStampTokenFileIsJudgedWithTheRevocationDataOfTheValidationTime()
    {
        AsicContainer c = await AsicSigner.TimestampSimpleAsync("doc.txt", "body"u8.ToArray(), Kit.Tsa(Kit.Now));
        DateTimeOffset at = Kit.Now.AddDays(30);
        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), Verify(at, Kit.Crls(at)));
        CadesTimeStampReport stamp = Assert.Single(report.Signatures).TimeStamp!;
        Assert.True(Assert.Single(stamp.Checks, static x => x.Rule == "trust").Status == CmsCheckStatus.Passed, Why(report));
    }

    [Fact]
    public async Task ASimpleContainerWithATimeStampTokenTakesAnArchiveChain()
    {
        AsicContainer c = await AsicSigner.TimestampSimpleAsync("doc.txt", "body"u8.ToArray(), Kit.Tsa(Kit.Now));
        AsicContainer lta = await AsicArchive.AddAsync(c, Archive(Kit.Now));
        AsicReport report = await AsicVerifier.VerifyAsync(lta.Write(), Verify(Kit.Now.AddDays(1), stampOnly: true));
        Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
        Assert.Equal(AsicKind.Simple, report.Kind);
        Assert.Single(report.ArchiveTimeStamps);
        Assert.Equal(AsicEvidenceKind.TimeStampToken, Assert.Single(report.Signatures).Kind);
    }

    [Fact]
    public async Task TheArchiveTimeStampKeepsASignatureWhoseCertificateHasExpiredGood()
    {
        // A signer valid for 10 more days: after 100 days it has expired, while the archive time-stamp authority is still in date.
        TestSigner shortLived = Kit.Signer(KeyKind.Rsa2048, "short-lived", Kit.Now.AddDays(-90), TimeSpan.FromDays(100));
        var spec = new CmsSignerSpec { Certificate = shortLived.Certificate, Key = shortLived.Key };
        RevocationData atSigning = AdesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, shortLived.Certificate, Kit.TsaCertificate));
        AsicContainer container = await AsicSigner.SignExtendedAsync([new("a.txt", "alpha"u8.ToArray())], spec,
            new CadesSignOptions { Level = CadesLevel.Timestamped, SigningTime = Kit.Now, Certificates = Kit.Chain, Timestamp = Kit.Tsa(Kit.Now) });
        AsicContainer lta = await AsicArchive.AddAsync(container, new AsicArchiveOptions { Timestamp = Kit.Tsa(Kit.Now), ValidationData = Kit.Validation(Kit.Now, atSigning) });

        DateTimeOffset far = Kit.Now.AddDays(100);
        RevocationData later = AdesKit.Merge(atSigning, Kit.Crls(far), Kit.Ocsp(far, Kit.TsaCertificate));
        AsicReport withProof = await AsicVerifier.VerifyAsync(lta.Write(), Verify(far, later));
        Assert.True(withProof.Verdict == CadesVerdict.Valid, Why(withProof));
        Assert.NotNull(withProof.Signatures[0].Validations[0].SignatureProofOfExistence);

        // The same signature without the archive manifest has no proof of existence later than its signature time-stamp, which also covers it: still valid;
        // what the manifest adds is that the chain is protected after the time-stamp authority's own certificate weakens.
        Assert.True(withProof.Signatures[0].Validations[0].SignatureProofOfExistence <= Kit.Now.AddMinutes(5));
    }

    [Fact]
    public async Task AnyChangeToWhatAManifestDigestsOrToTheManifestItselfFailsClosed()
    {
        AsicContainer lta = await AsicArchive.AddAsync(await ExtendedAsync(), Archive(Kit.Now));
        DateTimeOffset at = Kit.Now.AddDays(1);

        async Task<AsicReport> Check(AsicContainer c) => await AsicVerifier.VerifyAsync(c.Write(), Verify(at));

        // A data file.
        AsicReport data = await Check(lta.With(new AsicEntry("a.txt", "alphA"u8.ToArray())));
        Assert.Equal(CadesVerdict.Invalid, data.Verdict);
        Assert.Contains(data.Findings, static f => f.Issue == AsicIssue.DigestMismatch);

        // The signature file the manifest digests (here a byte appended: still parses, no longer what was stamped).
        byte[] p7s = [.. lta.Find("META-INF/signature.p7s")!.Content.ToArray(), 0];
        AsicReport sig = await Check(lta.With(new AsicEntry("META-INF/signature.p7s", p7s)));
        Assert.Equal(CadesVerdict.Invalid, sig.Verdict);

        // The manifest: the token's imprint no longer matches.
        byte[] manifest = lta.Find(AsicArchive.CurrentName)!.Content.ToArray();
        manifest[^2] ^= 0x01;
        AsicReport man = await Check(lta.With(new AsicEntry(AsicArchive.CurrentName, manifest)));
        Assert.Equal(CadesVerdict.Invalid, man.Verdict);

        // The token.
        AsicReport tok = await Check(lta.With(new AsicEntry("META-INF/timestamp001.tst", lta.Find("META-INF/timestamp001.tst")!.Content[..^3])));
        Assert.Equal(CadesVerdict.Invalid, tok.Verdict);

        // The manifest without its token, and a token whose manifest is gone.
        var withoutToken = new AsicContainer(lta.Entries.Where(static e => e.Name != "META-INF/timestamp001.tst"));
        Assert.Equal(CadesVerdict.Invalid, (await Check(withoutToken)).Verdict);
        // Stripping the whole chain leaves a container with no archive evidence, which reports none.
        var withoutManifest = new AsicContainer(lta.Entries.Where(static e => e.Name != AsicArchive.CurrentName));
        Assert.Empty((await Check(withoutManifest)).ArchiveTimeStamps);
    }

    [Fact]
    public async Task ABrokenChainIsNotRenewedAndAMissingOlderLinkFailsVerification()
    {
        AsicContainer first = await AsicArchive.AddAsync(await ExtendedAsync(), Archive(Kit.Now));
        AsicContainer second = await AsicArchive.AddAsync(first, Archive(Kit.Now.AddDays(30)));

        var missingLink = new AsicContainer(second.Entries.Where(static e => e.Name != "META-INF/ASiCArchiveManifest001.xml"));
        AsicReport report = await AsicVerifier.VerifyAsync(missingLink.Write(), Verify(Kit.Now.AddDays(31), Fresh(Kit.Now.AddDays(30))));
        Assert.NotEqual(CadesVerdict.Valid, report.Verdict);
        Assert.Contains(report.Findings, static f => f.Fatal);

        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicArchive.AddAsync(missingLink, Archive(Kit.Now.AddDays(60))));
    }

    [Fact]
    public async Task AFileAddedAfterTheArchiveStampIsUncoveredNotSilentlyAccepted()
    {
        AsicContainer lta = await AsicArchive.AddAsync(await ExtendedAsync(), Archive(Kit.Now));
        AsicReport report = await AsicVerifier.VerifyAsync(lta.With(new AsicEntry("late.txt", "x"u8.ToArray())).Write(), Verify(Kit.Now.AddDays(1)));
        Assert.Equal(["late.txt"], report.UncoveredDataObjects);
        Assert.NotEqual(CadesVerdict.Valid, report.Verdict);
    }

    [Fact]
    public void AnArchiveManifestOfHostileShapeIsAFindingNotAnException()
    {
        foreach (string xml in new[]
        {
            "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"b\">]><asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\"/>",
            "not xml",
            "<asic:ASiCManifest xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\"><asic:SigReference URI=\"../../etc/passwd\"/></asic:ASiCManifest>",
        })
        {
            var c = new AsicContainer(
            [
                new AsicEntry("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.ExtendedMimeType)),
                new AsicEntry("a.txt", "a"u8.ToArray()),
                new AsicEntry("META-INF/ASiCArchiveManifest.xml", System.Text.Encoding.UTF8.GetBytes(xml)),
                new AsicEntry("META-INF/timestamp.tst", new byte[] { 1, 2, 3 }),
            ]);
            AsicReport r = AsicVerifier.Verify(c.Write(), Verify(Kit.Now));
            Assert.Equal(CadesVerdict.Invalid, r.Verdict);
            Assert.Contains(r.Findings, static f => f.Fatal);
        }
    }

    [Fact]
    public async Task ARootfileLoopOrASecondRootfileIsRefused()
    {
        AsicContainer lta = await AsicArchive.AddAsync(await ExtendedAsync(), Archive(Kit.Now));
        // A manifest that names itself as Rootfile.
        byte[] self = AsicManifest.Build("META-INF/timestamp001.tst", null, [new AsicEntry("a.txt", "alpha"u8.ToArray()), new AsicEntry(AsicArchive.CurrentName, lta.Find(AsicArchive.CurrentName)!.Content)], AsicArchive.CurrentName);
        AsicReport r = await AsicVerifier.VerifyAsync(lta.With(new AsicEntry(AsicArchive.CurrentName, self)).Write(), Verify(Kit.Now.AddDays(1)));
        Assert.Equal(CadesVerdict.Invalid, r.Verdict);
    }
}
