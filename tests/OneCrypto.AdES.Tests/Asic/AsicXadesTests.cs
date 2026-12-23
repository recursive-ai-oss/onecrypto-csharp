using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.AdES.Xades;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

public class AsicXadesTests
{
    private static readonly XadesKit s_kit = XadesKit.Shared;
    private static readonly byte[] s_a = "first data object"u8.ToArray();
    private static readonly byte[] s_b = "second data object"u8.ToArray();

    private static XadesSignOptions Sign(TestIdentity id) => new() { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain };

    private static XadesAugmentOptions Augment() => new()
    {
        Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)),
        ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)), ReferenceTime = s_kit.Now.AddHours(2) },
    };

    private static AsicVerifyOptions Verify() => new()
    {
        TrustAnchors = [s_kit.Anchor],
        Intermediates = s_kit.Chain,
        Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)),
        ReferenceTime = s_kit.Now.AddHours(2),
    };

    private static string Why(AsicReport r) => string.Join(" | ", r.Findings.Select(static f => f.Issue + ":" + f.Message)) + " || "
        + string.Join(" | ", r.Signatures.SelectMany(static s => s.Validations.Select(static v => v + " " + v.Reason)));

    [Theory]
    [InlineData(false, XadesLevel.Basic)]
    [InlineData(false, XadesLevel.LongTermArchive)]
    [InlineData(true, XadesLevel.Timestamped)]
    [InlineData(true, XadesLevel.LongTermArchive)]
    public async Task OurAsicContainersWithXadesSignaturesValidateThroughTheProcess(bool extended, XadesLevel level)
    {
        using TestIdentity id = s_kit.Signer();
        (string, byte[])[] files = extended ? [("a.txt", s_a), ("dir/b b.txt", s_b)] : [("a.txt", s_a)];
        AsicContainer c = await AsicXadesMaker.MakeAsync(extended, files, id.Key, Sign(id), level, Augment());
        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), Verify());
        Assert.Equal(extended ? AsicKind.Extended : AsicKind.Simple, report.Kind);
        AsicSignatureReport sigs = Assert.Single(report.Signatures);
        // One signature covers every data file.
        Assert.Single(sigs.Inputs);
        Assert.Equal(files.Length, sigs.CoveredDataObjects.Count);
        Assert.Empty(report.UncoveredDataObjects);
        // Without revocation proof for a signature that has no validation data the process says Indeterminate; with it, and a time-stamp, it passes.
        if (level == XadesLevel.LongTermArchive)
        {
            Assert.True(report.Verdict == CadesVerdict.Valid, Why(report));
            Assert.All(sigs.Validations, static v => Assert.True(v.IsValid, v + " " + v.Reason));
        }
        else
        {
            Assert.NotEqual(CadesVerdict.Invalid, report.Verdict);
        }
    }

    [Fact]
    public async Task ATamperedDataObjectOrAMissingOneFailsClosed()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await AsicXadesMaker.MakeAsync(true, [("a.txt", s_a), ("b.txt", s_b)], id.Key, Sign(id), XadesLevel.LongTermArchive, Augment());
        Assert.Equal(CadesVerdict.Valid, (await AsicVerifier.VerifyAsync(good.Write(), Verify())).Verdict);

        AsicReport tampered = await AsicVerifier.VerifyAsync(good.With(new AsicEntry("b.txt", "second data objecT"u8.ToArray())).Write(), Verify());
        Assert.Equal(CadesVerdict.Invalid, tampered.Verdict);

        AsicContainer missing = new(good.Entries.Where(static e => e.Name != "b.txt"));
        Assert.Equal(CadesVerdict.Indeterminate, (await AsicVerifier.VerifyAsync(missing.Write(), Verify())).Verdict);

        // A data object no signature covers is reported, and the verdict is not Valid.
        AsicContainer extra = good.With(new AsicEntry("c.txt", "unsigned"u8.ToArray()));
        AsicReport uncovered = await AsicVerifier.VerifyAsync(extra.Write(), Verify());
        Assert.Contains("c.txt", uncovered.UncoveredDataObjects);
        Assert.NotEqual(CadesVerdict.Valid, uncovered.Verdict);
    }

    [Theory]
    [InlineData(XadesLevel.Basic)]
    [InlineData(XadesLevel.LongTermArchive)]
    public async Task ASignedEmptyFileIsNotTheSameAsAFileThatIsNotThere(XadesLevel level)
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await AsicXadesMaker.MakeAsync(true, [("a.txt", s_a), ("empty.txt", [])], id.Key, Sign(id), level, Augment());
        CadesVerdict present = (await AsicVerifier.VerifyAsync(good.Write(), Verify())).Verdict;

        AsicContainer missing = new(good.Entries.Where(static e => e.Name != "empty.txt"));
        AsicReport report = await AsicVerifier.VerifyAsync(missing.Write(), Verify());
        Assert.Equal(CadesVerdict.Indeterminate, report.Verdict);
        var reference = Assert.Single(Assert.Single(Assert.Single(report.Signatures).Inputs).References, static r => r.UnresolvedReason is not null);
        Assert.True(reference.ComputedDigest.IsEmpty);
        Assert.Contains("empty.txt", reference.UnresolvedReason, StringComparison.Ordinal);

        if (level == XadesLevel.LongTermArchive)
        {
            Assert.Equal(CadesVerdict.Valid, present);
        }
        else
        {
            // The archive time-stamp takes in the data files, so it cannot be made without one.
            AsicContainer raised = await AsicXadesSigner.AugmentAsync(good, XadesLevel.LongTermArchive, Augment());
            Assert.Equal(CadesVerdict.Valid, (await AsicVerifier.VerifyAsync(raised.Write(), Verify())).Verdict);
            await Assert.ThrowsAsync<ArgumentException>(async () => await AsicXadesSigner.AugmentAsync(missing, XadesLevel.LongTermArchive, Augment()));
        }
    }

    [Fact]
    public async Task AHostileSignaturesFileIsAFindingNotAnException()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await AsicXadesMaker.MakeAsync(false, [("a.txt", s_a)], id.Key, Sign(id), XadesLevel.Basic, null);
        byte[] dtd = "<!DOCTYPE x [<!ENTITY e 'boom'>]><asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">&e;</asic:XAdESSignatures>"u8.ToArray();
        AsicReport r = await AsicVerifier.VerifyAsync(good.With(new AsicEntry("META-INF/signatures.xml", dtd)).Write(), Verify());
        Assert.Equal(CadesVerdict.Invalid, r.Verdict);
    }

    [Fact]
    public async Task AnExtendedContainerWithXadesNeedsTheOpenDocumentManifest()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await AsicXadesMaker.MakeAsync(true, [("a.txt", s_a), ("b.txt", s_b)], id.Key, Sign(id), XadesLevel.Basic, null);
        AsicContainer without = new(good.Entries.Where(static e => e.Name != "META-INF/manifest.xml"));
        AsicReport r = await AsicVerifier.VerifyAsync(without.Write(), Verify());
        Assert.Contains(r.Signatures.SelectMany(static s => s.Findings), static f => f.Issue == AsicIssue.ManifestXmlMissing);
        Assert.Equal(CadesVerdict.Invalid, r.Verdict);
    }

    [Fact]
    public async Task ABasicContainerIsRaisedInPlaceToLongTermArchiveAndASecondSignatureFileIsAdded()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer basic = await AsicXadesSigner.SignExtendedAsync([new("a.txt", s_a), new("b.txt", s_b)], Sign(id), id.Key);

        AsicContainer lta = await AsicXadesSigner.AugmentAsync(basic, XadesLevel.LongTermArchive, Augment());
        Assert.Equal(basic.Find("a.txt")!.Content.ToArray(), lta.Find("a.txt")!.Content.ToArray());
        AsicReport raised = await AsicVerifier.VerifyAsync(lta.Write(), Verify());
        Assert.True(raised.Verdict == CadesVerdict.Valid, Why(raised));
        Assert.All(Assert.Single(raised.Signatures).Inputs, static i => Assert.Equal(SignatureFormat.XAdES, i.Format));

        AsicContainer two = await AsicXadesSigner.AddSignatureAsync(lta, ["b.txt"], Sign(id), id.Key, XadesLevel.LongTermArchive, Augment());
        Assert.NotNull(two.Find("META-INF/signatures001.xml"));
        AsicReport both = await AsicVerifier.VerifyAsync(two.Write(), Verify());
        Assert.True(both.Verdict == CadesVerdict.Valid, Why(both));
        Assert.Equal(2, both.Signatures.Count);
        Assert.All(both.Signatures.SelectMany(static s => s.Validations), static v => Assert.Equal(SignatureLevel.BaselineLTA, v.Level));
    }

    [Fact]
    public async Task TheWriterRefusesWhatTheReaderWouldRefuse()
    {
        using TestIdentity id = s_kit.Signer();
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicXadesSigner.SignSimpleAsync("dir/a.txt", s_a, Sign(id), id.Key));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicXadesSigner.SignExtendedAsync([new("META-INF/x", s_a)], Sign(id), id.Key));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicXadesSigner.SignExtendedAsync([new("../x", s_a)], Sign(id), id.Key));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicXadesSigner.SignSimpleAsync("a.txt", s_a, Sign(id), id.Key, XadesLevel.LongTerm));
    }
}
