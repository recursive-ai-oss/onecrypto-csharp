using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

/// <summary>What counts as a signed file of a container (EN 319 162-1 §4.3, §4.4): a signature signs files, a time-stamp only proves that they existed.</summary>
public class AsicCoverageTests
{
    private static readonly AdesKit s_cades = AdesKit.Shared;
    private static readonly XadesKit s_kit = XadesKit.Shared;
    private static readonly byte[] s_a = "first data object"u8.ToArray();
    private static readonly byte[] s_b = "second data object"u8.ToArray();

    public enum Format
    {
        Cades,
        Xades,
    }

    private static XadesSignOptions Sign(TestIdentity id) => new() { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain };

    private static CadesSignOptions Cades() => new() { SigningTime = s_cades.Now, Certificates = s_cades.Chain };

    private static XadesAugmentOptions Augment() => new()
    {
        Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)),
        ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)), ReferenceTime = s_kit.Now.AddHours(2) },
    };

    private static AsicVerifyOptions Verify(bool uncovered = false, bool stampOnly = false, AsicXadesReader? reader = null) => new()
    {
        TrustAnchors = [s_kit.Anchor, s_cades.Anchor],
        Intermediates = [.. s_kit.Chain, .. s_cades.Chain],
        Revocation = AdesKit.Merge(s_kit.Crls(s_cades.Now.AddMinutes(10)), CadesRoundTripTests.Revocation()),
        ReferenceTime = s_cades.Now.AddDays(1),
        AllowUncoveredDataObjects = uncovered,
        AllowTimeStampOnly = stampOnly,
        XadesReader = reader,
    };

    private static string Why(AsicReport r) => r.Verdict + " | " + string.Join(" | ", r.Findings.Select(static f => f.Issue + ":" + f.Message)) + " || "
        + string.Join(" | ", r.Signatures.Select(static s => s.File + ":" + s.Verdict + " " + string.Join(";", s.Findings.Select(static f => f.Message))
            + string.Join(";", s.Validations.Select(static v => v + " " + v.Reason)) + (s.Cades is { } c ? Describe.Why(c) : string.Empty)));

    private static async Task<AsicReport> Check(AsicContainer c, CadesVerdict expected, bool uncovered = false, bool stampOnly = false)
    {
        AsicReport report = await AsicVerifier.VerifyAsync(c.Write(), Verify(uncovered, stampOnly));
        Assert.True(report.Verdict == expected, Why(report));
        return report;
    }

    // Neither the report nor the process, on the views of the container, passes the signature for it.
    private static async Task NotPassed(AsicContainer c, AsicReport report, AsicEvidenceKind kind)
    {
        AsicSignatureReport s = Assert.Single(report.Signatures, x => x.Kind == kind);
        Assert.NotEqual(CadesVerdict.Valid, s.Verdict);
        Assert.Contains(s.Findings, static f => f.Issue == AsicIssue.NoSignatureFile);
        Assert.Empty(s.CoveredDataObjects);
        ValidationPolicy policy = new()
        {
            Name = "test", TrustSource = new StaticTrustSource("test", [s_kit.Anchor, s_cades.Anchor]), ExtraCertificates = [.. s_kit.Chain, .. s_cades.Chain],
            ExtraRevocation = Verify().Revocation,
        };
        IEnumerable<SignatureValidationInput> views = (await AsicVerifier.ToValidationInputsAsync(c)).Where(static i => i.Format != SignatureFormat.Other);
        Assert.All(views, v => Assert.False(SignatureValidator.Validate(v, policy, s_cades.Now.AddDays(1)).IsValid));
        Assert.All(s.Validations, static v => Assert.False(v.IsValid));
    }

    private static async Task<AsicContainer> Signed(Format format, TestIdentity id, bool extended = true)
    {
        if (format == Format.Xades)
        {
            return await AsicXadesMaker.MakeAsync(extended, [("a.txt", s_a)], id.Key, Sign(id), XadesLevel.LongTermArchive, Augment());
        }

        return extended
            ? await AsicSigner.SignExtendedAsync([new("a.txt", s_a)], CadesRoundTripTests.Spec(KeyKind.P256), Cades())
            : await AsicSigner.SignSimpleAsync("a.txt", s_a, CadesRoundTripTests.Spec(KeyKind.P256), Cades());
    }

    // A XAdES signature over its own content only, in the root element an ASiC signatures file has.
    private static async Task<byte[]> OwnContent(TestIdentity id)
    {
        byte[] bare = await XadesAugmenter.AugmentAsync(XadesSigner.Sign(XadesSignRequest.Enveloping(s_b, "text/plain"), Sign(id), id.Key), XadesLevel.LongTermArchive, Augment());
        string xml = System.Text.Encoding.UTF8.GetString(bare);
        return System.Text.Encoding.UTF8.GetBytes("<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">" + xml[xml.IndexOf("<ds:Signature", StringComparison.Ordinal)..] + "</asic:XAdESSignatures>");
    }

    // A signature that is sound but signs none of the data files of an otherwise well-formed container.
    private static async Task<AsicContainer> SignsNoFile(Format format, TestIdentity id)
    {
        AsicContainer good = await Signed(format, id);
        if (format == Format.Xades)
        {
            return good.With(new AsicEntry("META-INF/signatures.xml", await OwnContent(id)));
        }

        byte[] manifest = AsicManifest.Build("META-INF/signature.p7s", "application/x-pkcs7-signature", [good.Find("mimetype")!]);
        SignedData p7s = await CadesSigner.SignAsync(manifest, CadesRoundTripTests.Spec(KeyKind.P256), Cades().AsDetached());
        return good.With(new AsicEntry("META-INF/ASiCManifest.xml", manifest)).With(new AsicEntry("META-INF/signature.p7s", p7s.Encoded.ToArray()));
    }

    private static AsicEvidenceKind Kind(Format format) => format == Format.Xades ? AsicEvidenceKind.XadesSignatures : AsicEvidenceKind.CadesSignature;

    private static Task<AsicContainer> Stamp(AsicContainer c, params string[]? files) => AsicSigner.TimestampExtendedAsync(c, files is { Length: > 0 } ? files : null, s_cades.Tsa(s_cades.Now)).AsTask();

    [Theory]
    [InlineData(Format.Cades)]
    [InlineData(Format.Xades)]
    public async Task ATimeStampBesideASignatureDoesNotMakeItSignTheFiles(Format format)
    {
        using TestIdentity id = s_kit.Signer();
        await Check(await Stamp(await Signed(format, id), "a.txt"), CadesVerdict.Valid);

        AsicContainer bad = await Stamp(await SignsNoFile(format, id), "a.txt");
        foreach (bool lax in new[] { false, true })
        {
            AsicReport report = await Check(bad, CadesVerdict.Invalid, lax, lax);
            Assert.Equal(["a.txt"], report.UncoveredDataObjects);
            await NotPassed(bad, report, Kind(format));
        }
    }

    [Theory]
    [InlineData(Format.Cades)]
    [InlineData(Format.Xades)]
    public async Task ASignatureInAContainerWithoutADataFileIsNotValid(Format format)
    {
        using TestIdentity id = s_kit.Signer();
        await Check(await Signed(format, id), CadesVerdict.Valid);

        AsicContainer signsNone = await SignsNoFile(format, id);
        AsicContainer bad = new(signsNone.Entries.Where(static e => e.Name != "a.txt"));
        AsicReport report = await Check(bad, CadesVerdict.Invalid, true, true);
        await NotPassed(bad, report, Kind(format));
    }

    [Theory]
    [InlineData(Format.Cades)]
    [InlineData(Format.Xades)]
    public async Task AFileThatIsOnlyTimeStampedBesideSignaturesIsUncovered(Format format)
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer more = (await Signed(format, id)).With(new AsicEntry("b.txt", s_b));
        AsicContainer stamped = await Stamp(more, "b.txt");
        Assert.Equal(["b.txt"], (await Check(stamped, CadesVerdict.Indeterminate)).UncoveredDataObjects);
        await Check(stamped, CadesVerdict.Valid, uncovered: true);

        // Signed later, it is covered.
        AsicContainer both = await AsicSigner.AddSignatureAsync(more, ["b.txt"], CadesRoundTripTests.Spec(KeyKind.P256), Cades());
        Assert.Empty((await Check(both, CadesVerdict.Valid)).UncoveredDataObjects);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TimeStampsAloneAreAcceptedOnlyOnRequest(bool extended)
    {
        AsicContainer c = extended
            ? await Stamp(new AsicContainer([new("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.ExtendedMimeType)), new("a.txt", s_a)]))
            : await AsicSigner.TimestampSimpleAsync("a.txt", s_a, s_cades.Tsa(s_cades.Now));
        foreach (bool uncovered in new[] { false, true })
        {
            AsicReport report = await Check(c, CadesVerdict.Indeterminate, uncovered);
            Assert.Contains(report.Findings, static f => f.Issue == AsicIssue.NoSignatureFile && !f.Fatal);
            // Nobody has signed the file, so it is listed.
            Assert.Equal(["a.txt"], report.UncoveredDataObjects);
        }

        Assert.Empty((await Check(c, CadesVerdict.Valid, stampOnly: true)).UncoveredDataObjects);
    }

    [Fact]
    public async Task AcceptedTimeStampsLeaveOnlyTheFilesTheyDoNotCoverListed()
    {
        AsicContainer c = await Stamp(new AsicContainer([new("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.ExtendedMimeType)), new("a.txt", s_a), new("b.txt", s_b)]), "a.txt");
        Assert.Equal(["a.txt", "b.txt"], (await Check(c, CadesVerdict.Indeterminate)).UncoveredDataObjects);
        Assert.Equal(["b.txt"], (await Check(c, CadesVerdict.Indeterminate, stampOnly: true)).UncoveredDataObjects);

        // A time-stamp that is not found valid (here its authority is not trusted) covers nothing.
        AsicReport untrusted = await AsicVerifier.VerifyAsync(c.Write(), new AsicVerifyOptions { ReferenceTime = s_cades.Now.AddDays(1), AllowTimeStampOnly = true });
        Assert.NotEqual(CadesVerdict.Valid, untrusted.Verdict);
        Assert.Equal(["a.txt", "b.txt"], untrusted.UncoveredDataObjects);
    }

    [Fact]
    public async Task ASignatureFileNoManifestNamesSignsNothing()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await Signed(Format.Cades, id);
        AsicEntry spare = new("META-INF/signature009.p7s", good.Find("META-INF/signature.p7s")!.Content);
        await Check(good.With(spare), CadesVerdict.Valid);

        AsicContainer stamped = await Stamp(new AsicContainer(good.Entries.Where(static e => !e.IsMetadata)));
        AsicReport report = await Check(stamped.With(spare), CadesVerdict.Indeterminate, stampOnly: true);
        Assert.Equal(["a.txt"], report.UncoveredDataObjects);
        Assert.DoesNotContain(report.Findings, static f => f.Issue == AsicIssue.NoSignatureFile);
        await Check(stamped.With(spare), CadesVerdict.Indeterminate, uncovered: true, stampOnly: true);
    }

    [Theory]
    [InlineData(Format.Cades)]
    [InlineData(Format.Xades)]
    public async Task ASimpleContainerNeedsASignatureOverItsDataFile(Format format)
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await Signed(format, id, extended: false);
        await Check(good, CadesVerdict.Valid);

        AsicContainer bad = format == Format.Xades
            ? good.With(new AsicEntry("META-INF/signatures.xml", await OwnContent(id)))
            : good.With(new AsicEntry("META-INF/signature.p7s", (await CadesSigner.SignAsync(s_b, CadesRoundTripTests.Spec(KeyKind.P256), Cades())).Encoded.ToArray()));
        AsicReport report = await Check(bad, CadesVerdict.Invalid, uncovered: true);
        Assert.Equal(AsicKind.Simple, report.Kind);
        await NotPassed(bad, report, Kind(format));
    }

    [Fact]
    public async Task AttachedContentThatIsTheDataFileCoversIt()
    {
        using TestIdentity id = s_kit.Signer();
        SignedData attached = await CadesSigner.SignAsync(s_a, CadesRoundTripTests.Spec(KeyKind.P256), Cades());
        AsicContainer c = (await Signed(Format.Cades, id, extended: false)).With(new AsicEntry("META-INF/signature.p7s", attached.Encoded.ToArray()));
        Assert.Equal(["a.txt"], Assert.Single((await Check(c, CadesVerdict.Valid)).Signatures).CoveredDataObjects);
    }

    [Fact]
    public async Task EachSignatureOfAXadesFileHasToCoverAFile()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await Signed(Format.Xades, id);
        string own = System.Text.Encoding.UTF8.GetString(await OwnContent(id));
        own = own[own.IndexOf("<ds:Signature", StringComparison.Ordinal)..own.LastIndexOf("</", StringComparison.Ordinal)];
        string xml = System.Text.Encoding.UTF8.GetString(good.Find("META-INF/signatures.xml")!.Content.Span);
        int end = xml.LastIndexOf("</", StringComparison.Ordinal);
        AsicContainer bad = good.With(new AsicEntry("META-INF/signatures.xml", System.Text.Encoding.UTF8.GetBytes(xml[..end] + own + xml[end..])));
        AsicReport report = await Check(bad, CadesVerdict.Invalid);
        Assert.Empty(report.UncoveredDataObjects);
        Assert.Single(Assert.Single(report.Signatures).Findings, static f => f.Issue == AsicIssue.NoSignatureFile);
    }

    private static AsicContainer Countersigned(AsicContainer c, TestIdentity id)
    {
        XmlTree tree = XmlTree.Parse(c.Find("META-INF/signatures.xml")!.Content);
        string value = XmlSignature.FindAll(tree)[0].SignatureValueElement.GetAttribute("Id")!;
        XmlSignRequest request = new()
        {
            Document = tree,
            References = [new XmlReferenceSpec { Uri = "#" + value, Type = "http://uri.etsi.org/01903#CountersignedSignature" }],
            KeyInfoCertificates = [id.Certificate, .. s_kit.Chain],
        };
        return c.With(new AsicEntry("META-INF/signatures.xml", XmlSigner.Sign(request, id.Key, null, s_kit.Now)));
    }

    [Fact]
    public async Task ACountersignatureGoesWithTheSignatureItCountersigns()
    {
        using TestIdentity id = s_kit.Signer();

        // An RSA countersigner: it carries no signing-certificate property, which an ECDSA value would need to be read.
        using TestIdentity counter = s_kit.Signer("rsa", "Countersigner");
        AsicContainer good = Countersigned(await Signed(Format.Xades, id), counter);
        AsicReport report = await AsicVerifier.VerifyAsync(good.Write(), Verify());
        AsicSignatureReport s = Assert.Single(report.Signatures);
        Assert.Equal(2, s.Validations.Count);
        Assert.True(report.Verdict != CadesVerdict.Invalid, Why(report));
        Assert.False(Assert.Single(s.Findings, static f => f.Issue == AsicIssue.NoSignatureFile).Fatal);
        Assert.DoesNotContain(s.Validations, static v => v.SubIndication == ValidationSubIndication.SignedDataNotFound);

        AsicContainer bad = Countersigned(await SignsNoFile(Format.Xades, id), counter);
        AsicReport refused = await Check(bad, CadesVerdict.Invalid);
        Assert.Equal(2, Assert.Single(refused.Signatures).Findings.Count(static f => f.Issue == AsicIssue.NoSignatureFile && f.Fatal));
        await NotPassed(bad, refused, AsicEvidenceKind.XadesSignatures);
    }

    [Fact]
    public async Task FilesReachedOnlyThroughASignedManifestLeaveTheCoverageOpen()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer good = await Signed(Format.Xades, id);
        const string Ds = "http://www.w3.org/2000/09/xmldsig#";
        string manifest = "<ds:Manifest xmlns:ds=\"" + Ds + "\" Id=\"parts\"><ds:Reference URI=\"a.txt\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>"
            + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(s_a)) + "</ds:DigestValue></ds:Reference></ds:Manifest>";
        byte[] xml = await XadesAugmenter.AugmentAsync(XadesSigner.Sign(XadesSignRequest.EnvelopingXml(manifest), Sign(id), id.Key), XadesLevel.LongTermArchive, Augment());
        AsicContainer c = good.With(new AsicEntry("META-INF/signatures.xml", xml));
        foreach (bool lax in new[] { false, true })
        {
            AsicReport report = await Check(c, CadesVerdict.Indeterminate, lax, lax);
            await NotPassed(c, report, AsicEvidenceKind.XadesSignatures);
            Assert.Equal(ValidationSubIndication.SignedDataNotFound, Assert.Single(Assert.Single(report.Signatures).Validations).SubIndication);
        }
    }

    [Fact]
    public async Task AnotherXadesReaderDoesNotSayWhatItsSignaturesCover()
    {
        using TestIdentity id = s_kit.Signer();
        AsicContainer c = await Signed(Format.Xades, id);
        AsicReport same = await AsicVerifier.VerifyAsync(c.Write(), Verify(reader: AsicXades.ReadAsync));
        Assert.True(same.Verdict == CadesVerdict.Valid, Why(same));

        AsicReport other = await AsicVerifier.VerifyAsync(c.Write(), Verify(uncovered: true, reader: static (container, file, ct) => AsicXades.ReadAsync(container, file, ct)));
        Assert.True(other.Verdict == CadesVerdict.Indeterminate, Why(other));
        Assert.False(Assert.Single(Assert.Single(other.Signatures).Findings).Fatal);
        Assert.All(Assert.Single(other.Signatures).Validations, static v => Assert.False(v.IsValid));
    }
}
