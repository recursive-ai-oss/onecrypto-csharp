using System.Text;
using System.Text.RegularExpressions;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>
/// The anchored differential: the same signatures judged by the EU DSS release libraries (our test root given as the trust anchor) and by our EN 319 102-1 process,
/// compared signature by signature on the indication. Our own and DSS-made signatures of every format and level, ASiC with both signature kinds, a tampered
/// copy and a revoked signer of each. A line per case goes to <c>differential.tsv</c> in the working directory and, with <c>ONECRYPTO_DSS_REPORT</c> set, to that file.
/// </summary>
public sealed partial class DssInteropTests
{
    private static readonly Regex IndicationPattern = new(@"indication=(\w+)", RegexOptions.CultureInvariant);

    private static string Map(ValidationIndication i) => i switch
    {
        ValidationIndication.TotalPassed => "TOTAL_PASSED",
        ValidationIndication.TotalFailed => "TOTAL_FAILED",
        _ => "INDETERMINATE",
    };

    /// <summary>What a validator that fetches online would find at validation time: the live CRLs of the throwaway PKI.</summary>
    private RevocationData Live() => _kit.Crls(DateTimeOffset.UtcNow.AddMinutes(-5), _revoked);

    private ValidationPolicy OurPolicy() => new()
    {
        TrustSource = StaticTrustSource.FromCertificates("differential", [_kit.Root.Certificate]),
        ExtraCertificates = _kit.Chain,
        ExtraRevocation = Live(),
    };

    private static DateTimeOffset At() => DateTimeOffset.UtcNow.AddMinutes(1);

    private void Same(string name, string dssFile, IReadOnlyList<SignatureValidationResult> ours, params string[] dssExtra)
    {
        var args = new List<string> { "validate", "--in", dssFile, "--anchor", "root.cer" };
        args.AddRange(dssExtra);
        (int code, string output) = Dss([.. args]);
        Assert.True(code == 0, output);
        string[] theirs = [.. IndicationPattern.Matches(output).Select(static m => m.Groups[1].Value)];
        string[] mine = [.. ours.Select(static o => Map(o.Indication))];
        bool same = mine.SequenceEqual(theirs);
        string line = $"{(same ? "same" : "DIFF")}\t{name}\tours={string.Join(',', mine)} [{string.Join(',', ours.Select(static o => o.SubIndication))}]\tdss={string.Join(',', theirs)}";
        File.AppendAllText(P("differential.tsv"), line + "\n");
        if (Environment.GetEnvironmentVariable("ONECRYPTO_DSS_REPORT") is { Length: > 0 } report)
        {
            File.AppendAllText(report, line + "\n");
        }

        Assert.True(same, line + "\n" + string.Join('\n', ours.Select(static o => o + ": " + o.Reason)) + "\n" + output);
    }

    private static byte[] Flip(byte[] container, byte[] needle)
    {
        byte[] copy = [.. container];
        int at = copy.AsSpan().IndexOf(needle);
        Assert.True(at >= 0, "the signed content was not found in the bytes");
        copy[at + needle.Length / 2] ^= 0x01;
        return copy;
    }

    private CadesSignOptions CadesFor(CadesLevel level, bool revoked)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        RevocationData data = revoked ? Live() : AdesKit.Merge(Live(), _kit.Ocsp(now, _cert, _kit.TsaCertificate));
        return new CadesSignOptions
        {
            Level = level,
            SigningTime = now,
            Certificates = _kit.Chain,
            Timestamp = level >= CadesLevel.Timestamped ? _kit.Tsa(now) : null,
            ValidationData = level >= CadesLevel.LongTerm ? _kit.Validation(now, data) : null,
        };
    }

    private CadesVerifyOptions CadesOurs(byte[]? detached = null) => new()
    {
        TrustAnchors = [_kit.Anchor],
        Intermediates = _kit.Chain,
        Revocation = Live(),
        ReferenceTime = At(),
        DetachedContent = detached ?? default,
    };

    private static IReadOnlyList<SignatureValidationResult> Results(CadesReport r) => [.. r.Signers.Select(static s => s.Validation)];

    private static IReadOnlyList<SignatureValidationResult> Results(AsicReport r) =>
        [.. r.Signatures.SelectMany(static s => s.Validations.Count > 0 ? s.Validations : s.Cades is { } c ? c.Signers.Select(static x => x.Validation) : s.Validations)];

    private AsicVerifyOptions AsicOurs() => new()
    {
        TrustAnchors = [_kit.Anchor], Intermediates = _kit.Chain, Revocation = Live(), ReferenceTime = At(),
    };

    // ---- CAdES --------------------------------------------------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(Levels))]
    public async Task CadesOursAgree(CadesLevel level)
    {
        Needs();
        SignedData cms = await CadesSigner.SignAsync(Content, new CmsSignerSpec { Certificate = _cert, Key = _key }, CadesFor(level, false));
        string file = "diff-cades-ours-" + Letter(level) + ".p7m";
        File.WriteAllBytes(P(file), cms.Encoded.ToArray());
        Same("CAdES-" + Letter(level) + " ours", file, Results(CadesVerifier.Verify(cms.Encoded, CadesOurs())));
    }

    [Theory]
    [MemberData(nameof(Levels))]
    public void CadesDssMadeAgree(CadesLevel level)
    {
        Needs();
        string file = "dss-diff-" + Letter(level) + ".p7m";
        (int code, string output) = Dss("sign", "--in", "doc.txt", "--out", file, "--p12", "signer.p12", "--pass", "dss", "--level", Letter(level), "--anchor", "root.cer", "--tsa", _url + "/tsa");
        Assert.True(code == 0, output);
        Same("CAdES-" + Letter(level) + " DSS-made", file, Results(CadesVerifier.Verify(File.ReadAllBytes(P(file)), CadesOurs())));
    }

    [Fact]
    public async Task CadesTamperedAgree()
    {
        Needs();
        SignedData cms = await CadesSigner.SignAsync(Content, new CmsSignerSpec { Certificate = _cert, Key = _key }, CadesFor(CadesLevel.LongTermArchive, false));
        byte[] bad = Flip(cms.Encoded.ToArray(), Content);
        File.WriteAllBytes(P("diff-cades-tampered.p7m"), bad);
        Same("CAdES-LTA tampered content", "diff-cades-tampered.p7m", Results(CadesVerifier.Verify(bad, CadesOurs())));
    }

    [Theory]
    [InlineData(CadesLevel.Timestamped)]
    [InlineData(CadesLevel.LongTerm)]
    public async Task CadesRevokedSignerAgree(CadesLevel level)
    {
        Needs();
        SignedData cms = await CadesSigner.SignAsync(Content, new CmsSignerSpec { Certificate = _revoked, Key = _key }, CadesFor(level, true));
        string file = "diff-cades-revoked-" + Letter(level) + ".p7m";
        File.WriteAllBytes(P(file), cms.Encoded.ToArray());
        Same("CAdES-" + Letter(level) + " revoked signer", file, Results(CadesVerifier.Verify(cms.Encoded, CadesOurs())));
    }

    // ---- XAdES --------------------------------------------------------------------------------------------------------------

    private static readonly byte[] Xml = Encoding.UTF8.GetBytes("<invoice xmlns=\"urn:example:invoice\"><total currency=\"EUR\">100.00</total></invoice>");

    private XadesSignOptions XadesSignFor(Certificate signer) => new() { SigningTime = DateTimeOffset.UtcNow, SignerCertificate = signer, Chain = _kit.Chain };

    private XadesAugmentOptions XadesAugmentFor(bool revoked)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new XadesAugmentOptions
        {
            Timestamp = (request, _) => ValueTask.FromResult(_kit.Authority.Handle(request.Encoded, DateTimeOffset.UtcNow).Encoded.ToArray()),
            ValidationData = new XadesValidationData
            {
                TrustAnchors = [_kit.Anchor],
                Intermediates = _kit.Chain,
                Revocation = revoked ? Live() : AdesKit.Merge(Live(), _kit.Ocsp(now, _cert, _kit.TsaCertificate)),
                ReferenceTime = now.AddMinutes(1),
            },
        };
    }

    private async Task<byte[]> XadesOursAsync(XadesLevel level, Certificate signer, bool revoked)
    {
        byte[] doc = XadesSigner.Sign(XadesSignRequest.Enveloped(RecursiveAI.OneCrypto.Wire.Xml.XmlTree.Parse(Xml)), XadesSignFor(signer), _key);
        XadesAugmentOptions aug = XadesAugmentFor(revoked);
        foreach (XadesLevel step in new[] { XadesLevel.Timestamped, XadesLevel.LongTerm, XadesLevel.LongTermArchive })
        {
            if (step <= level)
            {
                doc = await XadesAugmenter.AugmentAsync(doc, step, aug);
            }
        }

        return doc;
    }

    private IReadOnlyList<SignatureValidationResult> XadesResults(byte[] xml, DateTimeOffset? at = null) => XadesValidator.ValidateAll(xml, OurPolicy(), at ?? At());

    private static string XLetter(XadesLevel l) => l switch { XadesLevel.Basic => "B", XadesLevel.Timestamped => "T", XadesLevel.LongTerm => "LT", _ => "LTA" };

    public static TheoryData<XadesLevel> XadesLevels() => new() { XadesLevel.Basic, XadesLevel.Timestamped, XadesLevel.LongTerm, XadesLevel.LongTermArchive };

    [Theory]
    [MemberData(nameof(XadesLevels))]
    public async Task XadesOursAgree(XadesLevel level)
    {
        Needs();
        byte[] doc = await XadesOursAsync(level, _cert, false);
        string file = "diff-xades-ours-" + XLetter(level) + ".xml";
        File.WriteAllBytes(P(file), doc);
        Same("XAdES-" + XLetter(level) + " ours", file, XadesResults(doc));
    }

    [Theory]
    [MemberData(nameof(XadesLevels))]
    public void XadesDssMadeAgree(XadesLevel level)
    {
        Needs();
        File.WriteAllBytes(P("doc.xml"), Xml);
        string file = "dss-diff-xades-" + XLetter(level) + ".xml";
        (int code, string output) = Dss("sign", "--xades", "--in", "doc.xml", "--out", file, "--p12", "signer.p12", "--pass", "dss", "--level", XLetter(level), "--anchor", "root.cer", "--tsa", _url + "/tsa");
        Assert.True(code == 0, output);
        Same("XAdES-" + XLetter(level) + " DSS-made", file, XadesResults(File.ReadAllBytes(P(file))));
    }

    [Fact]
    public async Task XadesTamperedAgree()
    {
        Needs();
        byte[] doc = await XadesOursAsync(XadesLevel.LongTermArchive, _cert, false);
        byte[] bad = Flip(doc, "100.00"u8.ToArray());
        File.WriteAllBytes(P("diff-xades-tampered.xml"), bad);
        Same("XAdES-LTA tampered content", "diff-xades-tampered.xml", XadesResults(bad));
    }

    [Theory]
    [InlineData(XadesLevel.Timestamped)]
    [InlineData(XadesLevel.LongTerm)]
    public async Task XadesRevokedSignerAgree(XadesLevel level)
    {
        Needs();
        byte[] doc = await XadesOursAsync(level, _revoked, true);
        string file = "diff-xades-revoked-" + XLetter(level) + ".xml";
        File.WriteAllBytes(P(file), doc);
        Same("XAdES-" + XLetter(level) + " revoked signer", file, XadesResults(doc));
    }

    // ---- ASiC with each signature kind --------------------------------------------------------------------------------------

    [Theory]
    [InlineData(false, XadesLevel.Basic)]
    [InlineData(false, XadesLevel.LongTermArchive)]
    [InlineData(true, XadesLevel.Timestamped)]
    [InlineData(true, XadesLevel.LongTerm)]
    public async Task AsicXadesOursAgree(bool extended, XadesLevel level)
    {
        Needs();
        (string, byte[])[] files = extended ? [("doc.txt", Content), ("two.txt", "second"u8.ToArray())] : [("doc.txt", Content)];
        XadesAugmentOptions aug = XadesAugmentFor(false);
        AsicContainer c = await AsicXadesMaker.MakeAsync(extended, files, _key, XadesSignFor(_cert), level, aug);
        string file = $"diff-asic{(extended ? "e" : "s")}-xades-{XLetter(level)}.asic{(extended ? "e" : "s")}";
        File.WriteAllBytes(P(file), c.Write());
        Same($"ASiC-{(extended ? "E" : "S")} XAdES-{XLetter(level)} ours", file, Results(await AsicVerifier.VerifyAsync(c.Write(), AsicOurs())));
    }

    [Theory]
    [InlineData("S", "B")]
    [InlineData("S", "LTA")]
    [InlineData("E", "T")]
    [InlineData("E", "LT")]
    public async Task AsicXadesDssMadeAgree(string kind, string level)
    {
        Needs();
        string file = $"dss-diff-xades.asic{kind.ToLowerInvariant()}-{level}";
        (int code, string output) = Dss("sign", "--xades", "--asic", kind, "--in", "doc.txt", "--out", file, "--p12", "signer.p12", "--pass", "dss", "--level", level, "--anchor", "root.cer", "--tsa", _url + "/tsa");
        Assert.True(code == 0, output);
        Same($"ASiC-{kind} XAdES-{level} DSS-made", file, Results(await AsicVerifier.VerifyAsync(File.ReadAllBytes(P(file)), AsicOurs())));
    }

    [Theory]
    [InlineData(CadesLevel.Basic, false)]
    [InlineData(CadesLevel.LongTermArchive, false)]
    [InlineData(CadesLevel.Timestamped, true)]
    public async Task AsicCadesOursAgree(CadesLevel level, bool extended)
    {
        Needs();
        var spec = new CmsSignerSpec { Certificate = _cert, Key = _key };
        CadesSignOptions options = CadesFor(level, false);
        AsicContainer c = extended
            ? await AsicSigner.SignExtendedAsync([new("doc.txt", Content), new("two.txt", "second"u8.ToArray())], spec, options)
            : await AsicSigner.SignSimpleAsync("doc.txt", Content, spec, options);
        string file = $"diff-asic{(extended ? "e" : "s")}-cades-{Letter(level)}.asic{(extended ? "e" : "s")}";
        File.WriteAllBytes(P(file), c.Write());
        Same($"ASiC-{(extended ? "E" : "S")} CAdES-{Letter(level)} ours", file, Results(await AsicVerifier.VerifyAsync(c.Write(), AsicOurs())));
    }

    [Theory]
    [InlineData("S", "B")]
    [InlineData("S", "LTA")]
    [InlineData("E", "T")]
    [InlineData("E", "LT")]
    [InlineData("E", "LTA")]
    public async Task AsicCadesDssMadeAgree(string kind, string level)
    {
        Needs();
        string file = $"dss-diff-cades.asic{kind.ToLowerInvariant()}-{level}";
        (int code, string output) = Dss("sign", "--in", "doc.txt", "--out", file, "--p12", "signer.p12", "--pass", "dss", "--level", level, "--anchor", "root.cer", "--tsa", _url + "/tsa", "--asic", kind);
        Assert.True(code == 0, output);
        Same($"ASiC-{kind} CAdES-{level} DSS-made", file, Results(await AsicVerifier.VerifyAsync(File.ReadAllBytes(P(file)), AsicOurs())));
    }

    // ---- ASiC long-term chains: ASiCArchiveManifest (EN 319 162-1 §A.7), and ASiC-XAdES raised or extended in place ---------------------------------

    private AsicArchiveOptions ArchiveOptions()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new AsicArchiveOptions { Timestamp = _kit.Tsa(now), ValidationData = _kit.Validation(now, AdesKit.Merge(Live(), _kit.Ocsp(now, _cert, _kit.TsaCertificate))) };
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task AsicExtendedCadesWithArchiveManifestsAgree(int links)
    {
        Needs();
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("doc.txt", Content), new("two.txt", "second"u8.ToArray())], new CmsSignerSpec { Certificate = _cert, Key = _key }, CadesFor(CadesLevel.Timestamped, false));
        for (int i = 0; i < links; i++)
        {
            c = await AsicArchive.AddAsync(c, ArchiveOptions());
        }

        string file = $"diff-asice-cades-archive{links}.asice";
        File.WriteAllBytes(P(file), c.Write());
        Same($"ASiC-E CAdES with {links} archive manifest(s) ours", file, Results(await AsicVerifier.VerifyAsync(c.Write(), AsicOurs())));
    }

    [Fact]
    public async Task AsicExtendedCadesTamperedAgree()
    {
        Needs();
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("doc.txt", Content), new("two.txt", "second"u8.ToArray())], new CmsSignerSpec { Certificate = _cert, Key = _key }, CadesFor(CadesLevel.Timestamped, false));
        AsicContainer bad = c.With(new AsicEntry("two.txt", "seconD"u8.ToArray()));
        File.WriteAllBytes(P("diff-asice-cades-tampered.asice"), bad.Write());
        Same("ASiC-E CAdES, tampered data file", "diff-asice-cades-tampered.asice", Results(await AsicVerifier.VerifyAsync(bad.Write(), AsicOurs())));
    }

    [Fact]
    public async Task AsicExtendedCadesWithArchiveManifestTamperedAgree()
    {
        Needs();
        AsicContainer c = await AsicSigner.SignExtendedAsync([new("doc.txt", Content), new("two.txt", "second"u8.ToArray())], new CmsSignerSpec { Certificate = _cert, Key = _key }, CadesFor(CadesLevel.Timestamped, false));
        c = await AsicArchive.AddAsync(c, ArchiveOptions());
        AsicContainer bad = c.With(new AsicEntry("two.txt", "seconD"u8.ToArray()));
        File.WriteAllBytes(P("diff-asice-cades-archive-tampered.asice"), bad.Write());
        Same("ASiC-E CAdES with an archive manifest, tampered data file", "diff-asice-cades-archive-tampered.asice", Results(await AsicVerifier.VerifyAsync(bad.Write(), AsicOurs())));
    }

    [Fact]
    public async Task AsicXadesRaisedInPlaceAndWithASecondSignatureFileAgree()
    {
        Needs();
        AsicContainer c = await AsicXadesSigner.SignExtendedAsync([new("doc.txt", Content), new("two.txt", "second"u8.ToArray())], XadesSignFor(_cert), _key);
        c = await AsicXadesSigner.AugmentAsync(c, XadesLevel.LongTerm, XadesAugmentFor(false));
        File.WriteAllBytes(P("diff-asice-xades-raised.asice"), c.Write());
        Same("ASiC-E XAdES raised in place to LT", "diff-asice-xades-raised.asice", Results(await AsicVerifier.VerifyAsync(c.Write(), AsicOurs())));

        AsicContainer two = await AsicXadesSigner.AddSignatureAsync(c, ["two.txt"], XadesSignFor(_cert), _key, XadesLevel.Timestamped, XadesAugmentFor(false));
        File.WriteAllBytes(P("diff-asice-xades-two-files.asice"), two.Write());
        Same("ASiC-E XAdES with a second signature file", "diff-asice-xades-two-files.asice", Results(await AsicVerifier.VerifyAsync(two.Write(), AsicOurs())));
    }

    [Fact]
    public async Task AsicTamperedAgree()
    {
        Needs();
        AsicContainer x = await AsicXadesMaker.MakeAsync(true, [("doc.txt", Content), ("two.txt", "second"u8.ToArray())], _key, XadesSignFor(_cert), XadesLevel.LongTermArchive, XadesAugmentFor(false));
        AsicContainer xBad = x.With(new AsicEntry("two.txt", "seconD"u8.ToArray()));
        File.WriteAllBytes(P("diff-asice-xades-tampered.asice"), xBad.Write());
        Same("ASiC-E XAdES-LTA tampered data file", "diff-asice-xades-tampered.asice", Results(await AsicVerifier.VerifyAsync(xBad.Write(), AsicOurs())));

        AsicContainer c = await AsicSigner.SignSimpleAsync("doc.txt", Content, new CmsSignerSpec { Certificate = _cert, Key = _key }, CadesFor(CadesLevel.LongTermArchive, false));
        AsicContainer cBad = c.With(new AsicEntry("doc.txt", "The quick brown fox signs a document for DSs.\n"u8.ToArray()));
        File.WriteAllBytes(P("diff-asics-cades-tampered.asics"), cBad.Write());
        Same("ASiC-S CAdES-LTA tampered data file", "diff-asics-cades-tampered.asics", Results(await AsicVerifier.VerifyAsync(cBad.Write(), AsicOurs())));
    }
}
