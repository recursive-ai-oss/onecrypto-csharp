using System.Text;
using AdesValidation = RecursiveAI.OneCrypto.AdES.Validation;

using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xades;

public class XadesTests
{
    private static readonly XadesKit s_kit = XadesKit.Shared;
    private static readonly byte[] s_doc = Encoding.UTF8.GetBytes("<invoice xmlns=\"urn:example:invoice\"><total currency=\"EUR\">100.00</total></invoice>");

    private static XadesSignOptions SignOptions(TestIdentity id) => new() { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain };

    private static XadesVerifyOptions VerifyOptions(DateTimeOffset? at = null, bool revocation = true) => new()
    {
        ReferenceTime = at ?? s_kit.Now.AddHours(2),
        TrustAnchors = [s_kit.Anchor],
        Certificates = s_kit.Chain,
        Revocation = revocation ? s_kit.Crls(s_kit.Now.AddMinutes(10)) : null,
    };

    private static string Why(XadesReport r) =>
        string.Join("; ", r.Checks.Concat(r.Signature.Checks).Where(c => c.Status == XmlCheckStatus.Failed).Select(c => c.Rule + ": " + c.Reason)) + " | status " + r.Status + " chain " + r.Chain?.Verdict + " " + r.Chain?.DecidingRule?.Reason;

    private static byte[] SignEnveloped(TestIdentity id) => XadesSigner.Sign(XadesSignRequest.Enveloped(XmlTree.Parse(s_doc)), SignOptions(id), id.Key);

    // RFC 5280 §4.2.1.3: signing needs digitalSignature or nonRepudiation where the certificate states its key usage.
    [Theory]
    [InlineData(KeyUsages.DigitalSignature, true)]
    [InlineData(KeyUsages.NonRepudiation, true)]
    [InlineData(KeyUsages.None, true)]
    [InlineData(KeyUsages.KeyAgreement, false)]
    public void ASignerNeedsAKeyUsageThatAllowsSigning(KeyUsages usage, bool passes)
    {
        using var key = PrivateKey.FromECDsa(System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256), ownsKey: true);
        CertificateProfile profile = new() { Name = "usage " + usage, KeyUsages = usage, MaxValidity = TimeSpan.FromDays(800) };
        Certificate cert = s_kit.Intermediate.Issue(key.PublicKey, DistinguishedName.Create((KnownOids.CommonName, "Usage")), new CertificateIssueOptions { Profile = profile, NotBefore = s_kit.Now.AddDays(-400), Validity = TimeSpan.FromDays(700) });
        byte[] signed = XadesSigner.Sign(XadesSignRequest.Enveloped(XmlTree.Parse(s_doc)), new XadesSignOptions { SigningTime = s_kit.Now, SignerCertificate = cert, Chain = s_kit.Chain }, key);
        XadesReport r = Assert.Single(XadesVerifier.VerifyAll(signed, VerifyOptions()));
        Assert.Equal(passes ? XadesStatus.Valid : XadesStatus.Invalid, r.Status);
        Assert.Equal(passes, r.Find("key-usage") is null);
    }

    [Theory]
    [InlineData("p256")]
    [InlineData("rsa")]
    [InlineData("ed25519")]
    public void BasicEnvelopedSignatureVerifies(string kind)
    {
        using TestIdentity id = s_kit.Signer(kind);
        XadesReport r = Assert.Single(XadesVerifier.VerifyAll(SignEnveloped(id), VerifyOptions()));
        Assert.True(r.IsValid, Why(r));
        Assert.Equal(XadesLevel.Basic, r.Level);
        Assert.Equal(id.Certificate, r.SignerCertificate);
        Assert.Equal(s_kit.Now, r.Properties!.SigningTime);
        Assert.True(r.Properties.PolicyImplied);
    }

    [Fact]
    public void WithoutRevocationDataTheStatusIsIndeterminateNeverValid()
    {
        using TestIdentity id = s_kit.Signer();
        XadesReport r = Assert.Single(XadesVerifier.VerifyAll(SignEnveloped(id), VerifyOptions(revocation: false)));
        Assert.Equal(XadesStatus.Indeterminate, r.Status);
        Assert.False(r.IsValid);
    }

    [Fact]
    public void WithoutAnchorsOnlyTheCryptographyIsChecked()
    {
        using TestIdentity id = s_kit.Signer();
        XadesReport r = Assert.Single(XadesVerifier.VerifyAll(SignEnveloped(id), new XadesVerifyOptions { ReferenceTime = s_kit.Now }));
        Assert.Equal(XadesStatus.Indeterminate, r.Status);
        Assert.True(r.Signature.IsValid);
    }

    [Fact]
    public void EnvelopingXmlBinaryAndDetachedFormsVerify()
    {
        using TestIdentity id = s_kit.Signer();
        byte[] enveloping = XadesSigner.Sign(XadesSignRequest.EnvelopingXml("<order xmlns=\"urn:o\"><id>7</id></order>"), SignOptions(id), id.Key);
        Assert.True(XadesVerifier.VerifyAll(enveloping, VerifyOptions()).Single().IsValid);

        byte[] payload = Encoding.UTF8.GetBytes("binary \u0000\u0001 payload");
        byte[] binary = XadesSigner.Sign(XadesSignRequest.Enveloping(payload, "application/octet-stream"), SignOptions(id), id.Key);
        XadesReport rb = XadesVerifier.VerifyAll(binary, VerifyOptions()).Single();
        Assert.True(rb.IsValid, Why(rb));
        Assert.Equal("application/octet-stream", rb.Properties!.DataObjectFormats.Single().MimeType);

        byte[] detached = XadesSigner.Sign(XadesSignRequest.Detached("invoice.pdf", payload, "application/pdf"), SignOptions(id), id.Key);
        Assert.False(XadesVerifier.VerifyAll(detached, VerifyOptions()).Single().IsValid);
        XadesVerifyOptions withResolver = new() { ReferenceTime = s_kit.Now.AddHours(2), TrustAnchors = [s_kit.Anchor], Certificates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)), Resolver = u => u == "invoice.pdf" ? payload : null };
        XadesReport rd = XadesVerifier.VerifyAll(detached, withResolver).Single();
        Assert.True(rd.IsValid, Why(rd));
    }

    [Fact]
    public void SignedPropertiesAreBoundBySignatureAndUnsignedOnesCannotStandIn()
    {
        using TestIdentity id = s_kit.Signer();
        string signed = Encoding.UTF8.GetString(SignEnveloped(id));
        string time = s_kit.Now.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        Assert.Contains(time, signed, StringComparison.Ordinal);
        XadesReport changed = XadesVerifier.VerifyAll(Encoding.UTF8.GetBytes(signed.Replace(time, "2020-01-01T00:00:00Z", StringComparison.Ordinal)), VerifyOptions()).Single();
        Assert.False(changed.IsValid);
        Assert.Contains(changed.Signature.Checks, c => c.Rule == "reference-digest" && c.Status == XmlCheckStatus.Failed);

        // The signed-properties reference removed from the document altogether: the properties are then unsigned and count for nothing.
        string noRef = signed.Replace("Type=\"http://uri.etsi.org/01903#SignedProperties\"", string.Empty, StringComparison.Ordinal);
        XadesReport r = XadesVerifier.VerifyAll(Encoding.UTF8.GetBytes(noRef), VerifyOptions()).Single();
        Assert.False(r.IsValid);
    }

    [Fact]
    public void SigningCertificateSubstitutionIsRefused()
    {
        using TestIdentity id = s_kit.Signer();
        using TestIdentity other = s_kit.Signer(name: "Someone else");
        string signed = Encoding.UTF8.GetString(SignEnveloped(id));
        string a = Convert.ToBase64String(id.Certificate.Encoded.Span);
        string b = Convert.ToBase64String(other.Certificate.Encoded.Span);
        XadesReport r = XadesVerifier.VerifyAll(Encoding.UTF8.GetBytes(signed.Replace(a, b, StringComparison.Ordinal)), VerifyOptions()).Single();
        Assert.False(r.IsValid);
        Assert.Equal(XmlCheckStatus.Failed, r.Find("signing-certificate")!.Status);
    }

    [Fact]
    public void TwoPhaseSigningRoundTripsThroughItsSerialisedState()
    {
        using TestIdentity id = s_kit.Signer();
        XmlPreparedSignature p = XadesSigner.Prepare(XadesSignRequest.Enveloped(XmlTree.Parse(s_doc)), SignOptions(id), id.PublicKey);
        XmlPreparedSignature again = XmlPreparedSignature.Decode(p.Encode());
        byte[] signed = again.Complete(again.Signature.SignWith(id.Key));
        Assert.True(XadesVerifier.VerifyAll(signed, VerifyOptions()).Single().IsValid);
    }

    [Fact]
    public async Task AugmentationReachesEachLevelAndEachStepIsChecked()
    {
        using TestIdentity id = s_kit.Signer();
        byte[] bb = SignEnveloped(id);
        XadesVerifyOptions verify = VerifyOptions();
        XadesAugmentOptions aug = new()
        {
            Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)),
            ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)), ReferenceTime = s_kit.Now.AddHours(2) },
        };

        byte[] t = await XadesAugmenter.AugmentAsync(bb, XadesLevel.Timestamped, aug);
        XadesReport rt = XadesVerifier.VerifyAll(t, verify).Single();
        Assert.True(rt.IsValid, Why(rt));
        Assert.Equal(XadesLevel.Timestamped, rt.Level);
        Assert.Equal(s_kit.Now.AddMinutes(5), rt.SignatureTimeStamps.Single().GenTime);
        Assert.Equal(rt.ValidationTime, s_kit.Now.AddMinutes(5));

        byte[] lt = await XadesAugmenter.AugmentAsync(t, XadesLevel.LongTerm, aug);
        XadesReport rl = XadesVerifier.VerifyAll(lt, new XadesVerifyOptions { ReferenceTime = s_kit.Now.AddHours(2), TrustAnchors = [s_kit.Anchor] }).Single();
        Assert.True(rl.IsValid, Why(rl));
        Assert.Equal(XadesLevel.LongTerm, rl.Level);
        Assert.True(rl.Properties!.HasCertificateValues && rl.Properties.HasRevocationValues);

        byte[] lta = await XadesAugmenter.AugmentAsync(lt, XadesLevel.LongTermArchive, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(30)), Canonicalization = aug.Canonicalization, ValidationData = aug.ValidationData });
        XadesReport ra = XadesVerifier.VerifyAll(lta, new XadesVerifyOptions { ReferenceTime = s_kit.Now.AddHours(2), TrustAnchors = [s_kit.Anchor] }).Single();
        Assert.True(ra.IsValid, Why(ra));
        Assert.Equal(XadesLevel.LongTermArchive, ra.Level);

        // Renewal: a second archive time-stamp covering the first.
        byte[] renewed = await XadesAugmenter.AddArchiveTimeStampAsync(lta, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddHours(1)), ValidationData = aug.ValidationData });
        XadesReport rr = XadesVerifier.VerifyAll(renewed, new XadesVerifyOptions { ReferenceTime = s_kit.Now.AddHours(2), TrustAnchors = [s_kit.Anchor] }).Single();
        Assert.True(rr.IsValid, Why(rr));
        Assert.Equal(2, rr.ArchiveTimeStamps.Count);
        Assert.True(rr.ArchiveTimeStamps.All(static a => a.IsValid));

        // Anything the archive time-stamp covers cannot change: a certificate value swapped for another.
        string text = Encoding.UTF8.GetString(lta);
        string cert = Convert.ToBase64String(s_kit.Intermediate.Certificate.Encoded.Span);
        string other = Convert.ToBase64String(s_kit.Root.Certificate.Encoded.Span);
        Assert.Contains("<xades:EncapsulatedX509Certificate>" + cert, text, StringComparison.Ordinal);
        {
            string tampered = text.Replace("<xades:EncapsulatedX509Certificate>" + cert, "<xades:EncapsulatedX509Certificate>" + other, StringComparison.Ordinal);
            XadesReport rx = XadesVerifier.VerifyAll(Encoding.UTF8.GetBytes(tampered), new XadesVerifyOptions { ReferenceTime = s_kit.Now.AddHours(2), TrustAnchors = [s_kit.Anchor] }).Single();
            Assert.False(rx.ArchiveTimeStamps.Single().IsValid);
        }
    }

    /// <summary>Writes the oracle corpus (one file per level and form) into the directory named by ONECRYPTO_ADES_EXPORT; does nothing otherwise.</summary>
    [Fact]
    public async Task ExportOracleCorpus()
    {
        string? dir = Environment.GetEnvironmentVariable("ONECRYPTO_ADES_EXPORT");
        if (string.IsNullOrEmpty(dir))
        {
            return;
        }

        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, "root.der"), s_kit.Root.Certificate.Encoded.ToArray());
        File.WriteAllText(Path.Combine(dir, "reference-time.txt"), s_kit.Now.AddHours(2).ToString("O"));
        using TestIdentity id = s_kit.Signer();
        XadesAugmentOptions aug = new()
        {
            Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)),
            ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = [.. s_kit.Chain, s_kit.Root.Certificate], Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)), ReferenceTime = s_kit.Now.AddHours(2) },
        };
        byte[] bb = SignEnveloped(id);
        File.WriteAllBytes(Path.Combine(dir, "enveloped-B-B.xml"), bb);
        File.WriteAllBytes(Path.Combine(dir, "enveloping-B-B.xml"), XadesSigner.Sign(XadesSignRequest.EnvelopingXml("<payload>hello</payload>"), SignOptions(id), id.Key));
        File.WriteAllBytes(Path.Combine(dir, "detached-B-B.xml"), XadesSigner.Sign(XadesSignRequest.Detached("doc.xml", s_doc, "text/xml"), SignOptions(id), id.Key));
        File.WriteAllBytes(Path.Combine(dir, "detached-original.xml"), s_doc);
        byte[] t = await XadesAugmenter.AugmentAsync(bb, XadesLevel.Timestamped, aug);
        File.WriteAllBytes(Path.Combine(dir, "enveloped-B-T.xml"), t);
        byte[] lt = await XadesAugmenter.AugmentAsync(t, XadesLevel.LongTerm, aug);

        // The root is the trust anchor, so the augmenter leaves it out; a validator with no list that holds it needs it in the signature to find the chain.
        string withRoot = Encoding.UTF8.GetString(lt).Replace("<xades:CertificateValues xmlns:xades=\"" + XadesNames.V132 + "\"/>", "<xades:CertificateValues xmlns:xades=\"" + XadesNames.V132 + "\"><xades:EncapsulatedX509Certificate>" + Convert.ToBase64String(s_kit.Root.Certificate.Encoded.Span) + "</xades:EncapsulatedX509Certificate></xades:CertificateValues>", StringComparison.Ordinal);
        Assert.NotEqual(Encoding.UTF8.GetString(lt), withRoot);
        lt = Encoding.UTF8.GetBytes(withRoot);
        File.WriteAllBytes(Path.Combine(dir, "enveloped-B-LT.xml"), lt);
        byte[] lta = await XadesAugmenter.AugmentAsync(lt, XadesLevel.LongTermArchive, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(30)), ValidationData = aug.ValidationData });
        File.WriteAllBytes(Path.Combine(dir, "enveloped-B-LTA.xml"), lta);
        File.WriteAllBytes(Path.Combine(dir, "enveloped-B-LTA-renewed.xml"), await XadesAugmenter.AddArchiveTimeStampAsync(lta, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddHours(1)), ValidationData = aug.ValidationData }));
        using TestIdentity rsa = s_kit.Signer("rsa");
        File.WriteAllBytes(Path.Combine(dir, "enveloped-rsa-B-B.xml"), XadesSigner.Sign(XadesSignRequest.Enveloped(XmlTree.Parse(s_doc)), SignOptions(rsa), rsa.Key));
    }

    /// <summary>Reads every XML file in ONECRYPTO_ADES_DSS_SAMPLES (signatures an independent implementation produced) and writes our verdict per signature to the console.</summary>
    [Fact]
    public void VerifyIndependentSamples()
    {
        string? dir = Environment.GetEnvironmentVariable("ONECRYPTO_ADES_DSS_SAMPLES");
        if (string.IsNullOrEmpty(dir))
        {
            return;
        }

        Certificate signer = Certificate.Parse(File.ReadAllBytes(Path.Combine(dir, "signer.der")));
        byte[] original = File.ReadAllBytes(Path.Combine(dir, "original.xml"));
        int bad = 0;
        foreach (string f in Directory.GetFiles(dir, "dss-*.xml").Order(StringComparer.Ordinal))
        {
            XadesVerifyOptions o = new()
            {
                ReferenceTime = DateTimeOffset.UtcNow,
                TrustAnchors = [TrustAnchor.FromCertificate(signer)],
                Resolver = uri => uri == "original.xml" ? original : null,
            };
            foreach (XadesReport r in XadesVerifier.VerifyAll(File.ReadAllBytes(f), o))
            {
                Console.WriteLine($"OURS {Path.GetFileName(f)} level={r.Level} status={r.Status} signatureValid={r.Signature.IsValid} stamps={r.SignatureTimeStamps.Count} " + string.Join("; ", r.Signature.Checks.Concat(r.Checks).Where(c => c.Status != XmlCheckStatus.Passed).Select(c => c.Rule + ": " + c.Reason)));
                bad += r.Signature.IsValid ? 0 : 1;
            }
        }

        Assert.Equal(0, bad);
    }

    [Fact]
    public async Task SignatureValueTamperedAfterTimestampingBreaksTheTimestamp()
    {
        using TestIdentity id = s_kit.Signer();
        byte[] t = await XadesAugmenter.AugmentAsync(SignEnveloped(id), XadesLevel.Timestamped, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)) });
        string text = Encoding.UTF8.GetString(t);
        int i = text.IndexOf("<ds:SignatureValue", StringComparison.Ordinal);
        int j = text.IndexOf('>', i) + 1;
        string tampered = text[..j] + (text[j] == 'A' ? "B" : "A") + text[(j + 1)..];
        XadesReport r = XadesVerifier.VerifyAll(Encoding.UTF8.GetBytes(tampered), VerifyOptions()).Single();
        Assert.False(r.IsValid);
        Assert.False(r.SignatureTimeStamps.Single().IsValid);
    }

    [Fact]
    public void SignaturesPastTheLimitAreReportedAsNotVerified()
    {
        using TestIdentity id = s_kit.Signer();
        byte[] two = XadesSigner.Sign(XadesSignRequest.Enveloped(XmlTree.Parse(SignEnveloped(id))), SignOptions(id), id.Key);

        IReadOnlyList<XadesReport> at = XadesVerifier.VerifyAll(two, VerifyOptions(), new XmlLimits { MaxSignatures = 2 });
        Assert.Equal(XadesVerifier.VerifyAll(two, VerifyOptions()).Select(static r => r.Status), at.Select(static r => r.Status));
        Assert.Equal(2, at.Count);

        IReadOnlyList<XadesReport> past = XadesVerifier.VerifyAll(two, VerifyOptions(), new XmlLimits { MaxSignatures = 1 });
        Assert.Equal(2, past.Count);
        Assert.Equal(at[0].Status, past[0].Status);
        Assert.Equal(XadesStatus.Invalid, past[1].Status);
        Assert.Contains("MaxSignatures", Assert.Single(past[1].Checks).Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ATimestampThatCannotBeReadIsReported()
    {
        using TestIdentity id = s_kit.Signer();
        byte[] t = await XadesAugmenter.AugmentAsync(SignEnveloped(id), XadesLevel.Timestamped, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)) });
        string text = Encoding.UTF8.GetString(t);
        int start = text.IndexOf('>', text.IndexOf("EncapsulatedTimeStamp", StringComparison.Ordinal)) + 1;
        byte[] odd = Encoding.UTF8.GetBytes(text[..start] + "?" + text[start..]);

        XadesReport r = XadesVerifier.VerifyAll(odd, VerifyOptions()).Single();
        Assert.False(Assert.Single(r.SignatureTimeStamps).IsValid);
        Assert.Equal(XadesStatus.Invalid, r.Status);
    }

    [Fact]
    public void ExpiredCertificateIsInvalidAtALaterReferenceTime()
    {
        using TestIdentity id = s_kit.Signer();
        XadesReport r = XadesVerifier.VerifyAll(SignEnveloped(id), VerifyOptions(at: s_kit.Now.AddDays(1500))).Single();
        Assert.False(r.IsValid);
    }

    private static string DssSample([System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "../../../testdata/xades/eu-dss-6.5.1/enveloped-B-B.xml"));

    private static XadesReport VerifyDssSample(string xml)
    {
        Certificate signer = Certificate.Parse(Convert.FromBase64String(System.Text.RegularExpressions.Regex.Match(xml, "<ds:X509Certificate>([^<]+)<").Groups[1].Value));
        return XadesVerifier.VerifyAll(Encoding.UTF8.GetBytes(xml), new XadesVerifyOptions { ReferenceTime = new DateTimeOffset(2026, 12, 5, 11, 0, 0, TimeSpan.Zero), TrustAnchors = [TrustAnchor.FromCertificate(signer)] }).Single();
    }

    [Fact]
    public void ADssEnvelopedSignatureWithAnXPathFilterSubtractVerifies()
    {
        XadesReport r = VerifyDssSample(File.ReadAllText(DssSample()));
        Assert.True(r.Signature.IsValid, Why(r));
        Assert.Equal(XadesLevel.Basic, r.Level);
    }

    [Theory]
    [InlineData("Filter=\"subtract\"", "Filter=\"intersect\"")]
    [InlineData("/descendant::ds:Signature</", "/descendant::ds:Object</")]
    [InlineData("/descendant::ds:Signature</", "/descendant::*</")]
    [InlineData("/descendant::ds:Signature</", "/descendant::ds:Signature | /descendant::x:total</")]
    public void AnyOtherXPathFilterIsRefused(string from, string to)
    {
        string xml = File.ReadAllText(DssSample());
        Assert.Contains(from, xml, StringComparison.Ordinal);
        XadesReport r = VerifyDssSample(xml.Replace(from, to, StringComparison.Ordinal));
        Assert.False(r.Signature.IsValid);
        Assert.Contains(r.Signature.Checks, static c => c.Status == XmlCheckStatus.Failed && c.Reason.Contains("XPath Filter 2.0", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheValidationProcessReadsXadesSignaturesAtEachLevel()
    {
        using TestIdentity id = s_kit.Signer();
        XadesAugmentOptions aug = new()
        {
            Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(5)),
            ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddMinutes(10)), ReferenceTime = s_kit.Now.AddHours(2) },
        };
        byte[] bb = SignEnveloped(id);
        byte[] t = await XadesAugmenter.AugmentAsync(bb, XadesLevel.Timestamped, aug);
        byte[] lt = await XadesAugmenter.AugmentAsync(t, XadesLevel.LongTerm, aug);
        byte[] lta = await XadesAugmenter.AugmentAsync(lt, XadesLevel.LongTermArchive, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddMinutes(30)), ValidationData = aug.ValidationData });
        AdesValidation.ValidationPolicy policy = new() { TrustSource = AdesValidation.StaticTrustSource.FromCertificates("test", [s_kit.Root.Certificate]), ExtraCertificates = s_kit.Chain, ExtraRevocation = s_kit.Crls(s_kit.Now.AddMinutes(10)) };
        DateTimeOffset at = s_kit.Now.AddHours(2);

        // Without a time-stamp the basic process can only say the signature is cryptographically fine and the chain holds; the status of the signature itself is not final.
        AdesValidation.SignatureValidationResult b = Assert.Single(XadesValidator.ValidateAll(bb, policy, at));
        Assert.Equal(AdesValidation.ValidationProcess.Basic, b.Process);
        AdesValidation.SignatureValidationResult l = Assert.Single(XadesValidator.ValidateAll(lta, policy, at));
        Assert.Equal(AdesValidation.ValidationProcess.LongTerm, l.Process);
        Assert.True(l.IsValid, l.Indication + " " + l.SubIndication);

        // A byte changed under the signature is a failure the process reports, not an exception.
        string text = Encoding.UTF8.GetString(lta).Replace("100.00", "900.00", StringComparison.Ordinal);
        AdesValidation.SignatureValidationResult bad = Assert.Single(XadesValidator.ValidateAll(Encoding.UTF8.GetBytes(text), policy, at));
        Assert.False(bad.IsValid);
        Assert.Throws<XmlSignatureParseException>(() => XadesValidator.ValidateAll("<!DOCTYPE a [<!ENTITY e 'x'>]><a>&e;</a>"u8.ToArray(), policy, at));
    }

    [Fact]
    public void ACanonicalFormOverTheLimitIsAResultNotAnException()
    {
        using TestIdentity id = s_kit.Signer();
        // Exclusive canonicalisation writes the long namespace name again on every sibling that uses it.
        string big = "<big xmlns:p=\"urn:" + new string('x', 4000) + "\">" + string.Concat(Enumerable.Repeat("<p:a/>", 40_000)) + "</big>";
        string unsigned = "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>" + big
            + "<v141:ArchiveTimeStamp xmlns:v141=\"http://uri.etsi.org/01903/v1.4.1#\"><xades:EncapsulatedTimeStamp>AAAA</xades:EncapsulatedTimeStamp></v141:ArchiveTimeStamp>"
            + "</xades:UnsignedSignatureProperties></xades:UnsignedProperties></xades:QualifyingProperties>";
        byte[] signed = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(SignEnveloped(id)).Replace("</xades:QualifyingProperties>", unsigned, StringComparison.Ordinal));

        XadesReport verified = Assert.Single(XadesVerifier.VerifyAll(signed, VerifyOptions()));
        Assert.Equal(XadesStatus.Invalid, verified.Status);
        Assert.Contains("canonical", verified.Find("structure")!.Reason, StringComparison.OrdinalIgnoreCase);

        AdesValidation.ValidationPolicy policy = new() { TrustSource = AdesValidation.StaticTrustSource.FromCertificates("test", [s_kit.Root.Certificate]) };
        AdesValidation.SignatureValidationResult processed = Assert.Single(XadesValidator.ValidateAll(signed, policy, s_kit.Now.AddHours(2)));
        Assert.False(processed.IsValid);
        Assert.Equal(AdesValidation.ValidationSubIndication.FormatFailure, processed.SubIndication);
    }
}
