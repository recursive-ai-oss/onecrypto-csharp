using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

public class AsicOutcomeTests
{
    private static readonly XadesKit s_x = XadesKit.Shared;
    private static readonly AdesKit s_c = AdesKit.Shared;
    private static readonly byte[] s_doc = "<doc><a>1</a></doc>"u8.ToArray();
    private static readonly byte[] s_changed = "<doc><a>2</a></doc>"u8.ToArray();

    private static XadesSignOptions Sign(TestIdentity id) => new() { SigningTime = s_x.Now, SignerCertificate = id.Certificate, Chain = s_x.Chain };

    private static XadesAugmentOptions Augment() => new()
    {
        Timestamp = s_x.Tsa(s_x.Now.AddMinutes(5)),
        ValidationData = new XadesValidationData { TrustAnchors = [s_x.Anchor], Intermediates = s_x.Chain, Revocation = s_x.Crls(s_x.Now.AddMinutes(10)), ReferenceTime = s_x.Now.AddHours(2) },
    };

    private static AsicVerifyOptions Verify() => new()
    {
        TrustAnchors = [s_x.Anchor], Intermediates = s_x.Chain, Revocation = s_x.Crls(s_x.Now.AddMinutes(10)), ReferenceTime = s_x.Now.AddHours(2),
    };

    private static Task<AsicContainer> Xades(TestIdentity id, string name = "a.xml") =>
        AsicXadesSigner.SignExtendedAsync([new(name, s_doc)], Sign(id), id.Key, XadesLevel.LongTermArchive, Augment()).AsTask();

    private static Task<AsicContainer> Cades() => AsicSigner.SignExtendedAsync([new("a.xml", s_doc)], CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Basic)).AsTask();

    [Fact]
    public async Task AnUnreadableSignatureElementIsReportedAndNotThrown()
    {
        using TestIdentity id = s_x.Signer();
        AsicContainer c = await Xades(id);
        byte[] bad = Encoding.UTF8.GetBytes("<a><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/></a>");
        AsicReport r = await AsicVerifier.VerifyAsync(c.With(new AsicEntry("META-INF/signatures.xml", bad)).Write(), Verify());
        Assert.Equal(CadesVerdict.Invalid, r.Verdict);
        Assert.Single(r.Signatures);
    }

    [Theory]
    // Canonicalisation keeps what an XML file says; a base64 transform, or canonicalisation of a file that is not XML by name, does not sign the stored file.
    [InlineData("a.xml", XmlAlgorithms.C14n10, true)]
    [InlineData("a.bin", XmlAlgorithms.C14n10, false)]
    [InlineData("a.xml", XmlAlgorithms.Base64, false)]
    public async Task ATransformedReferenceCoversOnlyWhatItSigns(string name, string transform, bool covers)
    {
        using TestIdentity id = s_x.Signer("rsa");
        byte[] data = transform == XmlAlgorithms.Base64 ? "aGVsbG8="u8.ToArray() : s_doc;
        const string Xades = "http://uri.etsi.org/01903/v1.3.2#";
        XmlSignRequest request = new()
        {
            SignatureId = "sig",
            References =
            [
                new XmlReferenceSpec { Uri = name, DetachedData = data, Transforms = [new XmlTransformSpec(transform, [])] },
                new XmlReferenceSpec { Uri = "#props", Type = "http://uri.etsi.org/01903#SignedProperties", Transforms = [XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] },
            ],
            Objects = [$"<ds:Object><xades:QualifyingProperties xmlns:xades=\"{Xades}\" Target=\"#sig\"><xades:SignedProperties Id=\"props\"><xades:SignedSignatureProperties><xades:SigningTime>2026-01-01T00:00:00Z</xades:SigningTime></xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties></ds:Object>"],
            KeyInfoCertificates = [id.Certificate],
        };
        string xml = Encoding.UTF8.GetString(XmlSigner.Sign(request, id.Key, null, s_x.Now));
        xml = xml.StartsWith("<?xml", StringComparison.Ordinal) ? xml[(xml.IndexOf("?>", StringComparison.Ordinal) + 2)..] : xml;
        AsicContainer c = new([new("mimetype", Encoding.ASCII.GetBytes(AsicContainer.ExtendedMimeType)), new(name, data), new("META-INF/manifest.xml", "<manifest/>"u8.ToArray()),
            new("META-INF/signatures.xml", Encoding.UTF8.GetBytes("<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">" + xml + "</asic:XAdESSignatures>"))]);
        AsicReport r = await AsicVerifier.VerifyAsync(c.Write(), Verify());
        Assert.Equal(covers ? [name] : [], Assert.Single(r.Signatures).CoveredDataObjects);
        Assert.Equal(covers ? CadesVerdict.Valid : CadesVerdict.Indeterminate, r.Verdict);
    }

    [Fact]
    public async Task AnUpgradeOverAChangedFileIsRefused()
    {
        using TestIdentity id = s_x.Signer();
        AsicContainer xades = await AsicXadesSigner.SignExtendedAsync([new("a.xml", s_doc)], Sign(id), id.Key);
        AsicContainer extended = await Cades();
        AsicContainer simple = await AsicSigner.SignSimpleAsync("a.xml", s_doc, CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Basic));
        CadesAugmentOptions stamp = new() { Level = CadesLevel.Timestamped, Timestamp = s_c.Tsa(s_c.Now) };
        AsicArchiveOptions archive = new() { Timestamp = s_c.Tsa(s_c.Now) };

        Assert.NotNull(await AsicXadesSigner.AugmentAsync(xades, XadesLevel.Timestamped, Augment()));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicXadesSigner.AugmentAsync(xades.With(new AsicEntry("a.xml", s_changed)), XadesLevel.Timestamped, Augment()));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicArchive.AddAsync(xades.With(new AsicEntry("a.xml", s_changed)), archive));
        foreach (AsicContainer c in new[] { extended, simple })
        {
            Assert.NotNull(await AsicSigner.AugmentAsync(c, stamp));
            Assert.NotNull(await AsicArchive.AddAsync(c, archive));
            AsicContainer changed = c.With(new AsicEntry("a.xml", s_changed));
            CadesException e = await Assert.ThrowsAsync<CadesException>(async () => await AsicSigner.AugmentAsync(changed, stamp));
            Assert.Equal(CadesError.InvalidArgument, e.Reason);
            await Assert.ThrowsAsync<ArgumentException>(async () => await AsicArchive.AddAsync(changed, archive));
        }
    }

    [Fact]
    public async Task ASimpleContainerTakesNoSecondSignatureOrStamp()
    {
        AsicContainer c = await AsicSigner.SignSimpleAsync("a.txt", s_doc, CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Basic));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicSigner.AddSignatureAsync(c, null, CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Basic)));
        await Assert.ThrowsAsync<ArgumentException>(async () => await AsicSigner.TimestampExtendedAsync(c, null, s_c.Tsa(s_c.Now)));
    }

    [Fact]
    public void AContainerBuiltWithTwoEntriesOfOneNameIsRefused() =>
        Assert.Throws<ArgumentException>(() => new AsicContainer([new("a.txt", s_doc), new("a.txt", s_changed)]));
}
