using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

/// <summary>An archive time-stamp proves the time of the time-stamps it covers, and of no other (EN 319 102-1 §5.6.2.3, EN 319 122-1 §5.5.2, EN 319 132-1).</summary>
public class TimeStampCoverageTests
{
    private static readonly XadesKit s_kit = XadesKit.Shared;

    // The first authority's certificate ends 200 days from Now; the signer's 300 days from Now.
    private static readonly DateTimeOffset Archived = s_kit.Now.AddDays(100);
    private static readonly DateTimeOffset Judged = s_kit.Now.AddDays(250);

    private static readonly Lazy<TimeStampAuthority> s_archive = new(() =>
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate certificate = s_kit.Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "Second Authority")),
            new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = s_kit.Now.AddDays(-10), Validity = TimeSpan.FromDays(900) });
        return new TimeStampAuthority(new TimeStampAuthorityOptions { Certificate = certificate, Signer = X509Signer.FromECDsa(key), DefaultPolicy = "1.2.3.4.5", ChainCertificates = [s_kit.Intermediate.Certificate] }, new CounterTimeStampSerialSource(7000));
    });

    private static byte[] Answer(TimeStampRequest request) => s_archive.Value.Handle(request.Encoded, Archived).Encoded.ToArray();

    private static ValidationPolicy Policy() => new()
    {
        TrustSource = StaticTrustSource.FromCertificates("test", [s_kit.Root.Certificate]),
        ExtraCertificates = s_kit.Chain,
        Revocation = RevocationScope.None,
    };

    private static void AssertOnlyTheCoveredStampIsJudgedAtTheArchiveTime(SignatureValidationResult result)
    {
        TimeStampResult[] signatureStamps = [.. result.TimeStamps.Where(static t => t.Kind == TimeStampKind.Signature)];
        Assert.Equal(2, signatureStamps.Length);
        TimeStampResult covered = Assert.Single(signatureStamps, static t => t.IsValid);
        Assert.Equal(Archived, covered.ControlTime);
        Assert.Equal(Judged, Assert.Single(signatureStamps, static t => !t.IsValid).ControlTime);
    }

    [Fact]
    public async Task XadesTimeStampAddedAfterTheArchiveTimeStampIsJudgedAtTheValidationTime()
    {
        using TestIdentity id = s_kit.Signer();
        byte[] bb = XadesSigner.Sign(XadesSignRequest.EnvelopingXml("<a xmlns=\"urn:a\">b</a>"), new XadesSignOptions { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain }, id.Key);
        byte[] t = await XadesAugmenter.AugmentAsync(bb, XadesLevel.Timestamped, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now) });
        byte[] lta = await XadesAugmenter.AugmentAsync(t, XadesLevel.LongTermArchive, new XadesAugmentOptions
        {
            Timestamp = (request, ct) => ValueTask.FromResult(Answer(request)),
            ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddDays(90)), ReferenceTime = Archived },
        });

        // A second signature time-stamp, appended behind the archive time-stamp.
        string second = Encoding.UTF8.GetString(await XadesAugmenter.AugmentAsync(bb, XadesLevel.Timestamped, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now.AddDays(1)) }));
        int from = second.LastIndexOf('<', second.IndexOf("SignatureTimeStamp", StringComparison.Ordinal));
        int to = second.IndexOf('>', second.LastIndexOf("SignatureTimeStamp>", StringComparison.Ordinal)) + 1;
        string text = Encoding.UTF8.GetString(lta);
        int at = text.IndexOf('>', text.LastIndexOf("ArchiveTimeStamp>", StringComparison.Ordinal)) + 1;
        byte[] appended = Encoding.UTF8.GetBytes(text.Insert(at, second[from..to]));

        AssertOnlyTheCoveredStampIsJudgedAtTheArchiveTime(Assert.Single(XadesValidator.ValidateAll(appended, Policy(), Judged)));
    }

    [Fact]
    public async Task CadesTimeStampAddedAfterTheArchiveTimeStampIsJudgedAtTheValidationTime()
    {
        using TestIdentity id = s_kit.Signer();
        CadesTimestampFunction Tsa(DateTimeOffset at) => (request, ct) => ValueTask.FromResult(s_kit.Authority.Handle(request.Encoded, at).Encoded.ToArray());
        SignedData bb = await CadesSigner.SignAsync("content"u8.ToArray(), new CmsSignerSpec { Certificate = id.Certificate, Key = id.Key }, new CadesSignOptions { Level = CadesLevel.Basic, SigningTime = s_kit.Now });
        SignedData t = await CadesAugmenter.AugmentAsync(bb, new CadesAugmentOptions { Level = CadesLevel.Timestamped, Timestamp = Tsa(s_kit.Now) });
        SignedData lta = await CadesAugmenter.AugmentAsync(t, new CadesAugmentOptions
        {
            Level = CadesLevel.LongTermArchive,
            Timestamp = (request, ct) => ValueTask.FromResult(Answer(request)),
            ValidationData = new CadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddDays(90)), ReferenceTime = Archived },
        });
        SignedData second = await CadesAugmenter.AugmentAsync(bb, new CadesAugmentOptions { Level = CadesLevel.Timestamped, Timestamp = Tsa(s_kit.Now.AddDays(1)) });
        SignedData appended = lta.WithUnsignedAttribute(0, second.Signers[0].FindUnsigned("1.2.840.113549.1.9.16.2.14")!);

        AssertOnlyTheCoveredStampIsJudgedAtTheArchiveTime(SignatureValidator.Validate(CadesReader.ToValidationInputs(appended, ReadOnlyMemory<byte>.Empty)[0], Policy(), Judged));
    }
}
