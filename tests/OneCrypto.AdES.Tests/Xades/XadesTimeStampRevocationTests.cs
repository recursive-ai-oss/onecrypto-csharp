using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xades;

/// <summary>What a time-stamp authority's later revocation makes of its time-stamps in an XAdES signature.</summary>
public class XadesTimeStampRevocationTests
{
    private static readonly XadesKit s_kit = XadesKit.Shared;

    // Signed and stamped at Now; the signer's certificate has expired 400 days later.
    private static readonly DateTimeOffset Later = s_kit.Now.AddDays(400);

    private static async Task<(TestIdentity Signer, byte[] Signature)> Timestamped()
    {
        TestIdentity id = s_kit.Signer();
        byte[] bb = XadesSigner.Sign(XadesSignRequest.EnvelopingXml("<a xmlns=\"urn:a\">b</a>"), new XadesSignOptions { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain }, id.Key);
        return (id, await XadesAugmenter.AugmentAsync(bb, XadesLevel.Timestamped, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now) }));
    }

    private static XadesReport Verify(byte[] signature, DateTimeOffset at, RevocationData revocation) =>
        Assert.Single(XadesVerifier.VerifyAll(signature, new XadesVerifyOptions { ReferenceTime = at, TrustAnchors = [s_kit.Anchor], Certificates = s_kit.Chain, Revocation = revocation }));

    private static RevocationData WithAuthorityRevoked(DateTimeOffset at, DateTimeOffset revoked, RevocationReason? reason)
    {
        CertificateRevocationList crl = s_kit.Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = at,
            NextUpdate = at.AddDays(30),
            Number = 9,
            Revoked = [new RevokedCertificateInfo(s_kit.TsaCertificate.SerialNumberValue, revoked, reason)],
        });
        // The lists of the day of signing are what still speak for the signer once it has expired (EN 319 102-1 §5.6.2.2.4).
        return new RevocationData { Crls = [crl, .. s_kit.Crls(at).Crls, .. s_kit.Crls(s_kit.Now).Crls] };
    }

    [Theory]
    [InlineData(RevocationReason.KeyCompromise)]
    [InlineData(null)]
    public async Task ATimeStampFromAnAuthorityLaterRevokedIsSetAside(RevocationReason? reason)
    {
        (TestIdentity id, byte[] signed) = await Timestamped();
        using TestIdentity signer = id;

        XadesReport expired = Verify(signed, Later, WithAuthorityRevoked(Later, s_kit.Now.AddDays(10), reason));
        Assert.NotEqual(XadesStatus.Valid, expired.Status);
        Assert.Equal(Later, expired.ValidationTime);

        // While the signer is still valid the signature stands without the time-stamp (EN 319 102-1 section 5.5.4).
        DateTimeOffset soon = s_kit.Now.AddDays(20);
        XadesReport alone = Verify(signed, soon, WithAuthorityRevoked(soon, s_kit.Now.AddDays(10), reason));
        Assert.Equal(XadesStatus.Valid, alone.Status);
        Assert.Equal(XmlCheckStatus.Warning, alone.Find("signature-time-stamp")!.Status);
        Assert.Equal(XadesLevel.Basic, alone.Level);
        Assert.Equal(soon, alone.ValidationTime);
    }

    [Fact]
    public async Task ATimeStampFromAnAuthorityLaterSupersededStillProvesTheTime()
    {
        (TestIdentity id, byte[] signed) = await Timestamped();
        using TestIdentity signer = id;
        XadesReport r = Verify(signed, Later, WithAuthorityRevoked(Later, s_kit.Now.AddDays(10), RevocationReason.Superseded));
        Assert.Equal(XadesStatus.Valid, r.Status);
        Assert.Equal(s_kit.Now, r.ValidationTime);
    }

    [Theory]
    [InlineData(10, true)]
    [InlineData(-10, false)]
    public async Task ACompromiseDatedAfterACoveringArchiveTimeStampDoesNotReachTheSignatureTimeStamp(int compromisedDaysAfterArchive, bool proves)
    {
        (TestIdentity id, byte[] signed) = await Timestamped();
        using TestIdentity signer = id;

        // The archive time-stamp comes from a second authority.
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate archiveTsa = s_kit.Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "Archive Authority")),
            new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = s_kit.Now.AddDays(-10), Validity = TimeSpan.FromDays(900) });
        var authority = new TimeStampAuthority(new TimeStampAuthorityOptions { Certificate = archiveTsa, Signer = X509Signer.FromECDsa(key), DefaultPolicy = "1.2.3.4.5", ChainCertificates = [s_kit.Intermediate.Certificate] }, new CounterTimeStampSerialSource(5000));
        DateTimeOffset archived = s_kit.Now.AddDays(100);
        byte[] lta = await XadesAugmenter.AugmentAsync(signed, XadesLevel.LongTermArchive, new XadesAugmentOptions
        {
            Timestamp = (request, ct) => ValueTask.FromResult(authority.Handle(request.Encoded, archived).Encoded.ToArray()),
            ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddDays(90)), ReferenceTime = archived },
        });
        XadesReport r = Verify(lta, Later, WithAuthorityRevoked(Later, archived.AddDays(compromisedDaysAfterArchive), RevocationReason.KeyCompromise));
        Assert.Equal(proves, r.Status == XadesStatus.Valid);
        Assert.Equal(proves ? s_kit.Now : Later, r.ValidationTime);
    }

    // EN 319 102-1 section 5.6.2: with a time-stamp proving the signature older than the revocation, a list issued after the archive time-stamp
    // does not undo it, whatever reason it gives. A compromise dated before the time-stamp, or one with no time-stamp at all, does.
    [Theory]
    [InlineData(XadesLevel.LongTermArchive, 10, null, true)]
    [InlineData(XadesLevel.LongTermArchive, -10, null, false)]
    [InlineData(XadesLevel.LongTermArchive, 10, -10, false)]
    [InlineData(XadesLevel.Basic, 10, null, false)]
    public async Task ASignerRevokedAfterTheProvenTimeStaysValid(XadesLevel level, int revokedDays, int? invalidSinceDays, bool valid)
    {
        TestIdentity id = s_kit.Signer();
        using TestIdentity signer = id;
        byte[] signed = XadesSigner.Sign(XadesSignRequest.EnvelopingXml("<a xmlns=\"urn:a\">b</a>"), new XadesSignOptions { SigningTime = s_kit.Now, SignerCertificate = id.Certificate, Chain = s_kit.Chain }, id.Key);
        if (level == XadesLevel.LongTermArchive)
        {
            signed = await XadesAugmenter.AugmentAsync(signed, XadesLevel.Timestamped, new XadesAugmentOptions { Timestamp = s_kit.Tsa(s_kit.Now) });
            DateTimeOffset archived = s_kit.Now.AddDays(100);
            signed = await XadesAugmenter.AugmentAsync(signed, level, new XadesAugmentOptions
            {
                Timestamp = s_kit.Tsa(archived),
                ValidationData = new XadesValidationData { TrustAnchors = [s_kit.Anchor], Intermediates = s_kit.Chain, Revocation = s_kit.Crls(s_kit.Now.AddDays(90)), ReferenceTime = archived },
            });
        }

        DateTimeOffset at = s_kit.Now.AddDays(200);
        CertificateRevocationList revoked = s_kit.Intermediate.IssueCrl(new CrlIssueOptions
        {
            ThisUpdate = at,
            NextUpdate = at.AddDays(30),
            Number = 9,
            Revoked = [new RevokedCertificateInfo(id.Certificate.SerialNumberValue, s_kit.Now.AddDays(revokedDays), RevocationReason.KeyCompromise,
                invalidSinceDays is { } d ? s_kit.Now.AddDays(d) : null)],
        });
        XadesReport r = Verify(signed, at, new RevocationData { Crls = [revoked, .. s_kit.Crls(at).Crls.Skip(1)] });
        Assert.True(valid == (r.Status == XadesStatus.Valid), r.Status + ": " + string.Join("; ", r.Checks.Select(static c => c.Rule + " " + c.Reason)));
    }

    [Theory]
    [InlineData("SigAndRefsTimeStamp")]
    [InlineData("RefsOnlyTimeStamp")]
    public async Task AnOlderKindOfTimeStampIsNamedAsNotChecked(string element)
    {
        (TestIdentity id, byte[] signed) = await Timestamped();
        using TestIdentity signer = id;
        string xml = Encoding.UTF8.GetString(signed);
        int at = xml.IndexOf("UnsignedSignatureProperties", StringComparison.Ordinal);
        int open = xml.LastIndexOf('<', at);
        string prefix = xml[(open + 1)..at];
        int close = xml.IndexOf('>', at) + 1;
        xml = xml.Insert(close, $"<{prefix}{element}/>");
        XadesReport r = Verify(Encoding.UTF8.GetBytes(xml), s_kit.Now.AddDays(2), s_kit.Crls(s_kit.Now.AddDays(2)));
        Assert.Equal(XadesStatus.Valid, r.Status);
        XmlCheck check = r.Find("time-stamp-not-checked")!;
        Assert.Equal(XmlCheckStatus.Warning, check.Status);
        Assert.Contains(element, check.Reason);
    }
}
