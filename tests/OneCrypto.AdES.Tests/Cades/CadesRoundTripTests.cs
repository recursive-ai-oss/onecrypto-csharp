using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

public class CadesRoundTripTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] Content = "The quick brown fox signs a document."u8.ToArray();

    internal static CadesSignOptions Options(CadesLevel level, bool detached = false, Action<CadesSignOptions>? _ = null) => new()
    {
        Level = level,
        SigningTime = Kit.Now,
        Detached = detached,
        Certificates = Kit.Chain,
        Timestamp = level >= CadesLevel.Timestamped ? Kit.Tsa(Kit.Now) : null,
        ValidationData = level >= CadesLevel.LongTerm ? Kit.Validation(Kit.Now, Revocation()) : null,
        MimeType = "text/plain",
        ContentDescription = "a fox",
        CommitmentTypes = [CadesOids.ProofOfApproval],
    };

    internal static RevocationData Revocation()
    {
        TestSigner s = Kit.Signer(KeyKind.Rsa2048);
        return AdesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, s.Certificate, Kit.TsaCertificate));
    }

    internal static CmsSignerSpec Spec(KeyKind kind)
    {
        TestSigner s = Kit.Signer(kind);
        return new CmsSignerSpec { Certificate = s.Certificate, Key = s.Key };
    }

    [Theory]
    [InlineData(KeyKind.Rsa2048)]
    [InlineData(KeyKind.P256)]
    [InlineData(KeyKind.Ed25519)]
    [InlineData(KeyKind.MlDsa65)]
    public void BasicSignatureCarriesTheRequiredAttributesAndVerifies(KeyKind kind)
    {
        SignedData cms = CadesSigner.Sign(Content, Spec(kind), Options(CadesLevel.Basic));
        SignerInfo si = cms.Signers[0];
        Assert.Equal(CadesLevel.Basic, CadesReader.LevelOf(cms, si));
        Assert.NotNull(si.FindSigned(CmsOids.ContentType));
        Assert.NotNull(si.FindSigned(CmsOids.MessageDigest));
        Assert.NotNull(si.FindSigned(CmsOids.SigningTime));
        Assert.NotNull(si.FindSigned(CmsOids.SigningCertificateV2));
        Assert.NotNull(si.FindSigned(CadesOids.ContentHints));
        Assert.NotNull(si.FindSigned(CadesOids.MimeType));
        Assert.NotNull(si.FindSigned(CadesOids.CommitmentType));
        Assert.Null(si.UnsignedAttributes);

        CadesReport report = CadesVerifier.Verify(cms, Kit.Verify(Kit.Now, Revocation()));
        Assert.True(report.Verdict == CadesVerdict.Valid, Describe.Why(report));
        Assert.Equal(Content, cms.EncapsulatedContent.ToArray());
    }

    [Fact]
    public void ViewCarriesTheReferenceTheSignedBytesAndTheSigningCertificate()
    {
        SignedData cms = CadesSigner.Sign(Content, Spec(KeyKind.Rsa2048), Options(CadesLevel.Basic));
        SignatureValidationInput input = Assert.Single(CadesReader.ToValidationInputs(cms));
        Assert.Equal(SignatureFormat.CAdES, input.Format);
        Assert.Equal("CAdES-B-B", input.ClaimedLevel);
        SignedDataReference r = Assert.Single(input.References);
        Assert.Equal(SHA256.HashData(Content), r.ComputedDigest.ToArray());
        Assert.Equal(r.DeclaredDigest.ToArray(), r.ComputedDigest.ToArray());
        Assert.Equal(cms.Signers[0].SignedAttributesToVerify(), input.Signature.SignedBytes.ToArray());
        Assert.NotNull(input.SigningCertificate);
        Assert.Equal(SHA256.HashData(Kit.Signer(KeyKind.Rsa2048).Certificate.Encoded.Span), input.SigningCertificate!.CertificateDigest.ToArray());
        Assert.Equal(Kit.Now.ToUnixTimeSeconds(), input.ClaimedSigningTime!.Value.ToUnixTimeSeconds());
    }

    [Fact]
    public void DetachedSignatureWithoutContentIsUnresolvedNeverGuessed()
    {
        SignedData cms = CadesSigner.Sign(Content, Spec(KeyKind.P256), Options(CadesLevel.Basic, detached: true));
        Assert.False(cms.HasEncapsulatedContent);
        SignedDataReference missing = Assert.Single(CadesReader.ToValidationInputs(cms)[0].References);
        Assert.NotNull(missing.UnresolvedReason);
        Assert.True(missing.ComputedDigest.IsEmpty);
        Assert.Equal(CadesVerdict.Indeterminate, CadesVerifier.Verify(cms, Kit.Verify(Kit.Now, Revocation())).Verdict);

        CadesVerifyOptions withContent = Kit.Verify(Kit.Now, Revocation());
        var good = new CadesVerifyOptions { TrustAnchors = withContent.TrustAnchors, Intermediates = withContent.Intermediates, Revocation = withContent.Revocation, ReferenceTime = Kit.Now, DetachedContent = Content };
        { CadesReport rr = CadesVerifier.Verify(cms, good); Assert.True(rr.Verdict == CadesVerdict.Valid, Describe.Why(rr)); }
        var bad = new CadesVerifyOptions { TrustAnchors = withContent.TrustAnchors, Intermediates = withContent.Intermediates, Revocation = withContent.Revocation, ReferenceTime = Kit.Now, DetachedContent = Content.Concat(new byte[] { 1 }).ToArray() };
        Assert.Equal(CadesVerdict.Invalid, CadesVerifier.Verify(cms, bad).Verdict);
    }

    [Theory]
    [InlineData(CadesLevel.Timestamped, CadesValidationForm.SignedDataFields)]
    [InlineData(CadesLevel.LongTerm, CadesValidationForm.SignedDataFields)]
    [InlineData(CadesLevel.LongTerm, CadesValidationForm.Attributes)]
    [InlineData(CadesLevel.LongTermArchive, CadesValidationForm.SignedDataFields)]
    [InlineData(CadesLevel.LongTermArchive, CadesValidationForm.Attributes)]
    public void LevelsAreReachedAndVerify(CadesLevel level, CadesValidationForm form)
    {
        CadesSignOptions o = Options(level);
        if (o.ValidationData is { } vd)
        {
            o = new CadesSignOptions
            {
                Level = level, SigningTime = o.SigningTime, Certificates = o.Certificates, Timestamp = o.Timestamp, MimeType = o.MimeType,
                ValidationData = new CadesValidationData { TrustAnchors = vd.TrustAnchors, Intermediates = vd.Intermediates, Revocation = vd.Revocation, ReferenceTime = vd.ReferenceTime, Form = form },
            };
        }

        SignedData cms = CadesSigner.Sign(Content, Spec(KeyKind.Rsa2048), o);
        Assert.Equal(level, CadesReader.LevelOf(cms, cms.Signers[0]));
        if (level >= CadesLevel.LongTerm)
        {
            if (form == CadesValidationForm.SignedDataFields)
            {
                Assert.True(cms.RevocationElements.Any(static e => e.Span[0] == 0xA1), "OCSP responses in crls as other-format");
                Assert.True(cms.RevocationElements.Any(static e => e.Span[0] == 0x30), "CRLs in crls");
                Assert.Equal(5, cms.Version);
            }
            else
            {
                Assert.NotNull(cms.Signers[0].FindUnsigned(CadesOids.CertificateValues));
                Assert.NotNull(cms.Signers[0].FindUnsigned(CadesOids.RevocationValues));
            }
        }

        // Re-read from the encoded form, as a verifier would.
        CadesReport report = CadesVerifier.Verify(cms.Encoded, Kit.Verify(Kit.Now.AddDays(1), level == CadesLevel.Timestamped ? Revocation() : null));
        CadesSignerReport sr = Assert.Single(report.Signers);
        Assert.Equal(level, sr.Level);
        Assert.True(sr.TimeStamps.All(static t => t.IsValid), string.Join("; ", sr.TimeStamps.SelectMany(static t => t.Checks).Where(static c => c.Status == CmsCheckStatus.Failed).Select(static c => c.Rule + ": " + c.Reason)));
        Assert.True(sr.Verdict == CadesVerdict.Valid, Describe.Why(sr));
    }

    [Fact]
    public void ArchiveTimeStampIsRenewedAndTheLatestCoversTheEarlier()
    {
        CadesSignOptions o = Options(CadesLevel.LongTermArchive);
        SignedData lta = CadesSigner.Sign(Content, Spec(KeyKind.P256), o);
        var renew = new CadesAugmentOptions
        {
            Timestamp = Kit.Tsa(Kit.Now.AddDays(30)),
            ValidationData = Kit.Validation(Kit.Now.AddDays(30), AdesKit.Merge(Revocation(), Kit.Crls(Kit.Now.AddDays(30)))),
            RenewArchiveTimeStamp = true,
        };
        SignedData twice = CadesAugmenter.Augment(lta, renew);
        CmsAttributeEntry ats = twice.Signers[0].FindUnsigned(CadesOids.ArchiveTimeStampV3)!;
        Assert.Equal(2, twice.Signers[0].UnsignedAttributes!.Count(static a => a.Oid == CadesOids.ArchiveTimeStampV3) + 0 * ats.Values.Count);

        // Without the renewal flag a signature that already has one is left alone.
        SignedData same = CadesAugmenter.Augment(lta, new CadesAugmentOptions { Timestamp = renew.Timestamp, ValidationData = renew.ValidationData });
        Assert.Same(lta, same);

        CadesSignerReport sr = Assert.Single(CadesVerifier.Verify(twice, Kit.Verify(Kit.Now.AddDays(31))).Signers);
        Assert.Equal(2, sr.Input.TimeStamps.Count(static t => t.Kind == TimeStampKind.Archive));
        Assert.True(sr.TimeStamps.All(static t => t.IsValid), string.Join("; ", sr.TimeStamps.SelectMany(static t => t.Checks).Where(static c => c.Status == CmsCheckStatus.Failed).Select(static c => c.Rule + ": " + c.Reason)));
        Assert.True(sr.Verdict == CadesVerdict.Valid, Describe.Why(sr));
    }

    [Fact]
    public void TamperingBreaksTheVerdict()
    {
        SignedData lta = CadesSigner.Sign(Content, Spec(KeyKind.Rsa2048), Options(CadesLevel.LongTermArchive));
        byte[] der = lta.Encoded.ToArray();

        // The signed content.
        byte[] bad = (byte[])der.Clone();
        int at = bad.AsSpan().IndexOf(Content);
        Assert.True(at > 0);
        bad[at] ^= 1;
        Assert.Equal(CadesVerdict.Invalid, CadesVerifier.Verify(bad, Kit.Verify(Kit.Now.AddDays(1))).Verdict);

        // A certificate the archive time-stamp covers: replaced by another of the same length, so the index no longer resolves.
        SignedData parsed = SignedData.Parse(der);
        ReadOnlyMemory<byte> cert = parsed.CertificateElements[^1];
        byte[] bad2 = (byte[])der.Clone();
        int cat = bad2.AsSpan().IndexOf(cert.Span);
        Assert.True(cat > 0);
        bad2[cat + cert.Length - 3] ^= 1;
        CadesSignerReport sr = Assert.Single(CadesVerifier.Verify(bad2, Kit.Verify(Kit.Now.AddDays(1))).Signers);
        Assert.NotEqual(CadesVerdict.Valid, sr.Verdict);
    }

    [Fact]
    public void TwoPhaseSigningThenAugmenting()
    {
        TestSigner s = Kit.Signer(KeyKind.P256);
        PreparedSignedData state = CadesSigner.Prepare(Content, new CmsSignerSpec { Certificate = s.Certificate, SignatureSpec = SignatureSpec.Ecdsa(HashAlgorithmName.SHA256) }, Options(CadesLevel.Basic));
        PreparedSignedData restored = PreparedSignedData.Decode(state.Encode());
        byte[] sig = Sign(s, restored);
        SignedData cms = restored.Complete(sig);
        Assert.Equal(CadesLevel.Basic, CadesReader.LevelOf(cms, cms.Signers[0]));
        SignedData lta = CadesAugmenter.Augment(cms, new CadesAugmentOptions { Timestamp = Kit.Tsa(Kit.Now), ValidationData = Kit.Validation(Kit.Now, Revocation()) });
        Assert.Equal(CadesLevel.LongTermArchive, CadesReader.LevelOf(lta, lta.Signers[0]));
        { CadesReport rr = CadesVerifier.Verify(lta, Kit.Verify(Kit.Now.AddDays(1))); Assert.True(rr.Verdict == CadesVerdict.Valid, Describe.Why(rr)); }
    }

    private static byte[] Sign(TestSigner s, PreparedSignedData state)
    {
        PreparedSignature p = state.Signatures[0];
        return p.SignWith(s.Key);
    }
}
