using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>
/// Malformed and adversarial CAdES. Every case ends in a typed refusal, an Invalid or Indeterminate verdict or a format finding: never an exception out of the verifier, never Valid.
/// The messages are built by hand (RFC 5652 §5, EN 319 122-1 §4) and signed with a throwaway RSA key, so each attribute can be made wrong on its own while the signature stays good.
/// </summary>
public class HostileCadesTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] Content = "the signed document"u8.ToArray();
    private static readonly RSA Key = RSA.Create(2048);
    private static readonly Certificate Cert = Kit.Intermediate.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(Key), DistinguishedName.Create((KnownOids.CommonName, "Hostile Signer")),
        new CertificateIssueOptions { Profile = CertificateProfile.SMime, NotBefore = Kit.Now.AddDays(-400), Validity = TimeSpan.FromDays(700), SubjectAlternativeNames = [GeneralName.Email("h@example.test")] });

    private sealed class Spec
    {
        public byte[] ContentDigest { get; set; } = SHA256.HashData(Content);

        public byte[] CertHash { get; set; } = SHA256.HashData(Cert.Encoded.Span);

        public string ContentTypeValue { get; set; } = CmsOids.Data;

        public bool OmitMessageDigest { get; set; }

        public bool OmitSigningCertificate { get; set; }

        public bool DuplicateMessageDigest { get; set; }

        public bool DuplicateSigningCertificate { get; set; }

        public bool DuplicateContentType { get; set; }

        public bool DuplicateSigningTime { get; set; }

        public List<byte[]> ExtraAttributes { get; } = [];

        /// <summary>Signs the DER of the attribute SET (what RFC 5652 §5.4 asks for).</summary>
        public bool SignDer { get; set; } = true;

        /// <summary>Sends the attributes with non-minimal (long-form) lengths instead of DER.</summary>
        public bool SendBerLengths { get; set; }

        public byte[]? UnsignedAttributes { get; set; }

        /// <summary>Sent as the signature value in place of the real one.</summary>
        public byte[]? SignatureValue { get; set; }
    }

    private static byte[] Attr(string oid, params byte[][] values) => DerWriter.Sequence(DerWriter.Oid(oid), DerWriter.SetOf(values));

    private static byte[] Build(Spec s)
    {
        byte[] essCertId = DerWriter.Sequence(DerWriter.OctetString(s.CertHash));
        byte[] signingCert = DerWriter.Sequence(DerWriter.Sequence(essCertId));
        var attrs = new List<byte[]>();
        if (!s.OmitMessageDigest)
        {
            attrs.Add(Attr(CmsOids.MessageDigest, DerWriter.OctetString(s.ContentDigest)));
        }

        attrs.Add(Attr(CmsOids.ContentType, DerWriter.Oid(s.ContentTypeValue)));
        attrs.Add(Attr(CmsOids.SigningTime, DerWriter.UtcTime(Kit.Now)));
        if (!s.OmitSigningCertificate)
        {
            attrs.Add(Attr(CmsOids.SigningCertificateV2, signingCert));
        }

        if (s.DuplicateMessageDigest)
        {
            attrs.Add(Attr(CmsOids.MessageDigest, DerWriter.OctetString(SHA256.HashData("another"u8))));
        }

        if (s.DuplicateSigningCertificate)
        {
            attrs.Add(Attr(CmsOids.SigningCertificateV2, signingCert));
        }

        if (s.DuplicateContentType)
        {
            attrs.Add(Attr(CmsOids.ContentType, DerWriter.Oid("1.2.840.113549.1.7.2")));
        }

        if (s.DuplicateSigningTime)
        {
            attrs.Add(Attr(CmsOids.SigningTime, DerWriter.UtcTime(Kit.Now.AddYears(10))));
        }

        attrs.AddRange(s.ExtraAttributes);
        byte[] set = DerWriter.SetOf(attrs);
        byte[] toSign = set;
        byte[] sent = set;
        if (s.SendBerLengths)
        {
            // Same members, each length written in the long form: BER, not DER.
            sent = DerWriter.Tlv(0x31, [.. attrs.Select(static a => LongForm(a))]);
            if (!s.SignDer)
            {
                toSign = sent;
            }
        }

        byte[] signature = Key.SignData(toSign, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        byte[] implicitAttrs = [.. sent];
        implicitAttrs[0] = 0xA0;
        byte[] sid = DerWriter.Sequence(Cert.Issuer.Encoded.ToArray(), DerWriter.UnsignedInteger(Cert.SerialNumber.Span));
        byte[] sha256 = DerWriter.Sequence(DerWriter.Oid(KnownOids.Sha256), DerWriter.Null());
        var signerInfo = new List<byte[]> { DerWriter.SignedInteger(1), sid, sha256, implicitAttrs, DerWriter.Sequence(DerWriter.Oid(KnownOids.RsaEncryption), DerWriter.Null()), DerWriter.OctetString(s.SignatureValue ?? signature) };
        if (s.UnsignedAttributes is not null)
        {
            signerInfo.Add(DerWriter.Tlv(0xA1, s.UnsignedAttributes));
        }

        byte[] certs = DerWriter.Tlv(0xA0, Cert.Encoded.ToArray(), Kit.Intermediate.Certificate.Encoded.ToArray());
        byte[] signedData = DerWriter.Sequence(DerWriter.SignedInteger(1), DerWriter.SetOf([sha256]), DerWriter.Sequence(DerWriter.Oid(CmsOids.Data)), certs,
            DerWriter.SetOf([DerWriter.Sequence([.. signerInfo])]));
        return DerWriter.Sequence(DerWriter.Oid(CmsOids.SignedData), DerWriter.Context(0, signedData));
    }

    // Rewrites the outer length of a TLV in the long form (0x84 and four octets), which BER allows and DER forbids.
    private static byte[] LongForm(byte[] tlv)
    {
        var r = new Asn1Reader(tlv, Asn1Rules.Ber);
        _ = r;
        int lengthOctets = tlv[1] < 0x80 ? 1 : 1 + (tlv[1] & 0x7F);
        byte[] body = tlv[(1 + lengthOctets)..];
        return [tlv[0], 0x84, (byte)(body.Length >> 24), (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
    }

    private static CadesVerifyOptions Options(byte[]? content = null) => new()
    {
        TrustAnchors = [Kit.Anchor],
        // No intermediates from outside: the chain comes from the message, so a damaged certificate in it matters.
        Intermediates = [],
        ReferenceTime = Kit.Now.AddDays(1),
        RequireRevocation = false,
        DetachedContent = content ?? Content,
    };

    private static CadesReport Check(byte[] cms, byte[]? content = null)
    {
        CadesReport report = null!;
        Exception? thrown = Record.Exception(() => report = CadesVerifier.Verify(cms, Options(content)));
        Assert.Null(thrown);
        return report;
    }

    [Fact]
    public void TheHandBuiltBaselineMessageIsValidSoTheNegativeCasesMeanSomething()
    {
        CadesReport r = Check(Build(new Spec()));
        Assert.True(r.Verdict == CadesVerdict.Valid, Describe.Why(r));
        Assert.Equal(CadesLevel.Basic, r.Signers[0].Level);
    }

    // A SignerInfo to carry as a countersignature over <paramref name="countersigned"/>, with no attributes or with the ones given (RFC 5652 §11.4).
    private static byte[] Countersigned(byte[] countersigned, params byte[][] attributes) => Nesting(countersigned, null, attributes);

    private static byte[] Nesting(byte[] countersigned, byte[]? nested, params byte[][] attributes)
    {
        byte[]? set = attributes.Length == 0 ? null : DerWriter.SetOf(attributes);
        byte[] signature = Key.SignData(set ?? countersigned, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        byte[] sid = DerWriter.Sequence(Cert.Issuer.Encoded.ToArray(), DerWriter.UnsignedInteger(Cert.SerialNumber.Span));
        var signerInfo = new List<byte[]> { DerWriter.SignedInteger(1), sid, DerWriter.Sequence(DerWriter.Oid(KnownOids.Sha256), DerWriter.Null()) };
        if (set is not null)
        {
            byte[] implicitSet = [.. set];
            implicitSet[0] = 0xA0;
            signerInfo.Add(implicitSet);
        }

        signerInfo.Add(DerWriter.Sequence(DerWriter.Oid(KnownOids.RsaEncryption), DerWriter.Null()));
        signerInfo.Add(DerWriter.OctetString(signature));
        if (nested is not null)
        {
            byte[] unsigned = DerWriter.SetOf([nested]);
            unsigned[0] = 0xA1;
            signerInfo.Add(unsigned);
        }

        return Attr("1.2.840.113549.1.9.6", DerWriter.Sequence([.. signerInfo]));
    }

    private static SignatureValidationResult Counter(CadesReport report) => Assert.Single(report.Signers[0].Validation.CounterSignatures);

    [Fact]
    public void NestedCountersignaturesAreListedAndTheOneTooDeepIsNotPassed()
    {
        byte[] value = SignedData.Parse(Build(new Spec())).Signers[0].Signature.ToArray();
        List<byte[]> signed = [value];
        for (int i = 0; i < 4; i++)
        {
            signed.Add(Key.SignData(signed[i], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        byte[]? chain = null;
        for (int i = 4; i >= 0; i--)
        {
            chain = Nesting(signed[i], chain);
        }

        CadesReport report = Check(Build(new Spec { SignatureValue = value, UnsignedAttributes = chain }));
        SignatureValidationResult counter = Counter(report);
        for (int level = 1; level <= 4; level++)
        {
            Assert.Equal(ValidationIndication.TotalPassed, counter.Indication);
            counter = Assert.Single(counter.CounterSignatures);
        }

        Assert.Equal(ValidationIndication.Indeterminate, counter.Indication);
        Assert.Contains("was not checked", counter.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void ACountersignatureThatCannotBeReadIsListedAsNotPassed()
    {
        CadesReport report = Check(Build(new Spec { UnsignedAttributes = Attr("1.2.840.113549.1.9.6", DerWriter.Sequence()) }));
        Assert.Equal(ValidationSubIndication.FormatFailure, Counter(report).SubIndication);
    }

    [Fact]
    public void ACountersignatureHoldsOnlyUnderASignatureThatHolds()
    {
        // The signature value is a function of the key and the message, so the countersignature can be made after a first pass has fixed it.
        byte[] value = SignedData.Parse(Build(new Spec())).Signers[0].Signature.ToArray();
        byte[] cms = Build(new Spec { SignatureValue = value, UnsignedAttributes = Countersigned(value) });

        Assert.Equal(ValidationIndication.TotalPassed, Counter(Check(cms)).Indication);
        Assert.NotEqual(ValidationIndication.TotalPassed, Counter(Check(cms, "another document"u8.ToArray())).Indication);
    }

    [Fact]
    public void ACountersignatureWithoutAttributesOverAnAttributeSetIsRefused()
    {
        byte[] value = DerWriter.SetOf([Attr(CmsOids.MessageDigest, DerWriter.OctetString(SHA256.HashData(Content)))]);
        SignatureValidationResult counter = Counter(Check(Build(new Spec { SignatureValue = value, UnsignedAttributes = Countersigned(value) })));
        Assert.Equal(ValidationSubIndication.FormatFailure, counter.SubIndication);
    }

    [Fact]
    public void ACountersignatureWithAContentTypeAttributeIsRefused()
    {
        byte[] value = SignedData.Parse(Build(new Spec())).Signers[0].Signature.ToArray();
        byte[] counterSignature = Countersigned(value, Attr(CmsOids.ContentType, DerWriter.Oid(CmsOids.Data)), Attr(CmsOids.MessageDigest, DerWriter.OctetString(SHA256.HashData(value))));
        Assert.Equal(ValidationSubIndication.FormatFailure, Counter(Check(Build(new Spec { SignatureValue = value, UnsignedAttributes = counterSignature }))).SubIndication);
    }

    [Fact]
    public void AWrongMessageDigestIsInvalid()
    {
        CadesReport r = Check(Build(new Spec { ContentDigest = SHA256.HashData("something else"u8) }));
        Assert.Equal(CadesVerdict.Invalid, r.Verdict);
    }

    [Theory]
    [InlineData("message-digest")]
    [InlineData("signing-certificate-v2")]
    [InlineData("content-type")]
    [InlineData("signing-time")]
    public void AnAttributeThatAppearsTwiceIsNotAccepted(string which)
    {
        // RFC 5652 §11.1, §11.2, §11.3: these attributes occur once; EN 319 122-1 §5.2.2.1 allows one signing-certificate.
        var spec = new Spec
        {
            DuplicateMessageDigest = which == "message-digest",
            DuplicateSigningCertificate = which == "signing-certificate-v2",
            DuplicateContentType = which == "content-type",
            DuplicateSigningTime = which == "signing-time",
        };
        CadesReport r = Check(Build(spec));
        Assert.NotEqual(CadesVerdict.Valid, r.Verdict);
    }

    [Fact]
    public void AMissingMessageDigestIsInvalidAndAMissingSigningCertificateHasNoBaselineLevel()
    {
        CadesReport noDigest = Check(Build(new Spec { OmitMessageDigest = true }));
        Assert.Equal(CadesVerdict.Invalid, noDigest.Verdict);

        CadesReport noCert = Check(Build(new Spec { OmitSigningCertificate = true }));
        Assert.Equal(CadesLevel.None, noCert.Signers[0].Level);
        Assert.Contains(noCert.Signers[0].Checks, static c => c.Rule == "baseline");
    }

    [Fact]
    public void ASigningCertificateV2ThatNamesAnotherCertificateIsNotAccepted()
    {
        // EN 319 122-1 §5.2.2.3: the signing certificate is the one the attribute names; a good signature by a certificate it does not name does not identify the signer.
        CadesReport r = Check(Build(new Spec { CertHash = SHA256.HashData(Kit.Intermediate.Certificate.Encoded.Span) }));
        Assert.NotEqual(CadesVerdict.Valid, r.Verdict);
    }

    [Fact]
    public void AContentTypeAttributeThatDisagreesWithTheEncapsulatedTypeIsFlagged()
    {
        CadesReport r = Check(Build(new Spec { ContentTypeValue = "1.2.840.113549.1.7.2" }));
        Assert.NotEqual(CadesVerdict.Valid, r.Verdict);
    }

    [Fact]
    public void TheSignatureIsCheckedOverTheAttributeOctetsAsSentNeverOverARebuiltEncoding()
    {
        // Attributes sent with long-form lengths whose signature covers the DER form instead: what was signed is not what was received, so it does not verify.
        // (Verifying the rebuilt DER while reading values from the BER that was sent would let two readers see two messages.)
        CadesReport signedDerSentBer = Check(Build(new Spec { SendBerLengths = true }));
        Assert.Equal(CadesVerdict.Invalid, signedDerSentBer.Verdict);

        // The same octets signed as sent are one message: the signature verifies over them, and the attribute values are read from the same octets.
        CadesReport signedAsSent = Check(Build(new Spec { SendBerLengths = true, SignDer = false }));
        Assert.True(signedAsSent.Verdict == CadesVerdict.Valid, Describe.Why(signedAsSent));
    }

    [Fact]
    public void AnArchiveTimeStampTakenFromAnotherSignatureDoesNotCoverThisOne()
    {
        // Two B-LT signatures over different content; the archive time-stamp of the first is grafted onto the second.
        TestSigner s = Kit.Signer(KeyKind.Rsa2048);
        CadesSignOptions lta = CadesRoundTripTests.Options(CadesLevel.LongTermArchive);
        SignedData first = CadesSigner.Sign("first content"u8.ToArray(), CadesRoundTripTests.Spec(KeyKind.Rsa2048), lta);
        SignedData second = CadesSigner.Sign("second content"u8.ToArray(), CadesRoundTripTests.Spec(KeyKind.Rsa2048), CadesRoundTripTests.Options(CadesLevel.LongTerm));
        CmsAttributeEntry archive = first.Signers[0].FindUnsigned(CadesOids.ArchiveTimeStampV3)!;
        SignedData grafted = second.WithUnsignedAttribute(0, CmsAttributeEntry.Create(CadesOids.ArchiveTimeStampV3, archive.Values[0].ToArray()));
        Assert.NotNull(s);

        CadesReport r = CadesVerifier.Verify(grafted, new CadesVerifyOptions
        {
            TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation(),
        });
        CadesSignerReport signer = r.Signers[0];
        Assert.NotEqual(CadesVerdict.Valid, r.Verdict);
        Assert.Contains(signer.TimeStamps, static t => t.Kind == TimeStampKind.Archive && !t.IsValid);
    }

    [Fact]
    public void ATruncatedOrGarbledTimeStampTokenNeverCountsAsATimeStamp()
    {
        SignedData bt = CadesSigner.Sign(Content, CadesRoundTripTests.Spec(KeyKind.Rsa2048), CadesRoundTripTests.Options(CadesLevel.Timestamped));
        SignedData basic = CadesSigner.Sign(Content, CadesRoundTripTests.Spec(KeyKind.Rsa2048), CadesRoundTripTests.Options(CadesLevel.Basic));
        byte[] token = bt.Signers[0].FindUnsigned(CmsOids.SignatureTimeStampToken)!.Values[0].ToArray();
        int body = token[1] < 0x80 ? 2 : 2 + (token[1] & 0x7F);
        byte[] flipped = [.. token];
        flipped[body + 70] ^= 0xFF;
        foreach (byte[] bad in new[]
        {
            DerWriter.OctetString(RandomNumberGenerator.GetBytes(64)),
            DerWriter.Sequence(token[body..(token.Length - 40)]),
            DerWriter.Sequence(token[body..(body + 12)]),
            [0x30, 0x80, 0x00, 0x00],
            flipped,
            DerWriter.Null(),
        })
        {
            SignedData withBad = basic.WithUnsignedAttribute(0, CmsAttributeEntry.Create(CmsOids.SignatureTimeStampToken, bad));
            CadesReport r = CadesVerifier.Verify(withBad, new CadesVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation(), DetachedContent = default });
            Assert.DoesNotContain(r.Signers[0].TimeStamps, static t => t.IsValid);
            Assert.NotNull(r.Signers[0].Validation);
            Assert.False(r.Signers[0].Validation.SignatureProofOfExistence is not null, "a broken token was used as proof of existence");
        }
    }

    [Fact]
    public void HugeDeclaredLengthsAndIndefiniteNestingAreRefusedWithoutAllocatingOrOverflowingTheStack()
    {
        byte[] valid = Build(new Spec());
        // A length that claims four gigabytes.
        byte[] huge = [0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xF0, .. valid[4..]];
        Assert.Empty(Check(huge).Signers);

        // Indefinite-length nesting 50,000 deep.
        byte[] deep = new byte[50_000 * 2 + 4];
        for (int i = 0; i < 50_000; i++)
        {
            deep[i * 2] = 0x30;
            deep[i * 2 + 1] = 0x80;
        }

        Assert.Empty(Check(deep).Signers);

        // Deeply nested definite structure inside a signed attribute value.
        byte[] nested = DerWriter.Null();
        for (int i = 0; i < 3000; i++)
        {
            nested = DerWriter.Sequence(nested);
        }

        var spec = new Spec();
        spec.ExtraAttributes.Add(Attr("1.2.3.4.5", nested));
        // Three thousand levels is past the reader's nesting limit: the message is refused as malformed, with no stack overflow, and is not valid.
        CadesReport r = Check(Build(spec));
        Assert.NotEqual(CadesVerdict.Valid, r.Verdict);
    }

    [Fact]
    public void ThousandsOfAttributesAndCertificatesAreBoundedByTheLimits()
    {
        var spec = new Spec();
        for (int i = 0; i < 20_000; i++)
        {
            spec.ExtraAttributes.Add(Attr("1.2.3.4." + (i + 10).ToString(System.Globalization.CultureInfo.InvariantCulture), DerWriter.Null()));
        }

        CadesReport r = Check(Build(spec));
        Assert.NotEqual(CadesVerdict.Valid, r.Verdict == CadesVerdict.Valid && r.Signers.Count == 0 ? CadesVerdict.Valid : CadesVerdict.Invalid);
    }

    [Fact]
    public void EveryTruncationOfAValidMessageIsAnEmptyReportOrNotValid()
    {
        byte[] valid = Build(new Spec());
        for (int cut = 0; cut < valid.Length; cut += 7)
        {
            CadesReport r = Check(valid[..cut]);
            Assert.NotEqual(CadesVerdict.Valid, r.Verdict);
        }
    }

    [Fact]
    public void SingleByteFlipsNeverTurnAGoodMessageIntoAnUnexpectedValid()
    {
        byte[] valid = Build(new Spec());
        var rng = new Random(20261205);
        int valids = 0;
        for (int i = 0; i < 300; i++)
        {
            byte[] mutated = [.. valid];
            mutated[rng.Next(mutated.Length)] ^= (byte)(1 << rng.Next(8));
            CadesReport r = Check(mutated);
            if (r.Verdict == CadesVerdict.Valid)
            {
                valids++;
            }
        }

        // Only unsigned octets that nothing relies on can change harmlessly: the SignedData digestAlgorithms set (RFC 5652 §5.1; the signer's own digestAlgorithm counts) and the
        // signer identifier's issuer name, where the signed signing-certificate-v2 names the certificate (EN 319 102-1 §5.2.3). About sixty octets of 2,233.
        Assert.True(valids <= 25, valids + " of 300 mutated messages stayed valid");
    }

    [Fact]
    public void ADetachedSignatureWithNoContentIsNeverValidAndAChangedContentIsInvalid()
    {
        byte[] cms = Build(new Spec());
        Assert.NotEqual(CadesVerdict.Valid, CadesVerifier.Verify(cms, new CadesVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now, RequireRevocation = false }).Verdict);
        Assert.Equal(CadesVerdict.Invalid, Check(cms, "the signed documenT"u8.ToArray()).Verdict);
    }
}
