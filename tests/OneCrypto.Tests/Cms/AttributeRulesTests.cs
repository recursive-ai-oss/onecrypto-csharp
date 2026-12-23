using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace OneCrypto.Tests.Cms;

/// <summary>When signed and authenticated attributes may be left out (RFC 5652 §5.3, §9.1), countersignatures (§11.4) and single-valued attributes (RFC 6211 §2).</summary>
public class AttributeRulesTests
{
    private const string Tst = "1.2.840.113549.1.9.16.1.4";
    private static readonly byte[] Content = "content of the message"u8.ToArray();

    private static SignerKit Key => CmsKeys.Get(SigKind.P256);

    private static CmsSignerSpec Spec(bool attributes) => Key.Spec(b => b.SignedAttributes = attributes);

    private static byte[] AttributeSet(params (string Oid, byte[] Value)[] attributes) =>
        DerWriter.Set([.. attributes.Select(static a => DerWriter.Sequence(DerWriter.Oid(a.Oid), DerWriter.Set(a.Value)))]);

    private static byte[] DigestAttributeSet() => AttributeSet((CmsOids.MessageDigest, DerWriter.OctetString(SHA256.HashData(Content))));

    // A SignerInfo with its signed attributes taken out, and those attributes as a SET.
    private static (byte[] SignerInfo, byte[] Attributes) WithoutAttributes(SignerInfo s) =>
        (SignerInfo.Encode(s.Version, s.Identifier, s.DigestAlgorithm.Encoded.ToArray(), null, s.SignatureAlgorithm.Encoded.ToArray(), s.Signature.ToArray(), null),
         DerWriter.Retag(s.SignedAttributesEncoded.ToArray(), 0x31));

    private static byte[] Message(string type, byte[]? content, params byte[][] signerInfos) =>
        DerWriter.Sequence(DerWriter.Oid(CmsOids.SignedData), DerWriter.Context(0, DerWriter.Sequence(
            DerWriter.SignedInteger(type == CmsOids.Data ? 1 : 3),
            DerWriter.Set(DerWriter.Sequence(DerWriter.Oid(KnownOids.Sha256))),
            DerWriter.Sequence(DerWriter.Oid(type), content is null ? [] : DerWriter.Context(0, DerWriter.OctetString(content))),
            DerWriter.Retag(DerWriter.SetOf([Key.Certificate.Encoded.ToArray()]), 0xA0),
            DerWriter.Set(signerInfos))));

    [Theory]
    [InlineData(CmsOids.Data)]
    [InlineData(Tst)]
    public async Task SignedAttributesSentAsContentAreNotAccepted(string type)
    {
        SignedData genuine = SignedData.Create(Content, [Spec(true)]);
        (byte[] si, byte[] set) = WithoutAttributes(genuine.Signers[0]);
        byte[] attached = Message(type, set, si);
        byte[] detached = Message(type, null, si);

        Assert.False(SignedData.Parse(attached).Verify().IsValid);
        Assert.Equal(CmsCheckStatus.Failed, SignedData.Parse(attached).Verify().Signers[0].Find("attributes")!.Status);
        Assert.False(SignedData.Parse(detached).Verify(set).IsValid);
        Assert.False(SignedData.Parse(detached).Verify(new MemoryStream(set)).IsValid);
        Assert.False((await SignedData.Parse(detached).VerifyAsync(new MemoryStream(set), cancellationToken: TestContext.Current.CancellationToken)).IsValid);
        Assert.False(SignedData.VerifyStream(new MemoryStream(attached)).IsValid);
        Assert.False((await SignedData.VerifyStreamAsync(new MemoryStream(attached), cancellationToken: TestContext.Current.CancellationToken)).IsValid);
    }

    [Fact]
    public void TypesOtherThanDataNeedSignedAttributes()
    {
        SignedData data = SignedData.Create(Content, [Spec(false)]);
        byte[] relabelled = Message(Tst, Content, data.Signers[0].Encoded.ToArray());
        Assert.True(data.Verify().IsValid);
        Assert.Equal(CmsCheckStatus.Failed, SignedData.Parse(relabelled).Verify().Signers[0].Find("attributes")!.Status);
        Assert.Equal(VerificationOutcome.Invalid, SignedData.VerifyStream(new MemoryStream(relabelled)).Outcome);
        var options = new SignedDataOptions { ContentType = Tst };
        Assert.Throws<ArgumentException>(() => SignedData.Create(Content, [Spec(false)], options));
        Assert.Throws<ArgumentException>(() => SignedData.Prepare(Content, [Spec(false)], CmsKeys.SigningTime, options));
    }

    public static TheoryData<byte[]> AttributeSets()
    {
        byte[] definite = DigestAttributeSet();
        byte[] full = AttributeSet((CmsOids.ContentType, DerWriter.Oid(CmsOids.Data)), (CmsOids.MessageDigest, DerWriter.OctetString(new byte[32])));
        byte[] indefinite = [0x31, 0x80, .. definite.AsSpan(2), 0, 0];
        return new TheoryData<byte[]> { definite, full, indefinite };
    }

    [Theory]
    [MemberData(nameof(AttributeSets))]
    public void AnAttributeSetIsNotSignedOrAcceptedWithoutAttributes(byte[] set)
    {
        Assert.Throws<ArgumentException>(() => SignedData.Create(set, [Spec(false)]));
        Assert.Throws<ArgumentException>(() => SignedData.Create(set, [Spec(false)], new SignedDataOptions { Detached = true }));
        Assert.Throws<ArgumentException>(() => SignedData.Prepare(set, [Spec(false)], CmsKeys.SigningTime));
        Assert.True(SignedData.Create(set, [Spec(true)]).Verify().IsValid);

        // As another implementation might have made it.
        byte[] signature = Key.Signer.Sign(set);
        SignedData template = SignedData.Create(Content, [Spec(false)]);
        SignerInfo s = template.Signers[0];
        byte[] message = Message(CmsOids.Data, set, SignerInfo.Encode(s.Version, s.Identifier, s.DigestAlgorithm.Encoded.ToArray(), null, s.SignatureAlgorithm.Encoded.ToArray(), signature, null));
        SignerReport report = SignedData.Parse(message).Verify().Signers[0];
        Assert.Equal(CmsCheckStatus.Passed, report.Find("signature")!.Status);
        Assert.Equal(CmsCheckStatus.Failed, report.Find("attributes")!.Status);
        Assert.False(report.IsValid);
    }

    public static TheoryData<byte[]> OrdinaryContent()
    {
        byte[] set = DigestAttributeSet();
        return new TheoryData<byte[]>
        {
            Array.Empty<byte>(),
            "1 is a digit"u8.ToArray(),
            AttributeSet((CmsOids.ContentType, DerWriter.Oid(CmsOids.Data))),
            DerWriter.Set(DerWriter.OctetString(set)),
            DerWriter.Retag((byte[])set.Clone(), 0x30),
            new byte[] { 0x31, 0 },
            set[..^1],
        };
    }

    [Theory]
    [MemberData(nameof(OrdinaryContent))]
    public void OtherContentIsSignedAndVerifiedWithoutAttributes(byte[] content) =>
        Assert.True(SignedData.Create(content, [Spec(false)]).Verify().IsValid);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AGenuineCountersignatureHolds(bool attributes)
    {
        SignedData sd = SignedData.Create(Content, [Spec(true)]);
        SignedData countered = sd.WithUnsignedAttribute(0, SignedData.CreateCountersignature(sd.Signers[0], Spec(attributes)));
        SignedDataReport report = countered.Verify();
        Assert.True(report.IsValid);
        Assert.Equal(CmsCheckStatus.Passed, report.Signers[0].Countersignatures[0].Find("countersigned-signature")!.Status);
    }

    [Fact]
    public void ACountersignatureOverASignatureThatDoesNotHoldIsNotGood()
    {
        SignedData sd = SignedData.Create(Content, [Spec(true)]);
        CmsAttributeEntry counter = SignedData.CreateCountersignature(sd.Signers[0], Spec(true));
        SignedData countered = sd.WithUnsignedAttribute(0, counter);
        SignedData nested = countered.WithUnsignedAttribute(0, counter);
        byte[] bad = nested.Encoded.ToArray();
        bad[bad.AsSpan().IndexOf(Content)] ^= 1;
        foreach (SignerReport c in SignedData.Parse(bad).Verify().Signers[0].Countersignatures)
        {
            Assert.False(c.IsValid);
            Assert.Equal(CmsCheckStatus.Passed, c.Find("signature")!.Status);
            Assert.Equal(CmsCheckStatus.Failed, c.Find("countersigned-signature")!.Status);
        }
    }

    [Fact]
    public void ACountersignatureOverASignatureThatWasNotCheckedIsNotGood()
    {
        SignedData sd = SignedData.Create(Content, [Spec(false)]);
        SignedData countered = sd.WithUnsignedAttribute(0, SignedData.CreateCountersignature(sd.Signers[0], Spec(true)));
        SignerReport signer = SignedData.VerifyStream(new MemoryStream(countered.Encoded.ToArray())).Signers[0];
        SignerReport counter = signer.Countersignatures[0];
        Assert.Equal(CmsCheckStatus.Unsupported, counter.Find("countersigned-signature")!.Status);
        Assert.False(counter.IsValid);
    }

    [Fact]
    public void ASignatureValueThatIsAnAttributeSetIsNotCountersignedWithoutAttributes()
    {
        SignedData sd = SignedData.Create(Content, [Spec(true)]);
        SignerInfo s = sd.Signers[0];
        byte[] message = Message(CmsOids.Data, Content, SignerInfo.Encode(s.Version, s.Identifier, s.DigestAlgorithm.Encoded.ToArray(),
            DerWriter.Retag(s.SignedAttributesEncoded.ToArray(), 0xA0), s.SignatureAlgorithm.Encoded.ToArray(), DigestAttributeSet(), null));
        SignerInfo odd = SignedData.Parse(message).Signers[0];
        Assert.Throws<ArgumentException>(() => SignedData.CreateCountersignature(odd, Spec(false)));
    }

    public static TheoryData<byte[][]> BadAlgorithmProtections()
    {
        byte[] sha256 = DerWriter.Sequence(DerWriter.Oid(KnownOids.Sha256));
        byte[] signature = DerWriter.Retag(DerWriter.Sequence(DerWriter.Oid(KnownOids.EcdsaSha256)), 0xA1);
        byte[] mac = DerWriter.Retag(DerWriter.Sequence(DerWriter.Oid(CmsOids.HmacSha256)), 0xA2);
        byte[] good = DerWriter.Sequence(sha256, signature);
        return new TheoryData<byte[][]> { new byte[][] { good, good }, new byte[][] { DerWriter.Sequence(sha256, signature, mac) }, new byte[][] { DerWriter.Sequence(sha256) } };
    }

    [Theory]
    [MemberData(nameof(BadAlgorithmProtections))]
    public void AlgorithmProtectionHasOneValueNamingOneAlgorithmPair(byte[][] values)
    {
        byte[] attribute = DerWriter.Sequence(DerWriter.Oid(CmsOids.CmsAlgorithmProtection), DerWriter.Set(values));
        Assert.False(VerifyWithSigned(attribute).IsValid);
    }

    [Theory]
    [InlineData(CmsOids.CmsAlgorithmProtection)]
    [InlineData(CmsOids.ContentType)]
    [InlineData(CmsOids.MessageDigest)]
    [InlineData(CmsOids.SigningTime)]
    [InlineData(CmsOids.SigningCertificateV2)]
    public void AnAttributeWithoutAValueIsReportedNotThrown(string oid) =>
        Assert.False(VerifyWithSigned(DerWriter.Sequence(DerWriter.Oid(oid), DerWriter.Set())).IsValid);

    // Signs a message carrying the given attribute; an attribute type the builder also writes then appears twice, so content-type and
    // message-digest are left to the attribute alone.
    private static SignedDataReport VerifyWithSigned(byte[] attribute)
    {
        var extra = new List<byte[]> { attribute };
        string oid = new Asn1Reader(attribute, Asn1Rules.Ber).ReadSequence().ReadObjectIdentifier();
        foreach ((string type, byte[] value) in new[] { (CmsOids.ContentType, DerWriter.Oid(CmsOids.Data)), (CmsOids.MessageDigest, DerWriter.OctetString(SHA256.HashData(Content))) })
        {
            if (type != oid)
            {
                extra.Add(DerWriter.Sequence(DerWriter.Oid(type), DerWriter.Set(value)));
            }
        }

        byte[] set = DerWriter.SetOf(extra);
        SignerInfo s = SignedData.Create(Content, [Spec(false)]).Signers[0];
        byte[] message = Message(CmsOids.Data, Content, SignerInfo.Encode(s.Version, s.Identifier, s.DigestAlgorithm.Encoded.ToArray(),
            DerWriter.Retag(set, 0xA0), s.SignatureAlgorithm.Encoded.ToArray(), Key.Signer.Sign(set), null));
        return SignedData.Parse(message).Verify();
    }

    [Theory]
    [InlineData(CmsOids.Data)]
    [InlineData(Tst)]
    public void AuthenticatedAttributesSentAsContentAreNotAccepted(string type)
    {
        byte[] kek = RandomNumberGenerator.GetBytes(32);
        AuthenticatedData genuine = AuthenticatedData.Create(Content, [CmsRecipient.KeyEncryptionKey(kek, new byte[] { 1 })]);
        using var key = CmsDecryptionKey.FromKeyEncryptionKey(kek, [1]);
        Assert.True(genuine.Verify(key).IsValid);

        (byte[] head, byte[] set, byte[] tag) = Parts(genuine);
        byte[] attached = Authenticated(head, type, set, tag);
        Assert.False(AuthenticatedData.Parse(attached).Verify(key).IsValid);
        Assert.False(AuthenticatedData.Parse(Authenticated(head, type, null, tag)).Verify(key, set).IsValid);
    }

    [Fact]
    public void AuthenticatedDataWithoutAttributesIsOnlyWrittenForOrdinaryData()
    {
        byte[] kek = RandomNumberGenerator.GetBytes(32);
        CmsRecipient[] to = [CmsRecipient.KeyEncryptionKey(kek, new byte[] { 1 })];
        var bare = new AuthenticatedDataOptions { AuthenticatedAttributes = false };
        using var key = CmsDecryptionKey.FromKeyEncryptionKey(kek, [1]);
        Assert.True(AuthenticatedData.Create(Content, to, bare).Verify(key).IsValid);
        Assert.Throws<ArgumentException>(() => AuthenticatedData.Create(DigestAttributeSet(), to, bare));
        Assert.Throws<ArgumentException>(() => AuthenticatedData.Create(Content, to, new AuthenticatedDataOptions { AuthenticatedAttributes = false, ContentType = Tst }));
        Assert.True(AuthenticatedData.Create(DigestAttributeSet(), to).Verify(key).IsValid);
    }

    [Fact]
    public void AuthenticatedDataChecksAlgorithmProtection()
    {
        // RFC 6211 §2: the digest algorithm, then the MAC algorithm as [2].
        AuthenticatedData written = AuthenticatedData.Create(Content, [CmsRecipient.KeyEncryptionKey(new byte[32], new byte[] { 1 })]);
        byte[] Protection(string mac) => DerWriter.Sequence(DerWriter.Oid(CmsOids.CmsAlgorithmProtection), DerWriter.Set(DerWriter.Sequence(
            written.DigestAlgorithm!.Encoded.ToArray(),
            DerWriter.Retag(mac == CmsOids.HmacSha256 ? written.MacAlgorithm.Encoded.ToArray() : AlgorithmIdentifier.Create(mac).Encoded.ToArray(), 0xA2))));

        CmsIntegrityReport good = VerifyWithAdded(Protection(CmsOids.HmacSha256));
        Assert.True(good.IsValid);
        Assert.Contains(good.Checks, static c => c.Rule == "algorithm-protection" && c.Status == CmsCheckStatus.Passed);

        CmsIntegrityReport other = VerifyWithAdded(Protection(CmsOids.HmacSha512));
        Assert.False(other.IsValid);
        Assert.Contains(other.Checks, static c => c.Rule == "algorithm-protection" && c.Status == CmsCheckStatus.Failed);
    }

    [Fact]
    public void AuthenticatedDataRefusesARepeatedAttribute()
    {
        CmsIntegrityReport report = VerifyWithAdded(DerWriter.Sequence(DerWriter.Oid(CmsOids.ContentType), DerWriter.Set(DerWriter.Oid(CmsOids.Data))));
        Assert.False(report.IsValid);
        Assert.Contains(report.Checks, static c => c.Rule == "attributes" && c.Status == CmsCheckStatus.Failed);
    }

    [Fact]
    public void AuthEnvelopedDataRefusesARepeatedContentType()
    {
        CmsRecipient[] to = [CmsRecipient.KeyEncryptionKey(new byte[32], new byte[] { 1 })];
        using var key = CmsDecryptionKey.FromKeyEncryptionKey(new byte[32], [1]);
        CmsAttributeEntry type = CmsAttributeEntry.Create(CmsOids.ContentType, DerWriter.Oid(Tst));
        AuthEnvelopedData With(params CmsAttributeEntry[] attributes) =>
            AuthEnvelopedData.Create(Content, to, new CmsEncryptOptions { ContentType = Tst, AuthenticatedAttributes = attributes });

        Assert.Equal(Content, With(type).Decrypt(key));
        CmsParseException e = Assert.Throws<CmsParseException>(() => With(type, type).Decrypt(key));
        Assert.Equal(CmsError.DecryptionFailed, e.Error);
    }

    // Verifies a message whose authenticated attributes have one more entry, with the MAC made over the new set.
    private static CmsIntegrityReport VerifyWithAdded(byte[] attribute)
    {
        byte[] kek = RandomNumberGenerator.GetBytes(32);
        AuthenticatedData genuine = AuthenticatedData.Create(Content, [CmsRecipient.KeyEncryptionKey(kek, new byte[] { 1 })]);
        var wrapped = (KekRecipientInfo)genuine.RecipientInfos[0];
        byte[] macKey = new byte[wrapped.EncryptedKey.Length - 8];
        using (var wrap = new AesKeyWrap(kek))
        {
            wrap.Unwrap(wrapped.EncryptedKey.Span, macKey);
        }

        (byte[] head, byte[] set, _) = Parts(genuine);
        Asn1Reader entries = new Asn1Reader(set, Asn1Rules.Ber).ReadSet();
        List<byte[]> attributes = [attribute];
        while (entries.HasData)
        {
            attributes.Add(entries.ReadEncodedValue().ToArray());
        }

        byte[] changed = DerWriter.SetOf(attributes);
        byte[] message = DerWriter.Sequence(DerWriter.Oid(CmsOids.AuthenticatedData), DerWriter.Context(0, DerWriter.Sequence(
            head,
            DerWriter.Retag(genuine.DigestAlgorithm!.Encoded.ToArray(), 0xA1),
            DerWriter.Sequence(DerWriter.Oid(CmsOids.Data), DerWriter.Context(0, DerWriter.OctetString(Content))),
            DerWriter.Retag(changed, 0xA2),
            DerWriter.OctetString(HMACSHA256.HashData(macKey, changed)))));

        using var key = CmsDecryptionKey.FromKeyEncryptionKey(kek, [1]);
        return AuthenticatedData.Parse(message).Verify(key);
    }

    // The elements before the digest algorithm, the authenticated attributes as a SET, and the MAC element.
    private static (byte[] Head, byte[] Attributes, byte[] Mac) Parts(AuthenticatedData data)
    {
        Asn1Reader body = new Asn1Reader(data.Encoded.Span, Asn1Rules.Ber).ReadSequence();
        body.ReadObjectIdentifier();
        Asn1Reader s = body.ReadSequence(Asn1Tag.Context(0, true)).ReadSequence();
        byte[] head = [.. s.ReadEncodedValue(), .. s.ReadEncodedValue(), .. s.ReadEncodedValue()];
        s.SkipValue();
        s.SkipValue();
        byte[] attributes = DerWriter.Retag(s.ReadEncodedValue().ToArray(), 0x31);
        return (head, attributes, s.ReadEncodedValue().ToArray());
    }

    private static byte[] Authenticated(byte[] head, string type, byte[]? content, byte[] mac) =>
        DerWriter.Sequence(DerWriter.Oid(CmsOids.AuthenticatedData), DerWriter.Context(0, DerWriter.Sequence(
            head,
            DerWriter.Sequence(DerWriter.Oid(type), content is null ? [] : DerWriter.Context(0, DerWriter.OctetString(content))),
            mac)));
}
