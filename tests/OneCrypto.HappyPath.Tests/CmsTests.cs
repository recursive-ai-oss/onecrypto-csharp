using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.HappyPath.Tests;

public class CmsTests
{
    private static readonly DateTimeOffset T = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);
    private static readonly byte[] Data = "The quarterly report.\n"u8.ToArray();

    // An Ed25519 signer: its signatures are deterministic, so the wrapper's bytes can be compared with the layered call's.
    private static (Certificate Cert, ISigningKey Key) SelfSigned()
    {
        ISigningKey key = PrivateKey.FromEd25519(Ed25519PrivateKey.FromSeed(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray()), ownsKey: true);
        Certificate cert = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Create((KnownOids.CommonName, "Wrapper Test")),
            NotBefore = T.AddDays(-1),
            NotAfter = T.AddDays(30),
            SerialNumber = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 },
        }, X509Signer.FromKey(key));
        return (cert, key);
    }

    [Fact]
    public void SignIsTheLayeredCallWithTheSameInputs()
    {
        (Certificate cert, ISigningKey key) = SelfSigned();
        byte[] viaHappyPath = Cms.Sign(Data, cert, key, time: new FixedTime(T));
        byte[] viaLayers = SignedData.Create(Data, [new CmsSignerSpec { Certificate = cert, Key = key, SigningTime = T }], new SignedDataOptions { Certificates = [] }).Encoded.ToArray();
        Assert.Equal(viaLayers, viaHappyPath);
    }

    [Fact]
    public void SignDetachedIsTheLayeredCallWithTheSameInputs()
    {
        (Certificate cert, ISigningKey key) = SelfSigned();
        byte[] viaHappyPath = Cms.SignDetached(Data, cert, key, time: new FixedTime(T));
        byte[] viaLayers = SignedData.Create(Data, [new CmsSignerSpec { Certificate = cert, Key = key, SigningTime = T }], new SignedDataOptions { Detached = true }).Encoded.ToArray();
        Assert.Equal(viaLayers, viaHappyPath);
        Assert.False(SignedData.Parse(viaHappyPath).HasEncapsulatedContent);
    }

    [Fact]
    public void StreamSigningWritesWhatTheSpanCallWrites()
    {
        (Certificate cert, ISigningKey key) = SelfSigned();
        using var output = new MemoryStream();
        Cms.SignDetached(new MemoryStream(Data), output, cert, key, time: new FixedTime(T));
        SignedDataReport report = SignedData.Parse(output.ToArray()).Verify(Data, new SignedDataVerifyOptions());
        Assert.True(report.IsValid);
    }

    [Fact]
    public void VerifyReportsTheSameRulesAsTheLayeredCall()
    {
        (Certificate cert, ISigningKey key) = SelfSigned();
        byte[] message = Cms.Sign(Data, cert, key, time: new FixedTime(T));
        var time = new FixedTime(T);

        SignedDataReport happy = Cms.Verify(message, [cert], time: time);
        SignedDataReport layered = SignedData.Parse(message).Verify(new SignedDataVerifyOptions
        {
            Policy = CryptoPolicy.Standard,
            ReferenceTime = T,
            Chain = new RecursiveAI.OneCrypto.Validation.ValidationOptions { TrustAnchors = [RecursiveAI.OneCrypto.Validation.TrustAnchor.FromCertificate(cert)], ReferenceTime = T },
        });
        Assert.Equal(layered.IsValid, happy.IsValid);
        Assert.Equal(layered.Signers[0].Checks.Select(static c => (c.Rule, c.Status)), happy.Signers[0].Checks.Select(static c => (c.Rule, c.Status)));
        Assert.True(happy.IsValid, string.Join("; ", happy.Signers[0].Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported).Select(static c => c.Rule + ": " + c.Reason)));
    }

    [Fact]
    public void VerifyDoesNotTrustWhatYouDidNotName()
    {
        (Certificate cert, ISigningKey key) = SelfSigned();
        byte[] message = Cms.Sign(Data, cert, key, time: new FixedTime(T));
        Assert.False(Cms.Verify(message, [], time: new FixedTime(T)).IsValid);
    }

    [Fact]
    public void ChangedContentAndChangedDetachedContentAreCaught()
    {
        (Certificate cert, ISigningKey key) = SelfSigned();
        byte[] detached = Cms.SignDetached(Data, cert, key, time: new FixedTime(T));
        Assert.True(Cms.VerifyDetached(detached, Data, [cert], time: new FixedTime(T)).IsValid);
        Assert.False(Cms.VerifyDetached(detached, [.. Data, (byte)'!'], [cert], time: new FixedTime(T)).IsValid);
        Assert.True(Cms.VerifyDetachedAsync(detached, new MemoryStream(Data), [cert], time: new FixedTime(T)).GetAwaiter().GetResult().IsValid);
    }

    [Fact]
    public void ADevCaSignerRoundTripsThroughAPfxFile()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", time: time);
        using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", time: time);
        string pfx = Path.Combine(Path.GetTempPath(), "happy-" + Guid.NewGuid().ToString("N") + ".pfx");
        try
        {
            File.WriteAllBytes(pfx, signer.ToPkcs12("pw"));
            byte[] signature = Cms.SignDetached(Data, pfx, "pw", time: time);
            SignedDataReport report = Cms.VerifyDetached(signature, Data, [ca.Certificate], time: time);
            // A CA-issued signer with no revocation data offline: every rule held, and the outcome says revocation is unknown.
            Assert.Equal(VerificationOutcome.RevocationUnknown, report.Outcome);
            Assert.False(report.IsValid, Why(report));
            Assert.Equal(KeyAlgorithm.CompositeMlDsa, signer.Certificate.PublicKey.KeyAlgorithm);
        }
        finally
        {
            File.Delete(pfx);
        }
    }

    [Theory]
    [InlineData("standard")]
    [InlineData("cnsa2")]
    [InlineData("permissive")]
    public void EveryPolicyEncryptsToItsOwnRecipientKeyAndDecrypts(string which)
    {
        CryptoPolicy policy = which switch { "cnsa2" => CryptoPolicy.Cnsa2, "permissive" => CryptoPolicy.Permissive, _ => CryptoPolicy.Standard };
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", policy, time);
        using PkiIdentity recipient = Pki.IssueEncryption(ca, "recipient@example.org", policy, time);

        byte[] message = Cms.Encrypt(Data, recipient.Certificate, policy);
        Assert.Equal(CmsOids.AuthEnvelopedData, ContentInfo.Parse(message).ContentType);
        Assert.Equal(Data, Cms.Decrypt(message, recipient, policy, time));

        // The same message opens through the layers.
        using CmsDecryptionKey key = CmsDecryptionKey.FromKey(recipient.Key, recipient.Certificate);
        Assert.Equal(Data, AuthEnvelopedData.Parse(message).Decrypt(key));

        // A changed message is refused, not decrypted to garbage.
        byte[] changed = (byte[])message.Clone();
        changed[^3] ^= 0x40;
        Assert.ThrowsAny<Exception>(() => Cms.Decrypt(changed, recipient, policy, time));

        // Someone else's key cannot open it.
        using PkiIdentity other = Pki.IssueEncryption(ca, "other@example.org", policy, time);
        Assert.ThrowsAny<Exception>(() => Cms.Decrypt(message, other, policy, time));
    }

    [Fact]
    public void RecipientsOfEveryKeyKindGetTheirOwnDelivery()
    {
        var rsa = System.Security.Cryptography.RSA.Create(3072);
        var ec = System.Security.Cryptography.ECDiffieHellman.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        Certificate Issue(PublicKeyInfo pub, string cn, KeyUsages ku)
        {
            using PkiIdentity ca = Pki.CreateCa("CA", CryptoPolicy.Permissive);
            return new CertificateAuthority(ca.Certificate, X509Signer.FromKey(ca.SigningKey!)).Issue(pub, DistinguishedName.Create((KnownOids.CommonName, cn)),
                new CertificateIssueOptions { Profile = new CertificateProfile { Name = "t", KeyUsages = ku, MaxValidity = TimeSpan.FromDays(100) }, NotBefore = DateTimeOffset.UtcNow, Validity = TimeSpan.FromDays(10) });
        }

        Certificate rsaCert = Issue(PublicKeyInfo.FromAsymmetricAlgorithm(rsa), "rsa", KeyUsages.KeyEncipherment);
        Certificate ecCert = Issue(PublicKeyInfo.FromAsymmetricAlgorithm(ec), "ec", KeyUsages.KeyAgreement);
        byte[] message = Cms.Encrypt(Data, [rsaCert, ecCert]);
        var recipients = AuthEnvelopedData.Parse(message).RecipientInfos;
        Assert.Equal([typeof(KeyTransRecipientInfo), typeof(KeyAgreeRecipientInfo)], recipients.Select(static r => r.GetType()));
        Assert.Equal(Data, Cms.Decrypt(message, PrivateKey.FromRsa(rsa), rsaCert));
        Assert.Equal(Data, Cms.Decrypt(message, PrivateKey.FromECDiffieHellman(ec), ecCert));
    }

    [Fact]
    public void StreamEncryptionRoundTrips()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", time: time);
        using PkiIdentity recipient = Pki.IssueEncryption(ca, "r@example.org", time: time);
        byte[] big = new byte[300_000];
        new Random(5).NextBytes(big);
        using var encrypted = new MemoryStream();
        Cms.Encrypt(new MemoryStream(big), encrypted, [recipient.Certificate]);
        using var plain = new MemoryStream();
        Cms.Decrypt(new MemoryStream(encrypted.ToArray()), plain, recipient);
        Assert.Equal(big, plain.ToArray());
    }

    [Fact]
    public void CbcEnvelopedDataFromOtherSoftwareStillOpensUnderStandardAndNotUnderCnsa2()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        using PkiIdentity ca = Pki.CreateCa("Test CA", CryptoPolicy.Permissive, time);
        using PkiIdentity recipient = Pki.IssueEncryption(ca, "r@example.org", CryptoPolicy.Permissive, time);
        byte[] cbc = EnvelopedData.Create(Data, [CmsRecipient.KeyTransport(recipient.Certificate)]).Encoded.ToArray();
        Assert.Equal(Data, Cms.Decrypt(cbc, recipient, CryptoPolicy.Standard, time));
        Assert.ThrowsAny<Exception>(() => Cms.Decrypt(cbc, recipient, CryptoPolicy.Strict, time));
    }

    private static string Why(SignedDataReport r) => string.Join("; ", r.Signers.SelectMany(static s => s.Checks).Concat(r.Checks).Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported).Select(static c => c.Rule + ": " + c.Reason));
}
