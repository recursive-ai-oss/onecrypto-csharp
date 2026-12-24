using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using OneCrypto.Tests.Validation;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.Cms;

/// <summary>Key derivation under CNSA 2.0, RSA v1.5 in FIPS mode, detached content and repeated signers.</summary>
public class MessageRulesTests
{
    private static readonly byte[] Content = "rules for messages"u8.ToArray();

    [Theory]
    [InlineData(false, CmsOids.HkdfSha256)]
    [InlineData(true, CmsOids.HkdfSha384)]
    public void Cnsa2DerivesTheMlKemKeyWithSha384(bool cnsa, string kdf)
    {
        using IDecryptionKey key = PrivateKey.GenerateMlKem(RecursiveAI.OneCrypto.Primitives.MlKemSet.MlKem1024, CryptoPolicy.Standard);
        Certificate cert = RecipientKit.Issue("recipient", key.PublicKey, KeyUsages.KeyEncipherment);
        CryptoPolicy policy = cnsa ? CryptoPolicy.Cnsa2 : CryptoPolicy.Standard;

        // The policy reaches the recipient through the message's options or through the recipient itself.
        AuthEnvelopedData byOptions = AuthEnvelopedData.Parse(AuthEnvelopedData.Create(Content, [CmsRecipient.Kem(cert)], new CmsEncryptOptions { Policy = policy }).Encoded);
        Assert.Equal(kdf, Assert.IsType<KemRecipientInfo>(byOptions.RecipientInfos[0]).Kdf.Oid);
        Assert.Equal(Content, byOptions.Decrypt(CmsDecryptionKey.FromKey(key, cert)));

        var output = new MemoryStream();
        EnvelopedData.EncryptStream(new MemoryStream(Content), output, [CmsRecipient.Kem(cert, CmsIdentifierKind.IssuerAndSerialNumber, policy)]);
        EnvelopedData byRecipient = EnvelopedData.Parse(output.ToArray());
        Assert.Equal(kdf, Assert.IsType<KemRecipientInfo>(byRecipient.RecipientInfos[0]).Kdf.Oid);
        Assert.Equal(Content, byRecipient.Decrypt(CmsDecryptionKey.FromKey(key, cert)));
    }

    [Fact]
    public void FipsModeRefusesRsaPkcs1UnlessAllowed()
    {
        using RSA rsa = RSA.Create(2048);
        Certificate cert = CmsKeys.SelfSigned("v1.5", X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256), KeyUsages.KeyEncipherment);
        byte[] message = EnvelopedData.Create(Content, [CmsRecipient.KeyTransport(cert, KeyTransportScheme.Pkcs1V15)], new CmsEncryptOptions { AllowLegacy = true }).Encoded.ToArray();
        using CmsDecryptionKey key = CmsDecryptionKey.FromKey(PrivateKey.FromOwnRsa(rsa, ownsKey: false), cert);
        CryptoPolicy fips = CryptoPolicy.Standard with { FipsMode = true };
        var refusing = new CmsDecryptOptions { Policy = fips, ReferenceTime = RNode.Now };

        Assert.Throws<PolicyViolationException>(() => EnvelopedData.Parse(message).Decrypt(key, refusing));
        Assert.Throws<PolicyViolationException>(() => EnvelopedData.DecryptStream(new MemoryStream(message), Stream.Null, key, refusing));
        Assert.Equal(Content, EnvelopedData.Parse(message).Decrypt(key, new CmsDecryptOptions { Policy = fips, ReferenceTime = RNode.Now, AllowPkcs1V15KeyTransport = true }));
        Assert.Equal(Content, EnvelopedData.Parse(message).Decrypt(key));
    }

    [Fact]
    public async Task MessageWithContentIsNotADetachedOne()
    {
        using RNode leaf = RNode.Make("signer", null, false);
        SignedData attached = SignedData.Create(Content, [new CmsSignerSpec { Certificate = leaf.Certificate, Signer = leaf.Signer }], new SignedDataOptions());

        Assert.False(attached.Verify(Content.AsSpan()).IsValid);
        Assert.Equal("content", Assert.Single(attached.Verify(new MemoryStream(Content)).Checks).Rule);
        Assert.Equal("content", Assert.Single((await attached.VerifyAsync(new MemoryStream(Content), cancellationToken: TestContext.Current.CancellationToken)).Checks).Rule);
    }

    [Fact]
    public void SignersWithOneCertificateShareItsPathValidation()
    {
        using RNode root = RNode.Make("Root", null, true);
        using RNode leaf = RNode.Make("signer", root, false);
        var spec = new CmsSignerSpec { Certificate = leaf.Certificate, Signer = leaf.Signer };
        SignedData message = SignedData.Create(Content, [spec, spec, spec], new SignedDataOptions());
        var chain = new ValidationOptions { TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)], ReferenceTime = RNode.Now };

        SignedDataReport report = message.Verify(new SignedDataVerifyOptions { Chain = chain });

        Assert.Equal(3, report.Signers.Count);
        Assert.NotNull(report.Signers[0].Chain);
        Assert.All(report.Signers, s => Assert.Same(report.Signers[0].Chain, s.Chain));
    }
}
