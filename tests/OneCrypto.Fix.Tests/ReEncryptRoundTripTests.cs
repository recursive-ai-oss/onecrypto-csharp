using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>An RSA-encrypted CMS message, moved to a new recipient with a post-quantum key by 'reissue' and 're-encrypt', and opened again with that key.</summary>
public sealed class ReEncryptRoundTripTests
{
    private static readonly CertificateProfile EncryptionOnly = new() { Name = "Encryption", KeyUsages = KeyUsages.KeyEncipherment, MaxValidity = TimeSpan.FromDays(400) };

    private static byte[] Content(int length)
    {
        var data = new byte[length];
        new Random(7).NextBytes(data);
        return data;
    }

    private static (string Message, byte[] Plain) Prepare(Workdir w, bool authenticated, bool pem, int length, string? innerType = null)
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Fix Test Root,O=Test"), X509Signer.FromECDsa(caKey), Workdir.Now.AddDays(-30), TimeSpan.FromDays(3650));
        File.WriteAllText(w.File("ca.pem"), ca.Certificate.ToPem());
        File.WriteAllText(w.File("ca.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(caKey).ToPem());
        using RSA rsa = RSA.Create(2048);
        Certificate old = ca.Issue(X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256).PublicKey, DistinguishedName.Parse("CN=Old Recipient"), new CertificateIssueOptions { Profile = EncryptionOnly, NotBefore = Workdir.Now.AddDays(-1), Validity = TimeSpan.FromDays(90) });
        File.WriteAllText(w.File("old.pem"), old.ToPem());
        File.WriteAllText(w.File("old.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(rsa).ToPem());
        byte[] plain = Content(length);
        var options = new CmsEncryptOptions { ContentType = innerType ?? CmsOids.Data };
        byte[] der = authenticated ? AuthEnvelopedData.Create(plain, [CmsRecipient.KeyTransport(old)], options).Encoded.ToArray() : EnvelopedData.Create(plain, [CmsRecipient.KeyTransport(old)], options).Encoded.ToArray();
        string message = w.File(pem ? "m.pem" : "m.p7m");
        if (pem)
        {
            File.WriteAllText(message, "-----BEGIN CMS-----\n" + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks) + "\n-----END CMS-----\n");
        }
        else
        {
            File.WriteAllBytes(message, der);
        }

        return (message, plain);
    }

    [Theory]
    [InlineData("ml-kem-768", false, false)]
    [InlineData("ml-kem-1024", true, false)]
    [InlineData("ml-kem-768", false, true)]
    [InlineData("x25519-ml-kem-768", false, false)]
    [InlineData("x448-ml-kem-1024", true, false)]
    public void TheNewKeyOpensTheReEncryptedMessage(string target, bool authenticated, bool pem)
    {
        using var w = new Workdir();
        (string message, byte[] plain) = Prepare(w, authenticated, pem, 100_000);
        FixOutcome issued = Fixing.Fix.Run(new FixRequest
        {
            AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = w.File("old.pem"), Target = FixTarget.Parse(target), Now = Workdir.Now, Apply = true, CaCertificate = w.File("ca.pem"), CaKey = w.File("ca.key.pem"),
        });
        Assert.True(issued.Ran, issued.Refusal);
        FixOutcome o = Fixing.Fix.Run(new FixRequest
        {
            AllowUnencryptedKey = true, Verb = FixVerb.ReEncrypt, Path = message, Now = Workdir.Now, Apply = true, DecryptionKey = w.File("old.key.pem"), DecryptionCertificate = w.File("old.pem"), Recipients = [w.File("old.pq.pem")],
        });
        Assert.True(o.Ran, o.Refusal);
        string output = Assert.Single(o.WrittenPaths);

        Certificate newCert = Certificate.FromPem(File.ReadAllText(w.File("old.pq.pem")));
        using LoadedItems key = Crypto.Load(File.ReadAllBytes(w.File("old.pq.key.pem")));
        CmsDecryptionKey dk = CmsDecryptionKey.FromKey(key.PrivateKeys[0].Decryption!, newCert);
        byte[] der = File.ReadAllBytes(output);
        if (pem)
        {
            // A PEM message comes back as PEM.
            string text = Encoding.ASCII.GetString(der);
            Assert.StartsWith("-----BEGIN ", text, StringComparison.Ordinal);
            der = Convert.FromBase64String(string.Concat(text.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal))));
        }

        byte[] back = authenticated ? AuthEnvelopedData.Parse(der).Decrypt(dk) : EnvelopedData.Parse(der).Decrypt(dk);
        Assert.Equal(plain, back);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheInnerContentTypeIsCarriedOver(bool authenticated)
    {
        using var w = new Workdir();
        (string message, byte[] plain) = Prepare(w, authenticated, pem: false, 5000, innerType: CmsOids.SignedData);
        Assert.True(Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = w.File("old.pem"), Target = FixTarget.MlKem768, Now = Workdir.Now, Apply = true, CaCertificate = w.File("ca.pem"), CaKey = w.File("ca.key.pem") }).Ran);
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReEncrypt, Path = message, Now = Workdir.Now, Apply = true, DecryptionKey = w.File("old.key.pem"), DecryptionCertificate = w.File("old.pem"), Recipients = [w.File("old.pq.pem")] });
        Assert.True(o.Ran, o.Refusal);
        byte[] der = File.ReadAllBytes(Assert.Single(o.WrittenPaths));
        Assert.Equal(CmsOids.SignedData, authenticated ? AuthEnvelopedData.Parse(der).EncryptedContentType : EnvelopedData.Parse(der).EncryptedContentType);
        using LoadedItems key = Crypto.Load(File.ReadAllBytes(w.File("old.pq.key.pem")));
        CmsDecryptionKey dk = CmsDecryptionKey.FromKey(key.PrivateKeys[0].Decryption!, Certificate.FromPem(File.ReadAllText(w.File("old.pq.pem"))));
        Assert.Equal(plain, authenticated ? AuthEnvelopedData.Parse(der).Decrypt(dk) : EnvelopedData.Parse(der).Decrypt(dk));
    }

    [Fact]
    public void AMessageThatTheOldKeyCannotOpenWritesNothing()
    {
        using var w = new Workdir();
        (string message, _) = Prepare(w, authenticated: false, pem: false, 1000);
        Assert.True(Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = w.File("old.pem"), Target = FixTarget.MlKem768, Now = Workdir.Now, Apply = true, CaCertificate = w.File("ca.pem"), CaKey = w.File("ca.key.pem") }).Ran);
        using RSA other = RSA.Create(2048);
        File.WriteAllText(w.File("other.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(other).ToPem());
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReEncrypt, Path = message, Now = Workdir.Now, Apply = true, DecryptionKey = w.File("other.key.pem"), Recipients = [w.File("old.pq.pem")] });
        Assert.False(o.Ran);
        Assert.False(File.Exists(w.File("m.pq.p7m")));
    }
}
