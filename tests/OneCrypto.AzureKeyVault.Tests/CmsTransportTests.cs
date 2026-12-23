using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>CMS RSA key transport with a key in the vault.</summary>
public class CmsTransportTests
{
    [Fact]
    public async Task ABlockTheServiceRefusesReadsAsAWrongKeyAndARefusedCallAsItself()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        var key = (AzureKeyVaultRsaKey)await Kit.Open(vault, "rsa");
        Certificate cert = IssuedFor(key.PublicKey);
        using var dk = CmsDecryptionKey.FromKey(key, cert);
        var recipient = CmsRecipient.KeyTransport(cert, KeyTransportScheme.Pkcs1V15);
        AuthEnvelopedData message = AuthEnvelopedData.Create(Kit.Data, [recipient], new CmsEncryptOptions { AllowLegacy = true });
        Assert.Equal(Kit.Data, message.Decrypt(dk));

        byte[] block = ((KeyTransRecipientInfo)message.RecipientInfos[0]).EncryptedKey.ToArray();
        byte[] bytes = message.Encoded.ToArray();
        bytes[bytes.AsSpan().IndexOf(block) + block.Length - 1] ^= 1;
        CmsParseException bad = Assert.Throws<CmsParseException>(() => AuthEnvelopedData.Parse(bytes).Decrypt(dk));
        Assert.Equal(CmsError.DecryptionFailed, bad.Error);

        vault.FailNext("decrypt", 403, "Forbidden");
        AzureKeyVaultException refused = Assert.Throws<AzureKeyVaultException>(() => message.Decrypt(dk));
        Assert.Equal(403, refused.StatusCode);
    }

    private static Certificate IssuedFor(PublicKeyInfo subject)
    {
        using RSA rsa = RSA.Create(2048);
        var signer = X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256);
        CertificateOptions Options(string name, PublicKeyInfo? publicKey) => new()
        {
            Subject = DistinguishedName.Create(("2.5.4.3", name)),
            PublicKey = publicKey,
            NotBefore = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero),
            NotAfter = new DateTimeOffset(2035, 1, 1, 0, 0, 0, TimeSpan.Zero),
        };
        Certificate issuer = CertificateBuilder.CreateSelfSigned(Options("issuer", null), signer);
        return CertificateBuilder.Create(Options("vault recipient", subject), issuer, signer);
    }
}
