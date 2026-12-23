using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Keys.Pkcs11;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Keys.Tests;

/// <summary>RSA key transport with keys held by a token or an agent: a block that does not come out is not told apart from a wrong key (RFC 3218 §2.3).</summary>
internal static class OutsideKeyTransport
{
    private static readonly byte[] Content = "sealed for a key held elsewhere"u8.ToArray();

    internal static void CheckBlocks(IDecryptionKey key, TextWriter? log)
    {
        using RSA rsa = key.PublicKey.ToRsa();
        RSAParameters p = rsa.ExportParameters(false);
        int k = p.Modulus!.Length;

        // The RSA public operation on a chosen encoded message, so the padding can be anything (RFC 8017 §7.2.1).
        byte[] Raw(byte[] em)
        {
            var n = new BigInteger(p.Modulus, true, true);
            byte[] c = BigInteger.ModPow(new BigInteger(em, true, true), new BigInteger(p.Exponent, true, true), n).ToByteArray(true, true);
            return [.. new byte[k - c.Length], .. c];
        }

        byte[] Encoded(byte type, int padding, bool separator = true)
        {
            byte[] em = new byte[k];
            em.AsSpan().Fill(0x5A);
            em[0] = 0;
            em[1] = type;
            if (separator)
            {
                em[2 + padding] = 0;
            }

            return em;
        }

        byte[] good = rsa.Encrypt(RandomNumberGenerator.GetBytes(32), RSAEncryptionPadding.Pkcs1);
        byte[] flipped = [.. good];
        flipped[^1] ^= 1;
        (string Name, byte[] Block)[] blocks =
        [
            ("wrong key", good),
            ("five octets", rsa.Encrypt(RandomNumberGenerator.GetBytes(5), RSAEncryptionPadding.Pkcs1)),
            ("empty message", Raw(Encoded(2, k - 3))),
            ("flipped", flipped),
            ("block type 1", Raw(Encoded(1, k - 35))),
            ("no separator", Raw(Encoded(2, 0, separator: false))),
            ("short padding string", Raw(Encoded(2, 3))),
            ("all zero", new byte[k]),
            ("not below the modulus", [.. Enumerable.Repeat((byte)0xFF, k)]),
        ];

        foreach ((string name, byte[] block) in blocks)
        {
            string got;
            try
            {
                got = "returned " + key.Decrypt(block, DecryptionSpec.RsaPkcs1()).Length + " octets";
            }
            catch (Exception e)
            {
                got = e.GetType().Name;
                Assert.True(e.GetType() == typeof(CryptographicException), $"{name}: {e.GetType().Name}: {e.Message}");
            }

            log?.WriteLine($"{name}: {got}");
        }

        // Through CMS: every block gives the answer a wrong key gives.
        Certificate cert = IssuedFor(key.PublicKey);
        using var dk = CmsDecryptionKey.FromKey(key, cert);
        var recipient = CmsRecipient.KeyTransport(cert, KeyTransportScheme.Pkcs1V15);
        AuthEnvelopedData sealedContent = AuthEnvelopedData.Create(Content, [recipient], new CmsEncryptOptions { AllowLegacy = true });
        Assert.Equal(Content, sealedContent.Decrypt(dk));
        EnvelopedData enveloped = EnvelopedData.Create(Content, [recipient], new CmsEncryptOptions { AllowLegacy = true });
        Assert.Equal(Content, enveloped.Decrypt(dk));
        byte[] original = ((KeyTransRecipientInfo)sealedContent.RecipientInfos[0]).EncryptedKey.ToArray();
        byte[] originalCbc = ((KeyTransRecipientInfo)enveloped.RecipientInfos[0]).EncryptedKey.ToArray();
        foreach ((string name, byte[] block) in blocks)
        {
            byte[] bytes = sealedContent.Encoded.ToArray();
            block.CopyTo(bytes.AsSpan(bytes.AsSpan().IndexOf(original)));
            CmsParseException e = Assert.Throws<CmsParseException>(() => AuthEnvelopedData.Parse(bytes).Decrypt(dk));
            Assert.True(e.Error == CmsError.DecryptionFailed, name + ": " + e.Message);

            byte[] cbc = enveloped.Encoded.ToArray();
            block.CopyTo(cbc.AsSpan(cbc.AsSpan().IndexOf(originalCbc)));
            try
            {
                _ = EnvelopedData.Parse(cbc).Decrypt(dk);
            }
            catch (CmsParseException c)
            {
                Assert.True(c.Error == CmsError.DecryptionFailed, name + ": " + c.Message);
            }
        }
    }

    private static Certificate IssuedFor(PublicKeyInfo subject)
    {
        using RSA rsa = RSA.Create(2048);
        var signer = X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256);
        CertificateOptions Options(string name, PublicKeyInfo? key) => new()
        {
            Subject = DistinguishedName.Create(("2.5.4.3", name)),
            PublicKey = key,
            NotBefore = TokenCertificates.Now.AddYears(-1),
            NotAfter = TokenCertificates.Now.AddYears(5),
        };
        Certificate issuer = CertificateBuilder.CreateSelfSigned(Options("issuer", null), signer);
        return CertificateBuilder.Create(Options("outside recipient", subject), issuer, signer);
    }
}

/// <summary>The PKCS #11 side, on SoftHSM2.</summary>
public class Pkcs11KeyTransportTests(ITestOutputHelper output)
{
    [Fact]
    public void ABlockThatDoesNotComeOutIsNotToldApartFromAWrongKey()
    {
        (Pkcs11Module module, Pkcs11Session session) = SoftHsm.Open();
        using (module)
        using (session)
        {
            (string label, byte[] id) = SoftHsm.Fresh("transport");
            var key = (IDecryptionKey)session.GenerateKeyPair(Pkcs11KeyPairSpec.Rsa(2048), label, id);
            var log = new StringWriter();
            OutsideKeyTransport.CheckBlocks(key, log);
            output.WriteLine(log.ToString());
        }
    }
}
