using System.Security.Cryptography;
using Azure.Core;
using Azure.Core.Pipeline;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>
/// One fixed session against the service: the same code records it live (scrubbed) and replays it offline, so the replay is the wire behaviour of the real
/// service as of the recording, not an imitation of it.
/// </summary>
internal static class RecordedScenario
{
    public const string RsaAlias = "sample-rsa-key";
    public const string EcAlias = "sample-ec-key";
    public const string MissingKey = "no-such-key";

    public static async Task RunAsync(HttpPipelineTransport transport, TokenCredential credential, Uri rsaId, Uri ecId, Uri missingId, Dictionary<string, string> inputs, bool generate)
    {
        AzureKeyVaultOptions options = Kit.Options(transport);
        var rsa = (AzureKeyVaultRsaKey)await AzureKeyVaultKeys.OpenAsync(rsaId, credential, options);
        var ec = (AzureKeyVaultEcKey)await AzureKeyVaultKeys.OpenAsync(ecId, credential, options);

        foreach (SignatureSpec spec in new[] { SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256), SignatureSpec.RsaPss(HashAlgorithmName.SHA256), SignatureSpec.RsaPss(HashAlgorithmName.SHA512) })
        {
            byte[] sig = await rsa.SignAsync(Kit.Data, spec);
            Assert.True(spec.Verify(rsa.PublicKey, Kit.Data, sig).IsValid, spec.ToString());
        }

        // P-256 with the curve's own hash, and with SHA-384 and SHA-512 (the digest is cut to the leftmost 256 bits, FIPS 186-5 §6.4.1).
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            SignatureSpec spec = SignatureSpec.Ecdsa(h);
            byte[] sig = await ec.SignAsync(Kit.Data, spec);
            Assert.True(spec.Verify(ec.PublicKey, Kit.Data, sig).IsValid, spec.ToString());
            using ECDsa pub = ec.PublicKey.ToECDsa();
            Assert.True(pub.VerifyData(Kit.Data, sig, h, DSASignatureFormat.Rfc3279DerSequence));
        }

        if (generate)
        {
            byte[] plain = RandomNumberGenerator.GetBytes(32);
            using RSA pub = rsa.PublicKey.ToRsa();
            inputs["plain"] = Convert.ToBase64String(plain);
            inputs["oaep256"] = Convert.ToBase64String(pub.Encrypt(plain, RSAEncryptionPadding.OaepSHA256));
            inputs["oaep1"] = Convert.ToBase64String(pub.Encrypt(plain, RSAEncryptionPadding.OaepSHA1));
            inputs["pkcs1"] = Convert.ToBase64String(pub.Encrypt(plain, RSAEncryptionPadding.Pkcs1));
        }

        byte[] expected = Convert.FromBase64String(inputs["plain"]);
        Assert.Equal(expected, await rsa.DecryptAsync(Convert.FromBase64String(inputs["oaep256"]), DecryptionSpec.RsaOaep(HashAlgorithmName.SHA256)));
        Assert.Equal(expected, await rsa.DecryptAsync(Convert.FromBase64String(inputs["oaep1"]), DecryptionSpec.RsaOaep(HashAlgorithmName.SHA1)));
        Assert.Equal(expected, await rsa.DecryptAsync(Convert.FromBase64String(inputs["pkcs1"]), DecryptionSpec.RsaPkcs1()));

        AzureKeyVaultException e = await Assert.ThrowsAsync<AzureKeyVaultException>(() => AzureKeyVaultKeys.OpenAsync(missingId, credential, options));
        Assert.Equal(AzureKeyVaultOutcome.KeyNotFound, e.Outcome);
    }
}
