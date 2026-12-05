using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>The scenarios of <see cref="Scenarios"/> against the fake service: every build, no credentials.</summary>
public class FormatTests
{
    public static TheoryData<string> Kinds => ["rsa-pkcs1", "rsa-pss", "p256", "p384", "p521"];

    private static async Task<(AzureKeyVaultKey Key, SignatureSpec Spec)> Make(string kind)
    {
        var vault = new FakeVault();
        switch (kind)
        {
            case "rsa-pkcs1":
                vault.AddRsa("k", 2048);
                return (await Kit.Open(vault, "k"), SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256));
            case "rsa-pss":
                vault.AddRsa("k", 3072);
                return (await Kit.Open(vault, "k"), SignatureSpec.RsaPss(HashAlgorithmName.SHA256));
            case "p256":
                vault.AddEc("k", ECCurve.NamedCurves.nistP256);
                return (await Kit.Open(vault, "k"), SignatureSpec.Ecdsa(HashAlgorithmName.SHA256));
            case "p384":
                vault.AddEc("k", ECCurve.NamedCurves.nistP384);
                return (await Kit.Open(vault, "k"), SignatureSpec.Ecdsa(HashAlgorithmName.SHA384));
            default:
                vault.AddEc("k", ECCurve.NamedCurves.nistP521);
                return (await Kit.Open(vault, "k"), SignatureSpec.Ecdsa(HashAlgorithmName.SHA512));
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task CmsSignedDataSignedInTheVault(string kind)
    {
        (AzureKeyVaultKey key, SignatureSpec spec) = await Make(kind);
        Scenarios.CmsSignedData(key, spec, kind);
    }

    [Theory]
    [InlineData(KeyTransportScheme.OaepSha1)]
    [InlineData(KeyTransportScheme.OaepSha256)]
    [InlineData(KeyTransportScheme.Pkcs1V15)]
    public async Task CmsEnvelopedDataOpenedInTheVault(KeyTransportScheme scheme)
    {
        (AzureKeyVaultKey key, _) = await Make("rsa-pkcs1");
        Scenarios.CmsEnvelopedData((AzureKeyVaultRsaKey)key, scheme, scheme.ToString());
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task ACertificateAuthorityWithItsKeyInTheVault(string kind)
    {
        (AzureKeyVaultKey key, SignatureSpec spec) = await Make(kind);
        Scenarios.Issuance(key, spec, kind);
    }

    [Theory]
    [InlineData("rsa-pss")]
    [InlineData("p384")]
    public async Task IssuingInTwoPhasesWithTheVaultAsTheSecond(string kind)
    {
        (AzureKeyVaultKey key, SignatureSpec spec) = await Make(kind);
        Scenarios.TwoPhaseIssuance(key, spec);
    }

    [Theory]
    [InlineData("rsa-pkcs1")]
    [InlineData("rsa-pss")]
    [InlineData("p256")]
    [InlineData("p384")]
    public async Task APadesSignatureMadeInTheVault(string kind)
    {
        (AzureKeyVaultKey key, SignatureSpec spec) = await Make(kind);
        Scenarios.Pades(key, spec, kind);
    }

    [Theory]
    [InlineData("rsa-pkcs1")]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("p521")]
    public async Task AnOpenPgpSignatureMadeInTheVault(string kind)
    {
        (AzureKeyVaultKey key, _) = await Make(kind);
        Scenarios.OpenPgpSignature(key, kind);
    }

    [Fact]
    public async Task AnOpenPgpMessageToTheVaultKeyIsOpenedByTheVault()
    {
        (AzureKeyVaultKey key, _) = await Make("rsa-pkcs1");
        var cert = Scenarios.OpenPgpSignature(key, "decrypt");
        Scenarios.OpenPgpDecryption((AzureKeyVaultRsaKey)key, cert);
    }

    [Theory]
    [InlineData("rsa-pss")]
    [InlineData("p256")]
    public async Task ASignatureInTwoPhasesCompletesInAnotherObjectAndRefusesAForeignSignature(string kind)
    {
        (AzureKeyVaultKey key, SignatureSpec spec) = await Make(kind);
        var prepared = PreparedSignature.Prepare(key.PublicKey, spec, Kit.Data, RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard, Scenarios.Now);
        byte[] state = prepared.Encode();

        // What the vault is asked to sign is the digest, not the data.
        PreparedSignature decoded = PreparedSignature.Decode(state);
        Assert.Equal(CryptographicOperations.HashData(spec.Hash, Kit.Data), decoded.ToSign.ToArray());
        byte[] signature = await decoded.SignWithAsync(key);
        Assert.Equal(signature, decoded.Complete(signature));
        Assert.True(spec.Verify(key.PublicKey, Kit.Data, signature).IsValid);

        // A signature over other data does not complete the state.
        byte[] other = await key.SignAsync("other"u8.ToArray(), spec);
        Assert.False(decoded.TryComplete(other, out _, out _));
    }
}
