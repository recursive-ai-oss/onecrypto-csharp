using System.Security.Cryptography;
using Azure.Core;
using Azure.Core.Pipeline;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;

namespace OneCrypto.AzureKeyVault.Tests;

internal static class Kit
{
    public static readonly byte[] Data = "OneCrypto Azure Key Vault test data, any bytes will do"u8.ToArray();

    public static AzureKeyVaultOptions Options(HttpPipelineTransport transport, bool allowUnchecked = false, SignatureSpec? defaultSpec = null) => new()
    {
        AllowUncheckedSignatures = allowUnchecked,
        DefaultSpec = defaultSpec,
        ConfigureClient = o =>
        {
            o.Transport = transport;
            // The retry policy stays on (that is what the throttling tests exercise); only its waiting is removed.
            o.Retry.Delay = TimeSpan.Zero;
            o.Retry.MaxDelay = TimeSpan.Zero;
            o.Retry.Mode = RetryMode.Fixed;
        },
    };

    public static Task<AzureKeyVaultKey> Open(FakeVault vault, string name, AzureKeyVaultOptions? options = null) =>
        AzureKeyVaultKeys.OpenAsync(vault.KeyUri(name), new StaticCredential(), options ?? Options(vault));

    public static string Pem(string label, byte[] der) => $"-----BEGIN {label}-----\n{Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks)}\n-----END {label}-----\n";

    public static string Dir(string name)
    {
        string d = Path.Combine(Path.GetTempPath(), "onecrypto-azure-tests", name);
        Directory.CreateDirectory(d);
        return d;
    }
}

/// <summary>Signing and decrypting through the SDK's own pipeline against the fake service.</summary>
public class KeyOperationTests
{
    private static readonly HashAlgorithmName[] Hashes = [HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512];

    [Fact]
    public async Task OpeningAnRsaKeyReadsItsPublicPartAndKeepsTheVersion()
    {
        var vault = new FakeVault();
        RSA rsa = vault.AddRsa("rsa", 2048);
        AzureKeyVaultKey key = await Kit.Open(vault, "rsa");
        Assert.IsType<AzureKeyVaultRsaKey>(key);
        Assert.Equal(KeyAlgorithm.Rsa, key.PublicKey.KeyAlgorithm);
        Assert.Equal(2048, key.PublicKey.KeySizeBits);
        Assert.Equal(rsa.ExportSubjectPublicKeyInfo(), key.PublicKey.Encoded.ToArray());
        Assert.Equal(KeyCapabilities.Sign | KeyCapabilities.Decrypt, key.Capabilities);
        Assert.NotNull(key.Version);
        Assert.False(key.IsHsmProtected);
        Assert.Equal("GET /keys/rsa", Assert.Single(vault.Calls).TrimEnd('/'));
        Assert.False(key is IAgreementKey);
    }

    [Theory]
    [InlineData(256)]
    [InlineData(384)]
    [InlineData(521)]
    public async Task OpeningAnEcKeyBuildsTheSubjectPublicKeyInfoWithTheRightCurve(int bits)
    {
        var vault = new FakeVault();
        ECDsa ec = vault.AddEc("ec", bits switch { 256 => ECCurve.NamedCurves.nistP256, 384 => ECCurve.NamedCurves.nistP384, _ => ECCurve.NamedCurves.nistP521 });
        AzureKeyVaultKey key = await Kit.Open(vault, "ec");
        Assert.IsType<AzureKeyVaultEcKey>(key);
        Assert.Equal(ec.ExportSubjectPublicKeyInfo(), key.PublicKey.Encoded.ToArray());
        Assert.Equal(KeyCapabilities.Sign, key.Capabilities);
        Assert.IsNotType<AzureKeyVaultRsaKey>(key);
    }

    public static TheoryData<int, string, string> Matrix()
    {
        var d = new TheoryData<int, string, string>();
        foreach (int bits in new[] { 2048, 3072 })
        {
            foreach (string h in new[] { "SHA256", "SHA384", "SHA512" })
            {
                d.Add(bits, "pkcs1", h);
                d.Add(bits, "pss", h);
            }
        }

        foreach (int bits in new[] { 256, 384, 521 })
        {
            foreach (string h in new[] { "SHA256", "SHA384", "SHA512" })
            {
                d.Add(bits, "ecdsa-der", h);
                d.Add(bits, "ecdsa-raw", h);
            }
        }

        return d;
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task EverySignatureTheVaultMakesVerifiesWithTheLibraryAndWithThePlatform(int bits, string scheme, string hashName)
    {
        var hash = new HashAlgorithmName(hashName);
        var vault = new FakeVault();
        AsymmetricAlgorithm pub;
        if (scheme.StartsWith("ecdsa", StringComparison.Ordinal))
        {
            pub = vault.AddEc("k", bits switch { 256 => ECCurve.NamedCurves.nistP256, 384 => ECCurve.NamedCurves.nistP384, _ => ECCurve.NamedCurves.nistP521 });
        }
        else
        {
            pub = vault.AddRsa("k", bits);
        }

        AzureKeyVaultKey key = await Kit.Open(vault, "k");
        SignatureSpec spec = scheme switch
        {
            "pkcs1" => SignatureSpec.RsaPkcs1(hash),
            "pss" => SignatureSpec.RsaPss(hash),
            "ecdsa-der" => SignatureSpec.Ecdsa(hash),
            _ => SignatureSpec.Ecdsa(hash, EcdsaSignatureFormat.Rfc4754),
        };
        Assert.True(key.Supports(spec));

        byte[] sync = key.Sign(Kit.Data, spec);
        byte[] async = await key.SignAsync(Kit.Data, spec);
        byte[] digest = CryptographicOperations.HashData(hash, Kit.Data);
        byte[] viaDigest = await key.SignDigestAsync(digest, spec);

        foreach (byte[] sig in new[] { sync, async, viaDigest })
        {
            Assert.True(spec.Verify(key.PublicKey, Kit.Data, sig).IsValid, "the library's verifier");
            // An independent check by the platform, over the data, with the hash the caller asked for (for ECDSA that includes a hash that is
            // not the curve's own, which the adapter fits to the vault's digest length).
            bool ok = pub switch
            {
                RSA r => r.VerifyData(Kit.Data, sig, hash, scheme == "pss" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1),
                ECDsa e => e.VerifyData(Kit.Data, sig, hash, scheme == "ecdsa-der" ? DSASignatureFormat.Rfc3279DerSequence : DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
                _ => false,
            };
            Assert.True(ok, "the platform's verifier");
        }

        // Only the digest travelled: the request bodies hold 32, 48 or 64 octets, never the data.
        Assert.All(vault.Bodies.Where(static b => b is not null), static b => Assert.DoesNotContain(Convert.ToBase64String(Kit.Data), b!, StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheDefaultSpecFollowsTheKeyAndCanBeSetInTheOptions()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        vault.AddEc("ec", ECCurve.NamedCurves.nistP384);
        AzureKeyVaultKey rsa = await Kit.Open(vault, "rsa");
        AzureKeyVaultKey ec = await Kit.Open(vault, "ec");
        Assert.Equal(SignatureSpec.DefaultFor(rsa.PublicKey), rsa.DefaultSpec);
        Assert.Equal(SignatureSpec.DefaultFor(ec.PublicKey), ec.DefaultSpec);
        AzureKeyVaultKey pss = await Kit.Open(vault, "rsa", Kit.Options(vault, defaultSpec: SignatureSpec.RsaPss(HashAlgorithmName.SHA384)));
        Assert.Equal(SignatureSpec.RsaPss(HashAlgorithmName.SHA384), pss.DefaultSpec);
    }

    [Fact]
    public async Task WhatTheServiceDoesNotOfferIsRefusedBeforeAnyCall()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        vault.AddEc("ec", ECCurve.NamedCurves.nistP256);
        vault.AddRsa("decrypt-only", 2048, "decrypt");
        AzureKeyVaultKey rsa = await Kit.Open(vault, "rsa");
        AzureKeyVaultKey ec = await Kit.Open(vault, "ec");
        AzureKeyVaultKey decryptOnly = await Kit.Open(vault, "decrypt-only");
        int calls = vault.Calls.Count;

        foreach ((AzureKeyVaultKey key, SignatureSpec spec) in new[]
        {
            (rsa, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA1)),
            (rsa, SignatureSpec.Ecdsa(HashAlgorithmName.SHA256)),
            (rsa, SignatureSpec.Ed25519()),
            (ec, SignatureSpec.RsaPss(HashAlgorithmName.SHA256)),
            (ec, SignatureSpec.Ecdsa(HashAlgorithmName.SHA1)),
            (decryptOnly, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256)),
        })
        {
            Assert.False(key.Supports(spec), spec.ToString());
            AlgorithmNotSupportedException e = Assert.Throws<AlgorithmNotSupportedException>(() => key.Sign(Kit.Data, spec));
            Assert.Contains("Azure Key Vault", e.Platform, StringComparison.Ordinal);
        }

        Assert.Equal(KeyCapabilities.Decrypt, decryptOnly.Capabilities);
        Assert.Equal(calls, vault.Calls.Count);
    }

    [Fact]
    public async Task ADigestOfTheWrongLengthIsAnArgumentError()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        AzureKeyVaultKey rsa = await Kit.Open(vault, "rsa");
        Assert.Throws<ArgumentException>(() => rsa.SignDigest(new byte[20], SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256)));
    }

    [Theory]
    [InlineData("oaep1")]
    [InlineData("oaep256")]
    [InlineData("pkcs1")]
    public async Task RsaDecryptionHappensInTheVault(string scheme)
    {
        var vault = new FakeVault();
        RSA rsa = vault.AddRsa("rsa", 2048);
        AzureKeyVaultKey key = await Kit.Open(vault, "rsa");
        var typed = Assert.IsType<AzureKeyVaultRsaKey>(key);
        (DecryptionSpec spec, RSAEncryptionPadding padding) = scheme switch
        {
            "oaep1" => (DecryptionSpec.RsaOaep(HashAlgorithmName.SHA1), RSAEncryptionPadding.OaepSHA1),
            "oaep256" => (DecryptionSpec.RsaOaep(HashAlgorithmName.SHA256), RSAEncryptionPadding.OaepSHA256),
            _ => (DecryptionSpec.RsaPkcs1(), RSAEncryptionPadding.Pkcs1),
        };
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        byte[] ciphertext = rsa.Encrypt(secret, padding);
        Assert.True(typed.Supports(spec));
        Assert.Equal(secret, typed.Decrypt(ciphertext, spec));
        Assert.Equal(secret, await typed.DecryptAsync(ciphertext, spec));
    }

    [Fact]
    public async Task DecryptionTheServiceDoesNotOfferIsRefused()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        vault.AddRsa("sign-only", 2048, "sign");
        var rsa = (AzureKeyVaultRsaKey)await Kit.Open(vault, "rsa");
        var signOnly = (AzureKeyVaultRsaKey)await Kit.Open(vault, "sign-only");
        Assert.False(rsa.Supports(DecryptionSpec.RsaOaep(HashAlgorithmName.SHA384)));
        Assert.Throws<AlgorithmNotSupportedException>(() => rsa.Decrypt(new byte[256], DecryptionSpec.RsaOaep(HashAlgorithmName.SHA512)));
        Assert.Throws<AlgorithmNotSupportedException>(() => rsa.Decrypt(new byte[256], DecryptionSpec.MlKem()));
        Assert.Throws<AlgorithmNotSupportedException>(() => signOnly.Decrypt(new byte[256], DecryptionSpec.RsaOaep(HashAlgorithmName.SHA1)));
        Assert.Equal(KeyCapabilities.Sign, signOnly.Capabilities);
    }

    [Fact]
    public async Task ABadCiphertextIsABadRequestNotAHang()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        var rsa = (AzureKeyVaultRsaKey)await Kit.Open(vault, "rsa");
        // Exactly CryptographicException, with nothing of the service's answer in it (the IDecryptionKey contract).
        CryptographicException e = Assert.Throws<CryptographicException>(() => rsa.Decrypt(new byte[256], DecryptionSpec.RsaOaep(HashAlgorithmName.SHA256)));
        Assert.Null(e.InnerException);
        await Assert.ThrowsAsync<CryptographicException>(() => rsa.DecryptAsync(new byte[256], DecryptionSpec.RsaPkcs1()).AsTask());
    }

    [Fact]
    public async Task AKeyThatIsNotRsaOrEcIsRefusedWhenOpened()
    {
        var vault = new FakeVault();
        // A symmetric key: the fake answers the read with the service's document for an AES key.
        var injected = new Exchange { Status = 200, Body = "{\"key\":{\"kid\":\"https://example-vault.vault.azure.net/keys/x/1\",\"kty\":\"oct-HSM\",\"key_ops\":[\"wrapKey\"]}}" };
        injected.Headers["Content-Type"] = "application/json";
        vault.Inject(injected);
        AlgorithmNotSupportedException e = await Assert.ThrowsAsync<AlgorithmNotSupportedException>(() => Kit.Open(vault, "k1"));
        Assert.Contains("only RSA and EC", e.Reason, StringComparison.Ordinal);
    }
}
