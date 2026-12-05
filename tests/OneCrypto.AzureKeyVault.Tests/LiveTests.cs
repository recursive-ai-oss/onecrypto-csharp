using System.Diagnostics;
using System.Security.Cryptography;
using Azure.Core;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>
/// The same operations against a real vault. They run only when the sandbox settings are in the environment (see <see cref="LiveVault"/>) and are skipped otherwise.
/// Each signature is checked by the library, by the platform and, when installed, by openssl; the vault's two keys are an RSA 2048 key and a P-256 key, used read-only.
/// </summary>
public class LiveTests
{
    private static async Task<(AzureKeyVaultRsaKey Rsa, AzureKeyVaultEcKey Ec)> Open()
    {
        LiveVault.RequireOrSkip();
        TokenCredential cred = LiveVault.Credential();
        var rsa = (AzureKeyVaultRsaKey)await AzureKeyVaultKeys.OpenAsync(LiveVault.KeyUri(LiveVault.RsaName), cred);
        var ec = (AzureKeyVaultEcKey)await AzureKeyVaultKeys.OpenAsync(LiveVault.KeyUri(LiveVault.EcName), cred);
        return (rsa, ec);
    }

    internal static void OpenSslVerify(AzureKeyVaultKey key, SignatureSpec spec, byte[] signature, string label)
    {
        if (!OpenSslTool.Available)
        {
            return;
        }

        string dir = Scenarios.Dir("live-dgst-" + label);
        File.WriteAllText(Path.Combine(dir, "pub.pem"), Kit.Pem("PUBLIC KEY", key.PublicKey.Encoded.ToArray()));
        File.WriteAllBytes(Path.Combine(dir, "data.bin"), Kit.Data);
        File.WriteAllBytes(Path.Combine(dir, "sig.bin"), signature);
        var args = new List<string> { "dgst", "-" + spec.Hash.Name!.ToLowerInvariant(), "-verify", Path.Combine(dir, "pub.pem"), "-signature", Path.Combine(dir, "sig.bin") };
        if (spec.Kind == SignatureKind.RsaPss)
        {
            // RFC 8017 §9.1: the service salts with the digest length (RFC 7518 §3.5); -1 makes openssl demand exactly that.
            args.AddRange(["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:-1"]);
        }

        args.Add(Path.Combine(dir, "data.bin"));
        (int code, string output) = OpenSslTool.Run([.. args]);
        Assert.True(code == 0 && output.Contains("Verified OK", StringComparison.Ordinal), $"openssl dgst -verify ({label}): {output}");
    }

    [Fact]
    public async Task TheRsaKeySignsAndEverySignatureVerifiesInOpenSslAndTheLibrary()
    {
        (AzureKeyVaultRsaKey rsa, _) = await Open();
        Assert.Equal(2048, rsa.PublicKey.KeySizeBits);
        Assert.True((rsa.Capabilities & KeyCapabilities.Sign) != 0);
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            foreach (SignatureSpec spec in new[] { SignatureSpec.RsaPkcs1(h), SignatureSpec.RsaPss(h) })
            {
                byte[] sig = await rsa.SignAsync(Kit.Data, spec);
                Assert.True(spec.Verify(rsa.PublicKey, Kit.Data, sig).IsValid, spec.ToString());
                using RSA pub = rsa.PublicKey.ToRsa();
                Assert.True(pub.VerifyData(Kit.Data, sig, h, spec.Kind == SignatureKind.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1));
                OpenSslVerify(rsa, spec, sig, spec.ToString().Replace(' ', '-'));
            }
        }
    }

    [Fact]
    public async Task TheEcKeySignsWithEveryHashInBothEncodingsAndEverySignatureVerifiesInOpenSslAndTheLibrary()
    {
        (_, AzureKeyVaultEcKey ec) = await Open();
        Assert.Equal(KnownOids.P256, ec.PublicKey.CurveOid);
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            SignatureSpec der = SignatureSpec.Ecdsa(h);
            byte[] sig = await ec.SignAsync(Kit.Data, der);
            Assert.True(der.Verify(ec.PublicKey, Kit.Data, sig).IsValid, der.ToString());
            using ECDsa pub = ec.PublicKey.ToECDsa();
            Assert.True(pub.VerifyData(Kit.Data, sig, h, DSASignatureFormat.Rfc3279DerSequence));
            OpenSslVerify(ec, der, sig, "ec-" + h.Name);

            SignatureSpec raw = SignatureSpec.Ecdsa(h, EcdsaSignatureFormat.Rfc4754);
            byte[] r = await ec.SignAsync(Kit.Data, raw);
            Assert.Equal(64, r.Length);
            Assert.True(raw.Verify(ec.PublicKey, Kit.Data, r).IsValid);
        }
    }

    [Fact]
    public async Task TheRsaKeyDecryptsOaepAndPkcs1MessagesMadeByThePlatformAndByOpenSsl()
    {
        (AzureKeyVaultRsaKey rsa, _) = await Open();
        Assert.True((rsa.Capabilities & KeyCapabilities.Decrypt) != 0);
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using RSA pub = rsa.PublicKey.ToRsa();
        Assert.Equal(secret, rsa.Decrypt(pub.Encrypt(secret, RSAEncryptionPadding.OaepSHA1), DecryptionSpec.RsaOaep(HashAlgorithmName.SHA1)));
        Assert.Equal(secret, rsa.Decrypt(pub.Encrypt(secret, RSAEncryptionPadding.OaepSHA256), DecryptionSpec.RsaOaep(HashAlgorithmName.SHA256)));
        Assert.Equal(secret, rsa.Decrypt(pub.Encrypt(secret, RSAEncryptionPadding.Pkcs1), DecryptionSpec.RsaPkcs1()));

        if (OpenSslTool.Available)
        {
            string dir = Scenarios.Dir("live-oaep");
            File.WriteAllText(Path.Combine(dir, "pub.pem"), Kit.Pem("PUBLIC KEY", rsa.PublicKey.Encoded.ToArray()));
            File.WriteAllBytes(Path.Combine(dir, "secret.bin"), secret);
            foreach ((string md, HashAlgorithmName h) in new[] { ("sha1", HashAlgorithmName.SHA1), ("sha256", HashAlgorithmName.SHA256) })
            {
                (int code, string output) = OpenSslTool.Run("pkeyutl", "-encrypt", "-pubin", "-inkey", Path.Combine(dir, "pub.pem"), "-pkeyopt", "rsa_padding_mode:oaep",
                    "-pkeyopt", "rsa_oaep_md:" + md, "-pkeyopt", "rsa_mgf1_md:" + md, "-in", Path.Combine(dir, "secret.bin"), "-out", Path.Combine(dir, "ct.bin"));
                Assert.True(code == 0, "openssl pkeyutl -encrypt: " + output);
                Assert.Equal(secret, rsa.Decrypt(File.ReadAllBytes(Path.Combine(dir, "ct.bin")), DecryptionSpec.RsaOaep(h)));
            }
        }
    }

    [Fact]
    public async Task TheServiceOffersNoKeyAgreement()
    {
        (AzureKeyVaultRsaKey rsa, AzureKeyVaultEcKey ec) = await Open();
        Assert.False((object)rsa is IAgreementKey);
        Assert.False((object)ec is IAgreementKey);
        Assert.Equal(KeyCapabilities.Sign, ec.Capabilities);
    }

    [Fact]
    public async Task AKeyThatIsNotThereIsKeyNotFound()
    {
        LiveVault.RequireOrSkip();
        AzureKeyVaultException e = await Assert.ThrowsAsync<AzureKeyVaultException>(() => AzureKeyVaultKeys.OpenAsync(LiveVault.KeyUri("onecrypto-test-does-not-exist"), LiveVault.Credential()));
        Assert.Equal(AzureKeyVaultOutcome.KeyNotFound, e.Outcome);
        Assert.Equal(404, e.StatusCode);
    }

    [Fact]
    public async Task OpeningByVaultAddressNameAndVersionBindsTheVersion()
    {
        LiveVault.RequireOrSkip();
        AzureKeyVaultKey latest = await AzureKeyVaultKeys.OpenAsync(LiveVault.VaultUri, LiveVault.RsaName, LiveVault.Credential());
        Assert.NotNull(latest.Version);
        AzureKeyVaultKey pinned = await AzureKeyVaultKeys.OpenAsync(LiveVault.VaultUri, LiveVault.RsaName, LiveVault.Credential(), latest.Version);
        Assert.Equal(latest.KeyId, pinned.KeyId);
        Assert.Equal(latest.PublicKey, pinned.PublicKey);
        Assert.Equal(latest.KeyId, AzureKeyVaultKeys.Open(LiveVault.KeyUri(LiveVault.RsaName), LiveVault.Credential()).KeyId);
    }

    [Theory]
    [InlineData("pkcs1")]
    [InlineData("pss")]
    [InlineData("ec")]
    public async Task CmsSignedDataSignedInTheVault(string kind)
    {
        (AzureKeyVaultRsaKey rsa, AzureKeyVaultEcKey ec) = await Open();
        _ = kind switch
        {
            "pkcs1" => Scenarios.CmsSignedData(rsa, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256), "live-" + kind),
            "pss" => Scenarios.CmsSignedData(rsa, SignatureSpec.RsaPss(HashAlgorithmName.SHA256), "live-" + kind),
            _ => Scenarios.CmsSignedData(ec, SignatureSpec.Ecdsa(HashAlgorithmName.SHA256), "live-" + kind),
        };
    }

    [Theory]
    [InlineData(KeyTransportScheme.OaepSha1)]
    [InlineData(KeyTransportScheme.OaepSha256)]
    [InlineData(KeyTransportScheme.Pkcs1V15)]
    public async Task CmsEnvelopedDataOpenedInTheVault(KeyTransportScheme scheme)
    {
        (AzureKeyVaultRsaKey rsa, _) = await Open();
        Scenarios.CmsEnvelopedData(rsa, scheme, "live-" + scheme);
    }

    [Theory]
    [InlineData("pkcs1")]
    [InlineData("pss")]
    [InlineData("ec")]
    public async Task ACertificateAuthorityWithItsKeyInTheVault(string kind)
    {
        (AzureKeyVaultRsaKey rsa, AzureKeyVaultEcKey ec) = await Open();
        (AzureKeyVaultKey key, SignatureSpec spec) = kind switch
        {
            "pkcs1" => (rsa, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256)),
            "pss" => (rsa, SignatureSpec.RsaPss(HashAlgorithmName.SHA256)),
            _ => ((AzureKeyVaultKey)ec, SignatureSpec.Ecdsa(HashAlgorithmName.SHA256)),
        };
        Scenarios.Issuance(key, spec, "live-" + kind);
        Scenarios.TwoPhaseIssuance(key, spec);
    }

    [Theory]
    [InlineData("pkcs1")]
    [InlineData("pss")]
    [InlineData("ec")]
    public async Task APadesSignatureMadeInTheVault(string kind)
    {
        (AzureKeyVaultRsaKey rsa, AzureKeyVaultEcKey ec) = await Open();
        (AzureKeyVaultKey key, SignatureSpec spec) = kind switch
        {
            "pkcs1" => (rsa, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256)),
            "pss" => (rsa, SignatureSpec.RsaPss(HashAlgorithmName.SHA256)),
            _ => ((AzureKeyVaultKey)ec, SignatureSpec.Ecdsa(HashAlgorithmName.SHA256)),
        };
        Scenarios.Pades(key, spec, "live-" + kind);
    }

    [Fact]
    public async Task AnOpenPgpSignatureAndDecryptionWithTheVaultRsaKey()
    {
        (AzureKeyVaultRsaKey rsa, _) = await Open();
        var cert = Scenarios.OpenPgpSignature(rsa, "live-rsa");
        Scenarios.OpenPgpDecryption(rsa, cert);
    }

    [Fact]
    public async Task AnOpenPgpSignatureWithTheVaultEcKey()
    {
        (_, AzureKeyVaultEcKey ec) = await Open();
        Scenarios.OpenPgpSignature(ec, "live-ec");
    }

    [Theory]
    [InlineData("rsa")]
    [InlineData("ec")]
    public async Task TheSecondPhaseOfATwoPhaseSignatureRunsInAnotherProcess(string kind)
    {
        (AzureKeyVaultRsaKey rsa, AzureKeyVaultEcKey ec) = await Open();
        (AzureKeyVaultKey key, SignatureSpec spec) = kind == "rsa" ? (rsa, SignatureSpec.RsaPss(HashAlgorithmName.SHA256)) : ((AzureKeyVaultKey)ec, SignatureSpec.Ecdsa(HashAlgorithmName.SHA256));
        string dir = Scenarios.Dir("live-two-phase-" + kind);

        // First phase here: only the state leaves this process, never a key and never the data's bytes to the vault.
        PreparedSignature prepared = PreparedSignature.Prepare(key.PublicKey, spec, Kit.Data, CryptoPolicy.Standard, Scenarios.Now);
        File.WriteAllBytes(Path.Combine(dir, "state.der"), prepared.Encode());

        string signer = Path.Combine(AppContext.BaseDirectory, "OneCrypto.AzureKeyVaultSigner.dll");
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir };
        foreach (string a in new[] { signer, key.KeyId.ToString(), Path.Combine(dir, "state.der"), Path.Combine(dir, "signature.bin") })
        {
            psi.ArgumentList.Add(a);
        }

        using Process p = Process.Start(psi)!;
        string error = await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        Assert.True(p.ExitCode == 0, "the second process failed with exit code " + p.ExitCode + ": " + error);

        // Second phase's result is completed in a third object, from the bytes the other process wrote.
        PreparedSignature again = PreparedSignature.Decode(File.ReadAllBytes(Path.Combine(dir, "state.der")));
        byte[] signature = again.Complete(File.ReadAllBytes(Path.Combine(dir, "signature.bin")));
        Assert.True(spec.Verify(key.PublicKey, Kit.Data, signature).IsValid);
        OpenSslVerify(key, spec, signature, "two-phase-" + kind);
    }

    /// <summary>Records the scenario against the real vault into the file named by ONECRYPTO_AZURE_RECORD (scrubbed); skipped unless that is set.</summary>
    [Fact]
    public async Task RecordTheScenario()
    {
        LiveVault.RequireOrSkip();
        string? target = Environment.GetEnvironmentVariable("ONECRYPTO_AZURE_RECORD");
        Assert.SkipWhen(string.IsNullOrEmpty(target), "ONECRYPTO_AZURE_RECORD is not set");

        var aliases = new Dictionary<string, string> { [LiveVault.RsaName] = RecordedScenario.RsaAlias, [LiveVault.EcName] = RecordedScenario.EcAlias };
        var transport = new RecordingTransport(LiveVault.VaultUri.Host, aliases);
        var inputs = new Dictionary<string, string>();
        await RecordedScenario.RunAsync(transport, LiveVault.Credential(), LiveVault.KeyUri(LiveVault.RsaName), LiveVault.KeyUri(LiveVault.EcName), LiveVault.KeyUri(RecordedScenario.MissingKey), inputs, generate: true);

        new RecordedSession
        {
            Description = "Azure Key Vault: open an RSA and an EC key, sign, decrypt, and open a missing key. Recorded from a real vault; credentials and account identifiers scrubbed.",
            Inputs = inputs,
            Exchanges = transport.Exchanges,
        }.Save(target!);
    }
}
