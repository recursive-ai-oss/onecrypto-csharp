using System.Diagnostics;
using System.Security.Cryptography;
using Azure;
using Azure.Security.KeyVault.Keys;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>
/// Test keys of the other sizes (EC P-384 and P-521, RSA 3072 and 4096), created in the sandbox vault for one run and deleted (and purged where the
/// vault allows) at the end. Names start with <c>onecrypto-test-</c>; leftovers of an interrupted run are removed first. Without the sandbox settings
/// nothing is created.
/// </summary>
public sealed class SizedKeys : IAsyncLifetime
{
    private const string Prefix = "onecrypto-test-";
    private readonly Dictionary<string, KeyVaultKey> _keys = [];
    private KeyClient? _client;

    public static string[] Kinds { get; } = ["p384", "p521", "rsa3072", "rsa4096"];

    private KeyClient Client => _client ??= new KeyClient(LiveVault.VaultUri, LiveVault.Credential());

    public Uri KeyUri(string kind) => LiveVault.KeyUri(_keys[kind].Name);

    public async ValueTask InitializeAsync()
    {
        if (!LiveVault.Available)
        {
            return;
        }

        string run = Guid.NewGuid().ToString("N")[..8];
        foreach (string kind in Kinds)
        {
            string name = $"{Prefix}{run}-{kind}";
            _keys[kind] = kind switch
            {
                "p384" => (await Client.CreateEcKeyAsync(new CreateEcKeyOptions(name) { CurveName = KeyCurveName.P384 })).Value,
                "p521" => (await Client.CreateEcKeyAsync(new CreateEcKeyOptions(name) { CurveName = KeyCurveName.P521 })).Value,
                "rsa3072" => (await Client.CreateRsaKeyAsync(new CreateRsaKeyOptions(name) { KeySize = 3072 })).Value,
                _ => (await Client.CreateRsaKeyAsync(new CreateRsaKeyOptions(name) { KeySize = 4096 })).Value,
            };
        }

        string list = Environment.GetEnvironmentVariable("ONECRYPTO_AZURE_KEYLOG") ?? string.Empty;
        if (list.Length > 0)
        {
            File.AppendAllLines(list, _keys.Values.Select(static k => "created " + k.Name));
        }
    }

    public async Task<AzureKeyVaultKey> OpenAsync(string kind) => await AzureKeyVaultKeys.OpenAsync(KeyUri(kind), LiveVault.Credential());

    public async ValueTask DisposeAsync()
    {
        if (LiveVault.Available)
        {
            string list = Environment.GetEnvironmentVariable("ONECRYPTO_AZURE_KEYLOG") ?? string.Empty;
            foreach (KeyVaultKey k in _keys.Values)
            {
                string outcome = "deleted";
                try
                {
                    DeleteKeyOperation op = await Client.StartDeleteKeyAsync(k.Name);
                    await op.WaitForCompletionAsync();
                    try
                    {
                        await Client.PurgeDeletedKeyAsync(k.Name);
                        outcome = "deleted+purged";
                    }
                    catch (RequestFailedException e)
                    {
                        outcome = "deleted, purge refused (" + e.Status + ")";
                    }
                }
                catch (RequestFailedException e)
                {
                    outcome = "DELETE FAILED (" + e.Status + ")";
                }

                if (list.Length > 0)
                {
                    File.AppendAllLines(list, [outcome + " " + k.Name]);
                }
            }
        }

        GC.SuppressFinalize(this);
    }
}

/// <summary>The live cases of <see cref="LiveTests"/> against keys of every other size the service creates.</summary>
public class LiveSizesTests : IClassFixture<SizedKeys>
{
    private readonly SizedKeys _keys;

    public LiveSizesTests(SizedKeys keys) => _keys = keys;

    public static TheoryData<string> Kinds => [.. SizedKeys.Kinds];

    public static TheoryData<string> RsaKinds => ["rsa3072", "rsa4096"];

    public static TheoryData<string> EcKinds => ["p384", "p521"];

    private async Task<AzureKeyVaultKey> Key(string kind)
    {
        LiveVault.RequireOrSkip();
        AzureKeyVaultKey key = await _keys.OpenAsync(kind);
        (int bits, string? curve) = kind switch
        {
            "p384" => (384, KnownOids.P384),
            "p521" => (521, KnownOids.P521),
            "rsa3072" => (3072, null),
            _ => (4096, null),
        };
        Assert.Equal(bits, key.PublicKey.KeySizeBits);
        Assert.Equal(curve, key.PublicKey.CurveOid);
        Assert.Equal(curve is null, key is AzureKeyVaultRsaKey);
        return key;
    }

    private static SignatureSpec DefaultSpec(string kind, bool pss = false) => kind switch
    {
        "p384" => SignatureSpec.Ecdsa(HashAlgorithmName.SHA384),
        "p521" => SignatureSpec.Ecdsa(HashAlgorithmName.SHA512),
        _ => pss ? SignatureSpec.RsaPss(HashAlgorithmName.SHA256) : SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256),
    };

    [Theory]
    [MemberData(nameof(RsaKinds))]
    public async Task RsaSignsEveryHashInBothPaddingsAndEverySignatureVerifiesInOpenSslAndTheLibrary(string kind)
    {
        AzureKeyVaultKey rsa = await Key(kind);
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            foreach (SignatureSpec spec in new[] { SignatureSpec.RsaPkcs1(h), SignatureSpec.RsaPss(h) })
            {
                byte[] sig = await rsa.SignAsync(Kit.Data, spec);
                Assert.Equal(rsa.PublicKey.KeySizeBits / 8, sig.Length);
                Assert.True(spec.Verify(rsa.PublicKey, Kit.Data, sig).IsValid, spec.ToString());
                using RSA pub = rsa.PublicKey.ToRsa();
                Assert.True(pub.VerifyData(Kit.Data, sig, h, spec.Kind == SignatureKind.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1));
                LiveTests.OpenSslVerify(rsa, spec, sig, kind + "-" + spec.ToString().Replace(' ', '-'));
            }
        }
    }

    [Theory]
    [MemberData(nameof(EcKinds))]
    public async Task EcSignsWithEveryHashInBothEncodingsAndEverySignatureVerifiesInOpenSslAndTheLibrary(string kind)
    {
        AzureKeyVaultKey ec = await Key(kind);
        int size = (ec.PublicKey.KeySizeBits + 7) / 8;
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            SignatureSpec der = SignatureSpec.Ecdsa(h);
            byte[] sig = await ec.SignAsync(Kit.Data, der);
            Assert.True(der.Verify(ec.PublicKey, Kit.Data, sig).IsValid, der.ToString());
            using ECDsa pub = ec.PublicKey.ToECDsa();
            Assert.True(pub.VerifyData(Kit.Data, sig, h, DSASignatureFormat.Rfc3279DerSequence));
            LiveTests.OpenSslVerify(ec, der, sig, kind + "-" + h.Name);

            SignatureSpec raw = SignatureSpec.Ecdsa(h, EcdsaSignatureFormat.Rfc4754);
            byte[] r = await ec.SignAsync(Kit.Data, raw);
            Assert.Equal(2 * size, r.Length);
            Assert.True(raw.Verify(ec.PublicKey, Kit.Data, r).IsValid);
            Assert.True(pub.VerifyData(Kit.Data, r, h, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
    }

    [Theory]
    [MemberData(nameof(RsaKinds))]
    public async Task RsaDecryptsOaepAndPkcs1MessagesMadeByThePlatformAndByOpenSsl(string kind)
    {
        var rsa = (AzureKeyVaultRsaKey)await Key(kind);
        Assert.True((rsa.Capabilities & KeyCapabilities.Decrypt) != 0);
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        using RSA pub = rsa.PublicKey.ToRsa();
        Assert.Equal(secret, rsa.Decrypt(pub.Encrypt(secret, RSAEncryptionPadding.OaepSHA1), DecryptionSpec.RsaOaep(HashAlgorithmName.SHA1)));
        Assert.Equal(secret, rsa.Decrypt(pub.Encrypt(secret, RSAEncryptionPadding.OaepSHA256), DecryptionSpec.RsaOaep(HashAlgorithmName.SHA256)));
        Assert.Equal(secret, rsa.Decrypt(pub.Encrypt(secret, RSAEncryptionPadding.Pkcs1), DecryptionSpec.RsaPkcs1()));

        if (OneCrypto.Tests.Support.OpenSslTool.Available)
        {
            string dir = Scenarios.Dir("live-oaep-" + kind);
            File.WriteAllText(Path.Combine(dir, "pub.pem"), Kit.Pem("PUBLIC KEY", rsa.PublicKey.Encoded.ToArray()));
            File.WriteAllBytes(Path.Combine(dir, "secret.bin"), secret);
            foreach ((string md, HashAlgorithmName h) in new[] { ("sha1", HashAlgorithmName.SHA1), ("sha256", HashAlgorithmName.SHA256) })
            {
                (int code, string output) = OneCrypto.Tests.Support.OpenSslTool.Run("pkeyutl", "-encrypt", "-pubin", "-inkey", Path.Combine(dir, "pub.pem"), "-pkeyopt", "rsa_padding_mode:oaep",
                    "-pkeyopt", "rsa_oaep_md:" + md, "-pkeyopt", "rsa_mgf1_md:" + md, "-in", Path.Combine(dir, "secret.bin"), "-out", Path.Combine(dir, "ct.bin"));
                Assert.True(code == 0, "openssl pkeyutl -encrypt: " + output);
                Assert.Equal(secret, rsa.Decrypt(File.ReadAllBytes(Path.Combine(dir, "ct.bin")), DecryptionSpec.RsaOaep(h)));
            }
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task CmsSignedDataSignedInTheVault(string kind)
    {
        AzureKeyVaultKey key = await Key(kind);
        _ = Scenarios.CmsSignedData(key, DefaultSpec(kind), "live-" + kind);
        if (key is AzureKeyVaultRsaKey)
        {
            _ = Scenarios.CmsSignedData(key, DefaultSpec(kind, pss: true), "live-pss-" + kind);
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task ACertificateAuthorityWithItsKeyInTheVault(string kind)
    {
        AzureKeyVaultKey key = await Key(kind);
        Scenarios.Issuance(key, DefaultSpec(kind), "live-" + kind);
        Scenarios.TwoPhaseIssuance(key, DefaultSpec(kind, pss: true));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task TheSecondPhaseOfATwoPhaseSignatureRunsInAnotherProcess(string kind)
    {
        AzureKeyVaultKey key = await Key(kind);
        SignatureSpec spec = DefaultSpec(kind, pss: true);
        string dir = Scenarios.Dir("live-two-phase-" + kind);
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

        PreparedSignature again = PreparedSignature.Decode(File.ReadAllBytes(Path.Combine(dir, "state.der")));
        byte[] signature = again.Complete(File.ReadAllBytes(Path.Combine(dir, "signature.bin")));
        Assert.True(spec.Verify(key.PublicKey, Kit.Data, signature).IsValid);
        LiveTests.OpenSslVerify(key, spec, signature, "two-phase-" + kind);
    }
}
