using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Keys.Tests;

/// <summary>
/// What gpg-agent keys are for: OpenPGP and CMS signatures made through the agent that gpg, sqop and openssl accept, and messages encrypted to the keys that
/// decrypt through the agent. The two-phase tests do the signing in a separate process.
/// </summary>
public class GpgAgentInteropTests : IClassFixture<GpgAgentFixture>
{
    private static readonly string OpenSsl = Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSL") ?? "openssl";

    // A private OpenSSL build needs its own library directory, which must not leak into the GnuPG processes.
    private static readonly Dictionary<string, string?> OpenSslEnv = Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSL_LIB") is { } lib ? new() { ["LD_LIBRARY_PATH"] = lib } : [];

    private readonly GpgAgentFixture _f;
    private readonly string _work;

    public GpgAgentInteropTests(GpgAgentFixture fixture)
    {
        _f = fixture;
        fixture.RequireGpg();
        _work = Tools.ShortTemp("io");
    }

    private GpgAgentClient Client() => new(new GpgAgentOptions { HomeDirectory = _f.Home });

    private PgpCertificate Cert(string name) => PgpCertificate.Parse(_f.GpgRun(null, "--export", _f.Key(name).Fingerprint).Out);

    private string Write(string name, byte[] bytes)
    {
        string p = Path.Combine(_work, name);
        File.WriteAllBytes(p, bytes);
        return p;
    }

    private static bool SqopAvailable(out string sqop)
    {
        sqop = Environment.GetEnvironmentVariable("ONECRYPTO_SQOP") ?? string.Empty;
        return File.Exists(sqop);
    }

    public static TheoryData<string> Keys => ["rsa", "p256", "ed25519"];

    // ---- OpenPGP signatures ----

    [Theory]
    [MemberData(nameof(Keys))]
    public void AnOpenPgpSignatureMadeThroughTheAgentVerifiesUnderGpgAndSqop(string name)
    {
        PgpCertificate cert = Cert(name);
        byte[] data = Encoding.UTF8.GetBytes("an OpenPGP document signed by a key that never left gpg-agent\n");
        using var ms = new MemoryStream(data);
        PgpPreparedSignature prepared = PgpPreparedSignature.PrepareDetached(cert.Primary, ms, DateTimeOffset.UtcNow);
        using GpgAgentKey key = Client().GetKey(_f.Key(name).SignGrip);
        var signer = (ISigningKey)key;
        byte[] raw = prepared.Input == SigningInput.Digest ? signer.SignDigest(prepared.ToSign.Span, prepared.Spec) : signer.Sign(prepared.ToSign.Span, prepared.Spec);
        byte[] armored = prepared.CompleteArmored(raw);

        string sig = Write("sig.asc", armored), doc = Write("doc.txt", data);
        (int code, byte[] _, string err) = _f.GpgRun(null, "--verify", sig, doc);
        Assert.True(code == 0, err);
        Assert.Contains("Good signature", err, StringComparison.Ordinal);

        if (SqopAvailable(out string sqop))
        {
            string certFile = Write("cert.asc", _f.GpgRun(null, "--export", "--armor", _f.Key(name).Fingerprint).Out);
            (int sc, byte[] so, string se) = Tools.Run(sqop, ["verify", sig, certFile], stdin: data);
            Assert.True(sc == 0, se + Tools.Text(so));
            Assert.Contains(_f.Key(name).Fingerprint[..16], Tools.Text(so).Replace(" ", string.Empty, StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
        }
    }

    // ---- messages encrypted to the agent's keys ----

    // Whatever an extra RSA session-key packet decrypts to in the agent, the genuine one still opens the message (RFC 9580 §13.5).
    [Theory]
    [InlineData("wrong-key")]
    [InlineData("short-block")]
    [InlineData("empty-block")]
    [InlineData("bad-padding")]
    [InlineData("not-below-the-modulus")]
    public void AnExtraSessionKeyPacketDoesNotChangeWhatTheAgentOpens(string form)
    {
        byte[] plain = "a secret for the key in the agent\n"u8.ToArray();
        (int ec, byte[] message, string ee) = _f.GpgRun(plain, "--trust-model", "always", "--recipient", _f.Key("rsa").Fingerprint, "--encrypt");
        Assert.True(ec == 0, ee);

        PgpCertificate cert = Cert("rsa");
        PgpKey subkey = cert.Keys.Single(k => !k.IsPrimary);
        ReadOnlySpan<byte> n = subkey.Packet.Material.Values[0].Span;
        using var rsa = RSA.Create(new RSAParameters { Modulus = n.ToArray(), Exponent = subkey.Packet.Material.Values[1].ToArray() });
        byte[] value = form switch
        {
            "wrong-key" => rsa.Encrypt([9, .. new byte[32], 0, 0], RSAEncryptionPadding.Pkcs1),
            "short-block" => rsa.Encrypt([9], RSAEncryptionPadding.Pkcs1),
            "empty-block" => rsa.Encrypt([], RSAEncryptionPadding.Pkcs1),
            "bad-padding" => Enumerable.Repeat((byte)0x11, n.Length - 1).ToArray(),
            _ => Enumerable.Repeat((byte)0xFF, n.Length).ToArray(),
        };
        // A version 3 packet: version, key ID, RSA, then the ciphertext as a multiprecision integer.
        byte[] body = [3, .. subkey.KeyId, 1, (byte)((value.Length * 8) >> 8), (byte)(value.Length * 8), .. value];
        byte[] input = [0xC1, 0xFF, 0, 0, (byte)(body.Length >> 8), (byte)body.Length, .. body, .. message];

        using GpgAgentKey agentKey = Client().GetKey(_f.Key("rsa").EncryptGrip);
        using PgpSecretKey external = PgpSecretKey.FromExternalKey(subkey, agentKey);
        using var output = new MemoryStream();
        PgpMessageReader.Read(new MemoryStream(input), output, new PgpReadOptions { Now = DateTimeOffset.UtcNow, ExternalKeys = [external] });
        Assert.Equal(plain, output.ToArray());
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void AMessageGpgEncryptedToTheKeyDecryptsThroughTheAgent(string name)
    {
        byte[] plain = Encoding.UTF8.GetBytes("a secret for the key in the agent\n");
        (int ec, byte[] message, string ee) = _f.GpgRun(plain, "--armor", "--trust-model", "always", "--recipient", _f.Key(name).Fingerprint, "--encrypt");
        Assert.True(ec == 0, ee);

        PgpCertificate cert = Cert(name);
        PgpKey subkey = cert.Keys.Single(k => !k.IsPrimary);
        using GpgAgentKey agentKey = Client().GetKey(_f.Key(name).EncryptGrip);
        using PgpSecretKey external = PgpSecretKey.FromExternalKey(subkey, agentKey);
        using var input = new MemoryStream(message);
        using var output = new MemoryStream();
        PgpReadResult result = PgpMessageReader.Read(input, output, new PgpReadOptions { Now = DateTimeOffset.UtcNow, ExternalKeys = [external] });
        Assert.True(result.WasEncrypted);
        Assert.Equal(plain, output.ToArray());
    }

    [Fact]
    public void ADecryptionThatTheUserCancelsAtThePromptIsATypedRefusal()
    {
        // The locked key is RSA 2048; the cancel comes from the agent's pinentry, not from us.
        byte[] plain = [1, 2, 3];
        (int ec, byte[] message, string ee) = _f.GpgRun(plain, "--trust-model", "always", "--recipient", _f.Key("locked").Fingerprint, "--encrypt");
        Assert.True(ec == 0, ee);
        PgpCertificate cert = Cert("locked");
        using GpgAgentKey agentKey = Client().GetKey(_f.Key("locked").EncryptGrip);
        using PgpSecretKey external = PgpSecretKey.FromExternalKey(cert.Keys.Single(k => !k.IsPrimary), agentKey);
        try
        {
            _f.SetPinentry("cancel");
            using var input = new MemoryStream(message);
            var e = Assert.Throws<AgentRefusedException>(() => PgpMessageReader.Read(input, new MemoryStream(), new PgpReadOptions { Now = DateTimeOffset.UtcNow, ExternalKeys = [external] }));
            Assert.True(e.IsCancelled);
        }
        finally
        {
            _f.SetPinentry("onecrypto-test");
            _f.Gpgconf("--reload", "gpg-agent");
        }
    }

    // ---- CMS ----

    private static Certificate SelfSigned(string cn, ISigningKey key, SignatureSpec spec, KeyUsages usages) =>
        CertificateBuilder.CreateSelfSigned(
            new CertificateOptions
            {
                Subject = DistinguishedName.Create((KnownOids.CommonName, cn)),
                NotBefore = DateTimeOffset.UtcNow.AddDays(-1),
                NotAfter = DateTimeOffset.UtcNow.AddYears(1),
                Extensions = [Extension.Create(new BasicConstraints(true, null), critical: true), Extension.Create(new KeyUsageExtension(usages), critical: true)],
            },
            X509Signer.FromKey(key, spec));

    private static bool OpenSslAtLeast35()
    {
        (int code, byte[] o, _) = Tools.Run(OpenSsl, ["version"], OpenSslEnv);
        string[] t = Tools.Text(o).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (code != 0 || t.Length < 2 || !Version.TryParse(t[1].Split('-')[0].TrimEnd('a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v','w','x','y','z'), out Version? v)) return false;
        return v >= new Version(3, 5);
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void ACmsSignatureMadeThroughTheAgentVerifiesUnderOpenSsl(string name)
    {
        // OpenSSL older than 3.5 cannot verify EdDSA CMS signatures made without signed attributes.
        Assert.SkipWhen(name == "ed25519" && !OpenSslAtLeast35(), "system OpenSSL cannot verify Ed25519 CMS");
        using GpgAgentKey agentKey = Client().GetKey(_f.Key(name).SignGrip);
        var key = (ISigningKey)agentKey;
        SignatureSpec spec = key.DefaultSpec;
        Certificate cert = SelfSigned("agent " + name, key, spec, KeyUsages.DigitalSignature | KeyUsages.KeyCertSign);
        byte[] content = Encoding.UTF8.GetBytes("CMS content signed through gpg-agent");
        SignedData signed = SignedData.Create(content, [new CmsSignerSpec { Certificate = cert, Key = key, SignatureSpec = spec }], new SignedDataOptions { Detached = true });

        string der = Write("cms.der", signed.Encoded.ToArray()), certPem = Write("cert.pem", Encoding.ASCII.GetBytes(cert.ToPem())), data = Write("content.bin", content);
        (int code, byte[] o, string e) = Tools.Run(OpenSsl, ["cms", "-verify", "-inform", "DER", "-in", der, "-content", data, "-CAfile", certPem, "-purpose", "any", "-out", Path.Combine(_work, "out.bin")], OpenSslEnv);
        Assert.True(code == 0, e + Tools.Text(o));
        Assert.Equal(content, File.ReadAllBytes(Path.Combine(_work, "out.bin")));

        // GnuPG's own S/MIME verifier too, with the self-signed certificate imported and trusted. (gpgsm cannot verify EdDSA CMS signatures: it reports an internal error
        // on the hash length, so that case is left to OpenSSL.)
        string gpgsm = Path.Combine(Path.GetDirectoryName(_f.Gpg)!, "gpgsm");
        if (File.Exists(gpgsm) && name != "ed25519")
        {
#pragma warning disable CA5350 // The trust list names certificates by their SHA-1 fingerprint.
            string fpr = Convert.ToHexString(SHA1.HashData(cert.Encoded.Span));
#pragma warning restore CA5350
            File.AppendAllText(Path.Combine(_f.Home, "trustlist.txt"), fpr + " S\n");
            string[] common = ["--homedir", _f.Home, "--batch", "--no-tty", "--disable-crl-checks", "--disable-policy-checks"];
            (int ic, byte[] io, string ie) = Tools.Run(gpgsm, [.. common, "--import", certPem]);
            Assert.True(ic == 0, ie + Tools.Text(io));
            (int vc, byte[] vo, string ve) = Tools.Run(gpgsm, [.. common, "--verify", der, data]);
            Assert.True(vc == 0, ve + Tools.Text(vo));
            Assert.Contains("Good signature", ve, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("rsa")]
    [InlineData("p256")]
    public void ACmsMessageOpenSslEncryptedToTheKeyDecryptsThroughTheAgent(string name)
    {
        using GpgAgentKey agentKey = Client().GetKey(_f.Key(name).EncryptGrip);
        var key = (ISigningKey)agentKey;
        Certificate cert = SelfSigned("agent recipient " + name, key, key.DefaultSpec, name == "rsa" ? KeyUsages.KeyEncipherment | KeyUsages.DigitalSignature : KeyUsages.KeyAgreement | KeyUsages.DigitalSignature);
        byte[] content = Encoding.UTF8.GetBytes("CMS content for a key in gpg-agent");
        string certPem = Write("rcpt.pem", Encoding.ASCII.GetBytes(cert.ToPem()));
        (int code, byte[] o, string e) = Tools.Run(OpenSsl, ["cms", "-encrypt", "-aes256", "-outform", "DER", "-recip", certPem], OpenSslEnv, stdin: content);
        Assert.True(code == 0, e);
        EnvelopedData env = EnvelopedData.Parse(o);
        using CmsDecryptionKey dk = CmsDecryptionKey.FromKey(agentKey, cert);
        Assert.Equal(content, env.Decrypt(dk));
    }

    // ---- two-phase signing across processes ----

    private (int Code, string Err) SignInOtherProcess(string kind, string grip, string statePath, string sigPath)
    {
        string signer = Directory.GetFiles(AppContext.BaseDirectory, "*AgentSigner.dll").Single();
        string? root = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        string dotnet = root is not null && File.Exists(Path.Combine(root, "dotnet")) ? Path.Combine(root, "dotnet") : "dotnet";
        (int code, byte[] o, string e) = Tools.Run(dotnet, [signer, kind, _f.ExpectedSocket, grip, statePath, sigPath]);
        return (code, e + Tools.Text(o));
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void ACoreTwoPhaseSignatureIsPreparedHereSignedByAnotherProcessThroughTheAgentAndCompletedHere(string name)
    {
        using GpgAgentKey agentKey = Client().GetKey(_f.Key(name).SignGrip);
        var key = (ISigningKey)agentKey;
        SignatureSpec spec = key.DefaultSpec;
        byte[] data = Encoding.UTF8.GetBytes("prepared in one process, signed in a second, completed in a third step");
        var policy = RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard;
        PreparedSignature prepared = PreparedSignature.Prepare(key.PublicKey, spec, data, policy, DateTimeOffset.UtcNow);
        string state = Write("state.der", prepared.Encode()), sigPath = Path.Combine(_work, "sig.bin");
        (int code, string log) = SignInOtherProcess("core", _f.Key(name).SignGrip, state, sigPath);
        Assert.True(code == 0, log);
        byte[] signature = prepared.Complete(File.ReadAllBytes(sigPath));
        Assert.True(spec.Verify(key.PublicKey, data, signature).IsValid);

        // A state decoded from the file completes the same way: nothing but the file travelled.
        PreparedSignature again = PreparedSignature.Decode(File.ReadAllBytes(state));
        Assert.Equal(signature, again.Complete(File.ReadAllBytes(sigPath)));
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void AnOpenPgpTwoPhaseSignatureIsSignedByAnotherProcessThroughTheAgentAndGpgAcceptsIt(string name)
    {
        PgpCertificate cert = Cert(name);
        byte[] data = Encoding.UTF8.GetBytes("two-phase OpenPGP through gpg-agent\n");
        using var ms = new MemoryStream(data);
        PgpPreparedSignature prepared = PgpPreparedSignature.PrepareDetached(cert.Primary, ms, DateTimeOffset.UtcNow);
        string state = Write("pstate.der", prepared.Encode()), sigPath = Path.Combine(_work, "psig.bin");
        (int code, string log) = SignInOtherProcess("pgp", _f.Key(name).SignGrip, state, sigPath);
        Assert.True(code == 0, log);
        byte[] armored = PgpPreparedSignature.Decode(File.ReadAllBytes(state)).CompleteArmored(File.ReadAllBytes(sigPath));
        (int vc, byte[] _, string ve) = _f.GpgRun(null, "--verify", Write("p.asc", armored), Write("p.txt", data));
        Assert.True(vc == 0, ve);
    }

    [Fact]
    public void ThePreparedStateOfAKeyTheAgentDoesNotHoldIsRefusedByTheOtherProcessWithATypedError()
    {
        // A state for a key that is not in the agent: the signer process reports AgentKeyNotFoundException (exit 4) rather than anything else.
        using var rsa = RSA.Create(2048);
        PublicKeyInfo pk = PublicKeyInfo.FromAsymmetricAlgorithm(rsa);
        PreparedSignature prepared = PreparedSignature.Prepare(pk, SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256), [1], RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard, DateTimeOffset.UtcNow);
        string state = Write("foreign.der", prepared.Encode());
        (int code, string log) = SignInOtherProcess("core", "ABCDEF0123456789ABCDEF0123456789ABCDEF01", state, Path.Combine(_work, "x.bin"));
        Assert.Equal(4, code);
        Assert.Contains("AgentKeyNotFoundException", log, StringComparison.Ordinal);
    }
}
