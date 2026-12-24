using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Cli.Fixes;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>A re-sign puts the caller's signature only on what the caller, or somebody the caller vouches for, signed, unless forced.</summary>
public sealed class ReSignVouchingTests
{
    private static readonly DateTimeOffset Now = Workdir.Now;

    private static (ECDsa Key, Certificate Certificate) SelfSigned(string name)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate cert = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=" + name),
            NotBefore = Now.AddDays(-5),
            NotAfter = Now.AddDays(300),
            Extensions = [Extension.Create(new KeyUsageExtension(KeyUsages.DigitalSignature), critical: true)],
        }, X509Signer.FromECDsa(key));
        return (key, cert);
    }

    private static void WriteSigned(Workdir w, string file, ECDsa key, Certificate cert)
    {
        SignedData sd = SignedData.Create("pay the invoice"u8, [new CmsSignerSpec { Certificate = cert, Key = PrivateKey.FromECDsa(key), SigningTime = Now.AddDays(-1) }]);
        File.WriteAllBytes(w.File(file), sd.Encoded.ToArray());
        File.WriteAllText(w.File(file + ".signer.pem"), cert.ToPem());
    }

    private static FixRequest Request(Workdir w, string file) =>
        new() { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File(file), Target = FixTarget.Ed25519, Now = Now, Apply = true };

    private static (int Code, string Out) Tool(params string[] args)
    {
        var o = new StringWriter();
        int code = FixCommand.Run([.. args, "--unencrypted-key"], o, new StringWriter());
        return (code, o.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AStrangersMessageIsRefusedAndTheRefusalSaysWhoSignedAndWhatToPass(bool replace)
    {
        using var w = new Workdir();
        (ECDsa key, Certificate stranger) = SelfSigned("Stranger Nine");
        using (key)
        {
            WriteSigned(w, "s.p7m", key, stranger);
        }

        string[] args = replace ? ["re-sign", w.File("s.p7m"), "--apply", "--replace"] : ["re-sign", w.File("s.p7m"), "--apply"];
        (int code, string text) = Tool(args);
        Assert.Equal(1, code);
        Assert.Contains("s.p7m", text, StringComparison.Ordinal);
        Assert.Contains("Stranger Nine", text, StringComparison.Ordinal);
        Assert.Contains("--verify-cert", text, StringComparison.Ordinal);
        Assert.False(File.Exists(w.File("s.pq.p7m")));

        // Naming somebody else does not help; naming the signer does.
        w.MakePki();
        Assert.Equal(1, Tool([.. args, "--verify-cert", w.File("ca.pem")]).Code);
        (code, text) = Tool([.. args, "--verify-cert", w.File("s.p7m.signer.pem")]);
        Assert.True(code == 0, text);
    }

    [Fact]
    public void ForcingWithAReasonRecordsTheReasonAndTheSigner()
    {
        using var w = new Workdir();
        (ECDsa key, Certificate stranger) = SelfSigned("Stranger Nine");
        using (key)
        {
            WriteSigned(w, "s.p7m", key, stranger);
        }

        (int code, string text) = Tool("re-sign", w.File("s.p7m"), "--apply", "--force", "approved in ticket 4711");
        Assert.True(code == 0, text);
        Assert.Contains("ticket 4711", text, StringComparison.Ordinal);
        Assert.Contains("Stranger Nine", text, StringComparison.Ordinal);
    }

    [Fact]
    public void ASignerIssuedByAVouchedCaIsSignedAgainButTheIssuingCaAloneDoesNotVouch()
    {
        using var w = new Workdir();
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Vouched CA"), X509Signer.FromECDsa(rootKey), Now.AddDays(-30), TimeSpan.FromDays(3650));
        File.WriteAllText(w.File("ca.pem"), ca.Certificate.ToPem());
        File.WriteAllText(w.File("ca.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(rootKey).ToPem());
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate cert = ca.Issue(X509Signer.FromECDsa(key).PublicKey, DistinguishedName.Parse("CN=Code Signer"), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = Now.AddDays(-2),
            Validity = TimeSpan.FromDays(100),
            SubjectAlternativeNames = [GeneralName.Email("signer@example.test")],
        });
        WriteSigned(w, "s.p7m", key, cert);

        // --ca only issues the new signer's certificate.
        FixOutcome issuing = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Target = FixTarget.Ed25519, Now = Now, Apply = true, CaCertificate = w.File("ca.pem"), CaKey = w.File("ca.key.pem") });
        Assert.False(issuing.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, issuing.Failure);

        FixOutcome vouched = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Target = FixTarget.Ed25519, Now = Now, Apply = true, VerifyCertificates = [w.File("ca.pem")] });
        Assert.True(vouched.Ran, vouched.Refusal);
    }

    [Fact]
    public void ARenewedCertificateOnTheSameKeyIsTheCallersOwn()
    {
        using var w = new Workdir();
        (ECDsa key, Certificate old) = SelfSigned("Me");
        using (key)
        {
            WriteSigned(w, "s.p7m", key, old);
            Certificate renewed = CertificateBuilder.CreateSelfSigned(new CertificateOptions
            {
                Subject = DistinguishedName.Parse("CN=Me renewed"),
                NotBefore = Now.AddDays(-1),
                NotAfter = Now.AddDays(700),
            }, X509Signer.FromECDsa(key));
            File.WriteAllText(w.File("new.pem"), renewed.ToPem());
            File.WriteAllText(w.File("new.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(key).ToPem());
        }

        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Now = Now, Apply = true, SignerCertificate = w.File("new.pem"), SignerKey = w.File("new.key.pem") });
        Assert.True(o.Ran, o.Refusal);
    }

    [Fact]
    public void ARefusedFileInABatchDoesNotStopTheOthers()
    {
        using var w = new Workdir();
        (ECDsa mine, Certificate me) = SelfSigned("Me");
        (ECDsa theirs, Certificate stranger) = SelfSigned("Stranger Nine");
        using (mine)
        using (theirs)
        {
            WriteSigned(w, "a-theirs.p7m", theirs, stranger);
            WriteSigned(w, "b-mine.p7m", mine, me);
        }

        var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = Now });
        scanner.ScanPath(w.File("a-theirs.p7m"));
        scanner.ScanPath(w.File("b-mine.p7m"));
        IReadOnlyList<FixOutcome> done = Fixing.Fix.ApplyList(
            scanner.Build().Findings.Where(static f => f.Verb == FixVerb.ReSign),
            new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = "-", Now = Now, Apply = true, VerifyCertificates = [w.File("b-mine.p7m.signer.pem")] });
        Assert.Equal(2, done.Count);
        Assert.False(done.Single(static o => o.Request.Path.EndsWith("a-theirs.p7m", StringComparison.Ordinal)).Ran);
        FixOutcome ok = done.Single(static o => o.Request.Path.EndsWith("b-mine.p7m", StringComparison.Ordinal));
        Assert.True(ok.Ran, ok.Refusal);
    }

    private sealed class FixedTime(DateTimeOffset t) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => t;
    }

    private static PgpCertificate PgpKeyFor(string uid) => Pgp.GenerateKey(uid, password: null, time: new FixedTime(Now.AddDays(-10)));

    private static void PgpSign(Workdir w, string file, params PgpCertificate[] signers)
    {
        PgpSecretKey[] keys = [.. signers.Select(static c => PgpSecretKey.Unlock(c.FindSigningKey(Now)!))];
        using var sig = new MemoryStream();
        PgpMessageWriter.SignDetached(new MemoryStream(Encoding.UTF8.GetBytes("release 1.0")), sig, new PgpWriteOptions { Now = Now, Signers = keys, Armor = true });
        File.WriteAllBytes(w.File(file), sig.ToArray());
        File.WriteAllText(w.File("rel.txt"), "release 1.0");
        foreach (PgpSecretKey k in keys)
        {
            k.Dispose();
        }
    }

    private static FixOutcome PgpReSign(Workdir w, string signerKey, params string[] vouched) => Fixing.Fix.Run(
        new FixRequest
        {
            AllowUnencryptedKey = true, Verb = FixVerb.ReSign,
            Path = w.File("rel.asc"),
            Now = Now,
            Apply = false,
            DetachedContent = w.File("rel.txt"),
            SignerKey = w.File(signerKey),
            VerifyCertificates = [.. vouched.Select(w.File)],
        },
        new PgpFixHandler());

    [Fact]
    public void AnOpenPgpSignatureMadeWithTheSigningKeyIsTheCallersOwn()
    {
        using var w = new Workdir();
        PgpCertificate me = PgpKeyFor("Me <me@example.test>");
        PgpSign(w, "rel.asc", me);
        File.WriteAllBytes(w.File("me.key"), me.Export(armor: true));
        FixOutcome o = PgpReSign(w, "me.key");
        Assert.True(o.Ran, o.Refusal);
    }

    [Fact]
    public void EveryOpenPgpSignatureHasToBeVouchedFor()
    {
        using var w = new Workdir();
        PgpCertificate me = PgpKeyFor("Me <me@example.test>");
        PgpCertificate alice = PgpKeyFor("Alice <alice@example.test>");
        PgpCertificate stranger = PgpKeyFor("Stranger <stranger@example.test>");
        PgpSign(w, "rel.asc", alice, stranger);
        File.WriteAllBytes(w.File("me.key"), me.Export(armor: true));
        File.WriteAllBytes(w.File("alice.pub"), alice.ExportPublic(armor: true));
        File.WriteAllBytes(w.File("stranger.pub"), stranger.ExportPublic(armor: true));

        FixOutcome refused = PgpReSign(w, "me.key", "alice.pub");
        Assert.False(refused.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, refused.Failure);
        Assert.Contains("rel.asc", refused.Refusal, StringComparison.Ordinal);
        Assert.Contains(Convert.ToHexString(stranger.FindSigningKey(Now)!.Fingerprint), refused.Refusal, StringComparison.Ordinal);
        FixOutcome both = PgpReSign(w, "me.key", "alice.pub", "stranger.pub");
        Assert.True(both.Ran, both.Refusal);
    }

    [Fact]
    public void OneListOfVouchedCertificatesServesCmsAndOpenPgpFiles()
    {
        using var w = new Workdir();
        (ECDsa key, Certificate me) = SelfSigned("Me");
        using (key)
        {
            WriteSigned(w, "s.p7m", key, me);
        }

        PgpCertificate old = PgpKeyFor("Old <old@example.test>");
        PgpCertificate fresh = PgpKeyFor("New <new@example.test>");
        PgpSign(w, "rel.asc", old);
        File.WriteAllBytes(w.File("old.asc"), old.ExportPublic(armor: true));
        File.WriteAllBytes(w.File("old.gpg"), old.ExportPublic(armor: false));
        File.WriteAllBytes(w.File("new.key"), fresh.Export(armor: true));
        File.WriteAllBytes(w.File("me.der"), me.Encoded.ToArray());
        File.WriteAllText(w.File("notes.txt"), "not a certificate");

        foreach (string[] list in new[] { new[] { "s.p7m.signer.pem", "old.asc" }, ["me.der", "old.gpg"] })
        {
            string[] vouched = [.. list.Select(w.File)];
            FixOutcome cms = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Target = FixTarget.Ed25519, Now = Now, VerifyCertificates = vouched });
            Assert.True(cms.Ran, cms.Refusal);
            FixOutcome pgp = PgpReSign(w, "new.key", list);
            Assert.True(pgp.Ran, pgp.Refusal);
        }

        FixOutcome badCms = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Target = FixTarget.Ed25519, Now = Now, VerifyCertificates = [w.File("notes.txt")] });
        FixOutcome badPgp = PgpReSign(w, "new.key", "notes.txt");
        foreach (FixOutcome bad in new[] { badCms, badPgp })
        {
            Assert.False(bad.Ran);
            Assert.Contains("notes.txt", bad.Refusal, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AChainFileVouchesForItsEndEntityCertificateNotForEverythingItsIssuerSigned(bool pkcs12)
    {
        using var w = new Workdir();
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Issuing CA"), X509Signer.FromECDsa(rootKey), Now.AddDays(-30), TimeSpan.FromDays(3650));
        Certificate Issue(ECDsa key, string name) => ca.Issue(X509Signer.FromECDsa(key).PublicKey, DistinguishedName.Parse("CN=" + name), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = Now.AddDays(-2),
            Validity = TimeSpan.FromDays(100),
            SubjectAlternativeNames = [GeneralName.Email("signer@example.test")],
        });
        using var mine = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var theirs = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate me = Issue(mine, "Me");
        WriteSigned(w, "mine.p7m", mine, me);
        WriteSigned(w, "theirs.p7m", theirs, Issue(theirs, "Somebody Else"));

        string chain = w.File(pkcs12 ? "chain.pfx" : "fullchain.pem");
        if (pkcs12)
        {
            File.WriteAllBytes(chain, Pkcs12File.Create(PrivateKeyInfo.FromAsymmetricAlgorithm(mine), me, [ca.Certificate], "pw").Encoded.ToArray());
        }
        else
        {
            File.WriteAllText(chain, me.ToPem() + "\n" + ca.Certificate.ToPem());
        }

        FixOutcome Run(string file) => Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File(file), Target = FixTarget.Ed25519, Now = Now, VerifyCertificates = [chain], Password = _ => "pw" });
        FixOutcome own = Run("mine.p7m");
        Assert.True(own.Ran, own.Refusal);
        FixOutcome other = Run("theirs.p7m");
        Assert.False(other.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, other.Failure);
    }

    // ---- a CA of the caller issuing the new signer's certificate ----

    private static (CertificateAuthority Ca, ECDsa Key) WriteCa(Workdir w, string name, string file)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=" + name), X509Signer.FromECDsa(key), Now.AddDays(-30), TimeSpan.FromDays(3650));
        File.WriteAllText(w.File(file + ".pem"), ca.Certificate.ToPem());
        File.WriteAllText(w.File(file + ".key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(key).ToPem());
        return (ca, key);
    }

    private static (ECDsa Key, Certificate Certificate) IssuedBy(CertificateAuthority ca, string name)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key, ca.Issue(X509Signer.FromECDsa(key).PublicKey, DistinguishedName.Parse("CN=" + name), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = Now.AddDays(-2),
            Validity = TimeSpan.FromDays(100),
            SubjectAlternativeNames = [GeneralName.Email("signer@example.test")],
        }));
    }

    private static FixRequest ByCa(Workdir w, string file, bool force = false, bool apply = true, params string[] vouched) => new()
    {
        AllowUnencryptedKey = true, Verb = FixVerb.ReSign,
        Path = w.File(file),
        Target = FixTarget.Ed25519,
        Now = Now,
        Apply = apply,
        CaCertificate = w.File("ca.pem"),
        CaKey = w.File("ca.key.pem"),
        VerifyCertificates = [.. vouched.Select(w.File)],
        Force = force,
        ForceReason = force ? "approved in ticket 4711" : null,
    };

    private static void AssertNothingIssued(Workdir w, FixOutcome o, string file)
    {
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
        Assert.Contains(file, o.Refusal, StringComparison.Ordinal);
        Assert.Contains("--signer-cert and --signer-key", o.Refusal, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(w.Path, "*.pq.*"));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public void TheCaDoesNotCertifyTheNamesOfASignerNobodyVouchesFor(bool force, bool apply)
    {
        using var w = new Workdir();
        (CertificateAuthority ca, ECDsa caKey) = WriteCa(w, "My CA", "ca");
        (ECDsa key, Certificate stranger) = SelfSigned("Stranger Nine");
        using (caKey)
        using (key)
        {
            WriteSigned(w, "s.p7m", key, stranger);
        }

        AssertNothingIssued(w, Fixing.Fix.Run(ByCa(w, "s.p7m", force, apply, "ca.pem")), "s.p7m");
        (int code, string text) = Tool("re-sign", w.File("s.p7m"), "--verify-cert", w.File("ca.pem"), "--ca", w.File("ca.pem"), "--ca-key", w.File("ca.key.pem"), "--force", "test");
        Assert.Equal(1, code);
        Assert.Contains("--signer-cert", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TheCaDoesNotCertifyTheNamesOfASignatureThatDoesNotVerify()
    {
        using var w = new Workdir();
        (CertificateAuthority ca, ECDsa caKey) = WriteCa(w, "My CA", "ca");
        (ECDsa key, Certificate signer) = IssuedBy(ca, "Code Signer");
        using (caKey)
        using (key)
        {
            SignedData sd = SignedData.Create("pay the invoice"u8, [new CmsSignerSpec { Certificate = signer, Key = PrivateKey.FromECDsa(key), SigningTime = Now.AddDays(-1) }], new SignedDataOptions { Detached = true });
            File.WriteAllBytes(w.File("s.p7s"), sd.Encoded.ToArray());
        }

        File.WriteAllText(w.File("doc.txt"), "pay the invoice, please");
        FixRequest request = ByCa(w, "s.p7s", force: true, vouched: "ca.pem");
        FixOutcome o = Fixing.Fix.Run(new FixRequest { Verb = request.Verb, Path = request.Path, Now = Now, Apply = true, Target = request.Target, CaCertificate = request.CaCertificate, CaKey = request.CaKey, VerifyCertificates = request.VerifyCertificates, Force = true, ForceReason = request.ForceReason, DetachedContent = w.File("doc.txt") });
        AssertNothingIssued(w, o, "s.p7s");
    }

    [Fact]
    public void ACertificateNamedForItsKeyAloneDoesNotGiveItsNamesToTheCa()
    {
        using var w = new Workdir();
        (CertificateAuthority ca, ECDsa caKey) = WriteCa(w, "My CA", "ca");
        caKey.Dispose();
        (ECDsa key, Certificate inMessage) = SelfSigned("Me");
        using (key)
        {
            WriteSigned(w, "s.p7m", key, inMessage);
            Certificate other = CertificateBuilder.CreateSelfSigned(new CertificateOptions
            {
                Subject = DistinguishedName.Parse("CN=Me renewed"),
                NotBefore = Now.AddDays(-1),
                NotAfter = Now.AddDays(700),
            }, X509Signer.FromECDsa(key));
            File.WriteAllText(w.File("other.pem"), other.ToPem());
        }

        AssertNothingIssued(w, Fixing.Fix.Run(ByCa(w, "s.p7m", vouched: "other.pem")), "s.p7m");
        FixOutcome named = Fixing.Fix.Run(ByCa(w, "s.p7m", vouched: "s.p7m.signer.pem"));
        Assert.True(named.Ran, named.Refusal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheCaCertifiesTheNamesOfTheAcceptedSignerNotOfTheFirstCertificate(bool force)
    {
        using var w = new Workdir();
        (CertificateAuthority ca, ECDsa caKey) = WriteCa(w, "My CA", "ca");
        (ECDsa mine, Certificate me) = IssuedBy(ca, "Code Signer");
        (ECDsa theirs, Certificate stranger) = SelfSigned("Stranger Nine");
        using (caKey)
        using (mine)
        using (theirs)
        {
            // Without force every signer has to be vouched for, so the second signer is then another of the CA's.
            (ECDsa secondKey, Certificate second) = force ? (theirs, stranger) : IssuedBy(ca, "Second Signer");
            SignedData sd = SignedData.Create("pay the invoice"u8,
            [
                new CmsSignerSpec { Certificate = second, Key = PrivateKey.FromECDsa(secondKey), SigningTime = Now.AddDays(-1) },
                new CmsSignerSpec { Certificate = me, Key = PrivateKey.FromECDsa(mine), SigningTime = Now.AddDays(-1) },
            ]);
            File.WriteAllBytes(w.File("s.p7m"), sd.Encoded.ToArray());
            if (!force)
            {
                secondKey.Dispose();
            }
        }

        FixOutcome o = Fixing.Fix.Run(ByCa(w, "s.p7m", force, vouched: "ca.pem"));
        Assert.True(o.Ran, o.Refusal);
        Certificate issued = Certificate.FromPem(File.ReadAllText(w.File("s.pq.signer.pem")));
        SignedData before = SignedData.Parse(File.ReadAllBytes(w.File("s.p7m")));
        string expected = force
            ? "CN=Code Signer"
            : before.Verify(new SignedDataVerifyOptions { ReferenceTime = Now }).Signers[0].Certificate!.Subject.ToString();
        Assert.Equal(expected, issued.Subject.ToString());
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(w.File("s.pq.signer.key.pem")));
        }
    }

    [Fact]
    public void ForceWithASignerTheCallerNamesStillSignsAndSoDoesASelfSignedKeyWithoutACa()
    {
        using var w = new Workdir();
        (ECDsa key, Certificate stranger) = SelfSigned("Stranger Nine");
        (ECDsa mine, Certificate me) = SelfSigned("Me");
        using (key)
        using (mine)
        {
            WriteSigned(w, "s.p7m", key, stranger);
            File.WriteAllText(w.File("new.pem"), me.ToPem());
            File.WriteAllText(w.File("new.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(mine).ToPem());
        }

        FixOutcome named = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Now = Now, SignerCertificate = w.File("new.pem"), SignerKey = w.File("new.key.pem"), CaCertificate = w.File("new.pem"), Force = true, ForceReason = "test" });
        Assert.True(named.Ran, named.Refusal);
        FixOutcome selfSigned = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Now = Now, Target = FixTarget.Ed25519, Force = true, ForceReason = "test" });
        Assert.True(selfSigned.Ran, selfSigned.Refusal);
    }

    [Fact]
    public void ASignerCertificateMarkedAsACaDoesNotGiveItsNamesToTheCaButReSignsWithASignerTheCallerGives()
    {
        using var w = new Workdir();
        (CertificateAuthority ca, ECDsa caKey) = WriteCa(w, "My CA", "ca");
        caKey.Dispose();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate marked = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=Me"),
            NotBefore = Now.AddDays(-5),
            NotAfter = Now.AddDays(300),
            Extensions = [Extension.Create(new BasicConstraints(true), critical: true)],
        }, X509Signer.FromECDsa(key));
        WriteSigned(w, "s.p7m", key, marked);
        (ECDsa mine, Certificate me) = SelfSigned("New Me");
        using (mine)
        {
            File.WriteAllText(w.File("new.pem"), me.ToPem());
            File.WriteAllText(w.File("new.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(mine).ToPem());
        }

        FixOutcome refused = Fixing.Fix.Run(ByCa(w, "s.p7m", vouched: "s.p7m.signer.pem"));
        AssertNothingIssued(w, refused, "s.p7m");
        Assert.Contains("a certificate marked as a CA does not count", refused.Refusal, StringComparison.Ordinal);
        Assert.Contains("Signed by: \"CN=Me\"", refused.Refusal, StringComparison.Ordinal);

        FixOutcome given = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("s.p7m"), Now = Now, Apply = true, SignerCertificate = w.File("new.pem"), SignerKey = w.File("new.key.pem"), VerifyCertificates = [w.File("s.p7m.signer.pem")] });
        Assert.True(given.Ran, given.Refusal);
    }
}
