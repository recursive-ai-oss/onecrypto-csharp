using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>A small PKI in a temporary directory: a CA, a TLS server certificate, and files for each.</summary>
internal sealed class Workdir : IDisposable
{
    public static readonly DateTimeOffset Now = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);

    public Workdir()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "onecrypto-fix-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => Directory.Delete(Path, recursive: true);

    /// <summary>A P-256 root CA and a server certificate with a SAN and a server-auth EKU, written as PEM files.</summary>
    public (CertificateAuthority Ca, Certificate Leaf) MakePki()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Signer caSigner = X509Signer.FromECDsa(caKey);
        CertificateAuthority ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Fix Test Root,O=Test"), caSigner, Now.AddDays(-30), TimeSpan.FromDays(3650));
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate leaf = ca.Issue(X509Signer.FromECDsa(leafKey).PublicKey, DistinguishedName.Parse("CN=www.example.test"), new CertificateIssueOptions
        {
            Profile = CertificateProfile.TlsServer,
            NotBefore = Now.AddDays(-1),
            Validity = TimeSpan.FromDays(90),
            SubjectAlternativeNames = [GeneralName.Dns("www.example.test"), GeneralName.Dns("example.test")],
        });
        System.IO.File.WriteAllText(File("ca.pem"), ca.Certificate.ToPem());
        System.IO.File.WriteAllText(File("ca.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(caKey).ToPem());
        System.IO.File.WriteAllText(File("leaf.pem"), leaf.ToPem());
        return (ca, leaf);
    }

    public FixRequest Request(FixVerb verb, string file, FixTarget target, bool apply = true) => new()
    {
        Verb = verb,
        AllowUnencryptedKey = true,
        Path = File(file),
        Target = target,
        Now = Now,
        Apply = apply,
    };
}

public sealed class ReissueTests
{
    [Fact]
    public void ASelfIssuedCertificateGetsANewSelfSignedOneAndTheOldFileIsUntouched()
    {
        using var w = new Workdir();
        w.MakePki();
        byte[] before = File.ReadAllBytes(w.File("ca.pem"));
        FixOutcome o = Fixing.Fix.Run(w.Request(FixVerb.Reissue, "ca.pem", FixTarget.Ed25519));
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(before, File.ReadAllBytes(w.File("ca.pem")));
        Certificate fresh = Certificate.FromPem(File.ReadAllText(w.File("ca.pq.pem")));
        Certificate old = Certificate.FromPem(File.ReadAllText(w.File("ca.pem")));
        Assert.Equal(KeyAlgorithm.Ed25519, fresh.PublicKey.KeyAlgorithm);
        Assert.True(fresh.IsSelfSigned);
        Assert.Equal(old.Subject.ToString(), fresh.Subject.ToString());
        Assert.Equal(old.NotAfter - old.NotBefore, fresh.NotAfter - fresh.NotBefore);
        Assert.True(fresh.BasicConstraints!.IsCA);
        Assert.NotEqual(0, new FileInfo(w.File("ca.pq.key.pem")).Length);
    }

    [Fact]
    public void ACaIssuedReplacementKeepsSubjectNamesUsageAndValidityLength()
    {
        using var w = new Workdir();
        (_, Certificate leaf) = w.MakePki();
        FixRequest r = new()
        {
            AllowUnencryptedKey = true, Verb = FixVerb.Reissue,
            Path = w.File("leaf.pem"),
            Target = FixTarget.Ed25519,
            Now = Workdir.Now,
            Apply = true,
            CaCertificate = w.File("ca.pem"),
            CaKey = w.File("ca.key.pem"),
        };
        FixOutcome o = Fixing.Fix.Run(r);
        Assert.True(o.Ran, o.Refusal);
        Certificate fresh = Certificate.FromPem(File.ReadAllText(w.File("leaf.pq.pem")));
        Assert.Equal(leaf.Subject.ToString(), fresh.Subject.ToString());
        Assert.Equal(leaf.SubjectAlternativeName!.Names.Count, fresh.SubjectAlternativeName!.Names.Count);
        Assert.Equal(leaf.ExtendedKeyUsage!.Purposes, fresh.ExtendedKeyUsage!.Purposes);
        Assert.Equal(leaf.KeyUsage!.Usages, fresh.KeyUsage!.Usages);
        Assert.Equal(leaf.NotAfter - leaf.NotBefore, fresh.NotAfter - fresh.NotBefore);
        Certificate ca = Certificate.FromPem(File.ReadAllText(w.File("ca.pem")));
        Assert.True(fresh.VerifySignature(ca).IsValid);
        Assert.Equal(KeyAlgorithm.Ed25519, fresh.PublicKey.KeyAlgorithm);
    }

    [Fact]
    public void WithoutACaAnotherCasCertificateBecomesARequestThatVerifies()
    {
        using var w = new Workdir();
        w.MakePki();
        FixOutcome o = Fixing.Fix.Run(w.Request(FixVerb.Reissue, "leaf.pem", FixTarget.Ed25519));
        Assert.True(o.Ran, o.Refusal);
        Assert.False(File.Exists(w.File("leaf.pq.pem")));
        CertificateSigningRequest csr = CertificateSigningRequest.FromPem(File.ReadAllText(w.File("leaf.pq.csr.pem")));
        Assert.True(csr.VerifySignature().IsValid);
        Assert.Equal("CN=www.example.test", csr.Subject.ToString());
        Assert.Equal(2, csr.RequestedExtensions.Get<SubjectAlternativeName>()!.Names.Count);
    }

    [Fact]
    public void ADryRunWritesNothingAndAnExistingResultIsNeverOverwritten()
    {
        using var w = new Workdir();
        w.MakePki();
        FixOutcome dry = Fixing.Fix.Run(w.Request(FixVerb.Reissue, "ca.pem", FixTarget.Ed25519, apply: false));
        Assert.True(dry.Ran);
        Assert.Empty(dry.WrittenPaths);
        Assert.False(File.Exists(w.File("ca.pq.pem")));
        Assert.True(Fixing.Fix.Run(w.Request(FixVerb.Reissue, "ca.pem", FixTarget.Ed25519)).Ran);
        FixOutcome again = Fixing.Fix.Run(w.Request(FixVerb.Reissue, "ca.pem", FixTarget.Ed25519));
        Assert.False(again.Ran);
        Assert.Contains("already exists", again.Refusal, StringComparison.Ordinal);
    }

    [Fact]
    public void AnEncryptionAlgorithmIsRefusedForASigningCertificate()
    {
        using var w = new Workdir();
        w.MakePki();
        FixOutcome o = Fixing.Fix.Run(w.Request(FixVerb.Reissue, "leaf.pem", FixTarget.MlKem768));
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.UnsupportedTarget, o.Failure);
    }

    [Fact]
    public void ALocationInsideAContainerIsRefusedWithAReason()
    {
        using var w = new Workdir();
        FixOutcome o = Fixing.Fix.Run(w.Request(FixVerb.Reissue, "bundle.zip!inner.pem", FixTarget.Ed25519));
        Assert.False(o.Ran);
        Assert.Contains("container", o.Refusal, StringComparison.Ordinal);
    }
}

public sealed class ReSignTests
{
    private static (string File, Certificate Signer) MakeSigned(Workdir w, bool detached, out byte[] content)
    {
        content = Encoding.UTF8.GetBytes("pay the invoice, please");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Signer signer = X509Signer.FromECDsa(key);
        Certificate cert = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=Old Signer"),
            NotBefore = Workdir.Now.AddDays(-5),
            NotAfter = Workdir.Now.AddDays(300),
            Extensions = [Extension.Create(new KeyUsageExtension(KeyUsages.DigitalSignature), critical: true)],
        }, signer);
        SignedData sd = SignedData.Create(content, [new CmsSignerSpec { Certificate = cert, Key = PrivateKey.FromECDsa(key), SigningTime = Workdir.Now.AddDays(-1) }], new SignedDataOptions { Detached = detached });
        File.WriteAllBytes(w.File(detached ? "doc.p7s" : "doc.p7m"), sd.Encoded.ToArray());
        File.WriteAllText(w.File("old.pem"), cert.ToPem());
        if (detached)
        {
            File.WriteAllBytes(w.File("doc.txt"), content);
        }

        return (detached ? "doc.p7s" : "doc.p7m", cert);
    }

    private static FixRequest Request(Workdir w, string file) =>
        new() { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, VerifyCertificates = [w.File("old.pem")], Path = w.File(file), Target = FixTarget.Ed25519, Now = Workdir.Now, Apply = true };

    [Fact]
    public void TheOldSignerStaysBesideTheNewOneAndBothVerify()
    {
        using var w = new Workdir();
        (string f, _) = MakeSigned(w, detached: false, out byte[] content);
        byte[] before = File.ReadAllBytes(w.File(f));
        FixOutcome o = Fixing.Fix.Run(Request(w, f));
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(before, File.ReadAllBytes(w.File(f)));
        SignedData sd = SignedData.Parse(File.ReadAllBytes(w.File("doc.pq.p7m")));
        Assert.Equal(2, sd.Signers.Count);
        Assert.Equal(content, sd.EncapsulatedContent.ToArray());
        SignedDataReport rep = sd.Verify(new SignedDataVerifyOptions { ReferenceTime = Workdir.Now });
        Assert.True(rep.IsValid, string.Join("; ", rep.Signers.SelectMany(s => s.Checks).Where(c => c.Status == CmsCheckStatus.Failed).Select(c => c.Reason)));
        Assert.True(File.Exists(w.File("doc.pq.signer.key.pem")));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(w.File("doc.pq.signer.key.pem")));
        }

        Assert.Contains(o.Result!.Items, i => i.Action == FixAction.Kept && i.Artefact == "old-signature");
    }

    [Fact]
    public void ReplaceLeavesOnlyTheNewSigner()
    {
        using var w = new Workdir();
        (string f, _) = MakeSigned(w, detached: false, out _);
        Assert.True(Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, VerifyCertificates = [w.File("old.pem")], Path = w.File(f), Target = FixTarget.Ed25519, Now = Workdir.Now, Apply = true, Replace = true }).Ran);
        SignedData sd = SignedData.Parse(File.ReadAllBytes(w.File("doc.pq.p7m")));
        Assert.Single(sd.Signers);
        Assert.Equal("1.3.101.112", sd.Signers[0].SignatureAlgorithm.Oid);
    }

    [Fact]
    public void ADetachedSignatureNeedsItsContentAndThenVerifiesAgainstIt()
    {
        using var w = new Workdir();
        (string f, _) = MakeSigned(w, detached: true, out byte[] content);
        FixOutcome none = Fixing.Fix.Run(Request(w, f));
        Assert.False(none.Ran);
        Assert.Equal(FixFailure.MissingInput, none.Failure);
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, VerifyCertificates = [w.File("old.pem")], Path = w.File(f), Target = FixTarget.Ed25519, Now = Workdir.Now, Apply = true, DetachedContent = w.File("doc.txt") });
        Assert.True(o.Ran, o.Refusal);
        SignedData sd = SignedData.Parse(File.ReadAllBytes(w.File("doc.pq.p7s")));
        Assert.Equal(2, sd.Signers.Count);
        Assert.True(sd.Verify(content, new SignedDataVerifyOptions { ReferenceTime = Workdir.Now }).IsValid);
    }

    [Fact]
    public void AnOriginalThatDoesNotVerifyIsRefusedUnlessForcedWithAReason()
    {
        using var w = new Workdir();
        (string f, _) = MakeSigned(w, detached: true, out _);
        File.WriteAllText(w.File("doc.txt"), "pay the invoice, please!");
        FixRequest Req(bool force, string? reason) => new() { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, VerifyCertificates = [w.File("old.pem")], Path = w.File(f), Target = FixTarget.Ed25519, Now = Workdir.Now, Apply = true, DetachedContent = w.File("doc.txt"), Force = force, ForceReason = reason };
        FixOutcome refused = Fixing.Fix.Run(Req(false, null));
        Assert.False(refused.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, refused.Failure);
        Assert.False(File.Exists(w.File("doc.pq.p7s")));
        Assert.Equal(FixFailure.MissingInput, Fixing.Fix.Run(Req(true, " ")).Failure);
        FixOutcome forced = Fixing.Fix.Run(Req(true, "the content was corrected after signing"));
        Assert.True(forced.Ran, forced.Refusal);
        Assert.Contains(forced.Result!.Items, i => i.Description.Contains("corrected after signing", StringComparison.Ordinal));
    }

    [Fact]
    public void ASignerFromTheCallerIsUsedAsIs()
    {
        using var w = new Workdir();
        (string f, _) = MakeSigned(w, detached: false, out _);
        Primitives.Ed25519PrivateKey k = Primitives.Ed25519PrivateKey.Generate();
        using ISigningKey sk = PrivateKey.FromEd25519(k);
        Certificate cert = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=New Signer"),
            NotBefore = Workdir.Now.AddDays(-1),
            NotAfter = Workdir.Now.AddDays(100),
        }, X509Signer.FromKey(sk));
        File.WriteAllText(w.File("new.pem"), cert.ToPem());
        File.WriteAllText(w.File("new.key.pem"), PrivateKeyInfo.FromEd25519(k).ToPem());
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, VerifyCertificates = [w.File("old.pem")], Path = w.File(f), Target = FixTarget.Ed25519, Now = Workdir.Now, Apply = true, SignerCertificate = w.File("new.pem"), SignerKey = w.File("new.key.pem") });
        Assert.True(o.Ran, o.Refusal);
        Assert.False(File.Exists(w.File("doc.pq.signer.key.pem")));
        Assert.Equal(2, SignedData.Parse(File.ReadAllBytes(w.File("doc.pq.p7m"))).Signers.Count);
    }
}

public sealed class RotateTests
{
    [Fact]
    public void AnRsaSshKeyMovesToEd25519BesideTheOldOne()
    {
        using var w = new Workdir();
        using RSA rsa = RSA.Create(2048);
        SshPrivateKey old = SshPrivateKey.Create(PrivateKeyInfo.FromAsymmetricAlgorithm(rsa), "me@laptop", default);
        File.WriteAllText(w.File("id_rsa"), old.ToPem());
        byte[] before = File.ReadAllBytes(w.File("id_rsa"));
        FixOutcome o = Fixing.Fix.Run(w.Request(FixVerb.Rotate, "id_rsa", FixTarget.Ed25519));
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(before, File.ReadAllBytes(w.File("id_rsa")));
        SshPrivateKey fresh = SshPrivateKey.FromPem(File.ReadAllText(w.File("id_rsa.pq")));
        Assert.Equal(SshKeyType.Ed25519, fresh.PublicKey.Type);
        Assert.Equal("me@laptop", fresh.Open(string.Empty).Comment);
        SshPublicKey pub = SshPublicKey.ParseAuthorizedKey(File.ReadAllText(w.File("id_rsa.pq.pub")).Trim());
        Assert.Equal(fresh.PublicKey, pub);
        Assert.Contains(o.Result!.Items, i => i.Artefact == "post-quantum" && i.Description.Contains("no post-quantum", StringComparison.Ordinal));
    }

    [Fact]
    public void AnSshKeyCannotMoveToAPostQuantumTarget()
    {
        using var w = new Workdir();
        using RSA rsa = RSA.Create(2048);
        File.WriteAllText(w.File("id_rsa"), SshPrivateKey.Create(PrivateKeyInfo.FromAsymmetricAlgorithm(rsa), "x", default).ToPem());
        FixOutcome o = Fixing.Fix.Run(w.Request(FixVerb.Rotate, "id_rsa", FixTarget.MlDsa65));
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.UnsupportedTarget, o.Failure);
    }
}

public sealed class ReEncryptTests
{
    [Fact]
    public void RecipientsWithoutAPostQuantumKeyAreRefusedBeforeAnythingIsDecrypted()
    {
        using var w = new Workdir();
        (_, Certificate leaf) = w.MakePki();
        using RSA rsa = RSA.Create(2048);
        Certificate rcpt = CertificateBuilder.CreateSelfSigned(new CertificateOptions { Subject = DistinguishedName.Parse("CN=R"), NotBefore = Workdir.Now.AddDays(-1), NotAfter = Workdir.Now.AddDays(10) }, X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256));
        EnvelopedData ed = EnvelopedData.Create(Encoding.UTF8.GetBytes("secret"), [CmsRecipient.KeyTransport(rcpt)]);
        File.WriteAllBytes(w.File("m.p7m"), ed.Encoded.ToArray());
        File.WriteAllText(w.File("rcpt.pem"), rcpt.ToPem());
        File.WriteAllText(w.File("rcpt.key.pem"), PrivateKeyInfo.FromAsymmetricAlgorithm(rsa).ToPem());
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReEncrypt, Path = w.File("m.p7m"), Now = Workdir.Now, Apply = true, DecryptionKey = w.File("rcpt.key.pem"), DecryptionCertificate = w.File("rcpt.pem"), Recipients = [w.File("leaf.pem")] });
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.UnsupportedTarget, o.Failure);
        Assert.False(File.Exists(w.File("m.pq.p7m")));
        _ = leaf;
    }
}

public sealed class PolicyDefaultTests
{
    [Fact]
    public void ThePolicyChoosesTheTargetWhenNoneIsNamed()
    {
        Assert.Equal(FixTarget.CompositeMlDsa65Ed25519, FixTarget.DefaultSignature(CryptoPolicy.Standard));
        Assert.Equal(FixTarget.X25519MlKem768, FixTarget.DefaultEncryption(CryptoPolicy.Standard));
        Assert.Equal(FixTarget.MlDsa87, FixTarget.DefaultSignature(CryptoPolicy.Cnsa2));
        Assert.Equal(FixTarget.MlKem1024, FixTarget.DefaultEncryption(CryptoPolicy.Cnsa2));
        Assert.Equal(FixFailure.UnsupportedTarget, Assert.Throws<FixException>(() => FixTarget.DefaultSignature(CryptoPolicy.Permissive)).Failure);
    }

    [Theory]
    [InlineData(false, KeyAlgorithm.CompositeMlDsa)]
    [InlineData(true, KeyAlgorithm.MlDsa)]
    public void AReissueWithoutATargetFollowsThePolicy(bool cnsa2, KeyAlgorithm expected)
    {
        using var w = new Workdir();
        w.MakePki();
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = w.File("ca.pem"), Now = Workdir.Now, Apply = true, Policy = cnsa2 ? CryptoPolicy.Cnsa2 : CryptoPolicy.Standard });
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(expected, Certificate.FromPem(File.ReadAllText(w.File("ca.pq.pem"))).PublicKey.KeyAlgorithm);
    }
}
