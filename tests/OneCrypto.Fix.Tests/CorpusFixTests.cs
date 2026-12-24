using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>Scan, fix, scan again, over the committed scan corpus: the asset is post-quantum afterwards and the finding is gone.</summary>
public sealed class CorpusFixTests
{
    private static readonly string Corpus = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Source())!, "../../testdata/scan"));

    private static string Source([CallerFilePath] string p = "") => p;

    private static InventoryReport Scan(params string[] paths)
    {
        var scanner = new InventoryScanner(new ScanOptions
        {
            ReferenceTime = Workdir.Now,
            Detectors = [new PdfSignatureDetector(), new OpenPgpDetector(), .. CoreDetectors.Default],
        });
        foreach (string p in paths)
        {
            scanner.ScanPath(p);
        }

        return scanner.Build();
    }

    private static string CopyIn(Workdir w, string relative)
    {
        string dest = w.File(Path.GetFileName(relative));
        File.Copy(Path.Combine(Corpus, relative), dest);
        return dest;
    }

    private static FixRequest Template(bool apply = true) => new() { AllowUnencryptedKey = true, Verb = FixVerb.Reissue, Path = "-", Now = Workdir.Now, Apply = apply };

    private static void AssertFixed(string[] outputs, params PqVerdict[] allowedOther)
    {
        InventoryReport after = Scan(outputs);
        Assert.NotEmpty(after.Assets);
        Assert.DoesNotContain(after.Findings, f => f.Severity >= Severity.Low);
        Assert.All(after.Assets.SelectMany(a => a.Algorithms).Where(u => u.Verdict is PqVerdict.QuantumVulnerable or PqVerdict.Weak), u => Assert.Contains(u.Verdict, allowedOther));
    }

    [Theory]
    [InlineData("x509/rsa2048-sha256.pem")]
    [InlineData("x509/ec-p256.pem")]
    [InlineData("x509/rsa1024-sha1.pem")]
    [InlineData("x509/ed25519.pem")]
    public void ACertificateAndItsKeyBecomePostQuantumFromTheFixList(string relative)
    {
        using var w = new Workdir();
        string file = CopyIn(w, relative);
        byte[] before = File.ReadAllBytes(file);
        InventoryReport report = Scan(file);
        Finding finding = Assert.Single(report.Findings, f => f.Verb == FixVerb.Reissue);
        Assert.EndsWith("--to ml-dsa-65", finding.Command, StringComparison.Ordinal);

        IReadOnlyList<FixOutcome> done = Fixing.Fix.ApplyList(report.Findings, Template());
        FixOutcome o = Assert.Single(done);
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(before, File.ReadAllBytes(file));
        string stem = Path.GetFileNameWithoutExtension(file);
        AssertFixed([w.File(stem + ".pq.pem"), w.File(stem + ".pq.key.pem")]);
    }

    [Fact]
    public void ARequestIsReissuedAsAPostQuantumRequest()
    {
        using var w = new Workdir();
        string file = CopyIn(w, "x509/rsa2048.csr.pem");
        FixOutcome o = Assert.Single(Fixing.Fix.ApplyList(Scan(file).Findings, Template()));
        Assert.True(o.Ran, o.Refusal);
        CertificateSigningRequest csr = CertificateSigningRequest.FromPem(File.ReadAllText(w.File("rsa2048.pq.csr.pem")));
        Assert.True(csr.VerifySignature().IsValid);
        Assert.Equal(KeyAlgorithm.MlDsa, csr.PublicKey.KeyAlgorithm);
        AssertFixed([w.File("rsa2048.pq.csr.pem"), w.File("rsa2048.pq.key.pem")]);
    }

    [Fact]
    public void ABareKeyIsReplacedByAPostQuantumKey()
    {
        using var w = new Workdir();
        string file = CopyIn(w, "keys/rsa2048.pkcs1.pem");
        FixOutcome o = Assert.Single(Fixing.Fix.ApplyList(Scan(file).Findings, Template()));
        Assert.True(o.Ran, o.Refusal);
        AssertFixed([w.File("rsa2048.pkcs1.pq.pem")]);
    }

    [Theory]
    [InlineData("ssh/id_rsa1024")]
    [InlineData("ssh/id_ed25519")]
    public void AnSshKeyIsRotatedAndTheWeakRsaFindingIsGone(string relative)
    {
        using var w = new Workdir();
        string file = CopyIn(w, relative);
        InventoryReport report = Scan(file);
        IReadOnlyList<FixOutcome> done = Fixing.Fix.ApplyList(report.Findings.Where(static f => f.Verb == FixVerb.Rotate), new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = "-", Now = Workdir.Now, Apply = true });
        FixOutcome o = Assert.Single(done);
        Assert.True(o.Ran, o.Refusal);
        InventoryReport after = Scan(w.File(Path.GetFileName(file) + ".pq"));
        Assert.DoesNotContain(after.Assets.SelectMany(a => a.Algorithms), u => u.Verdict == PqVerdict.Weak);
    }

    [Fact]
    public void ASignedMessageGainsAPostQuantumSignatureBesideTheOld()
    {
        using var w = new Workdir();
        string file = CopyIn(w, "cms/signed-rsa2048-sha256.p7s");
        SignedData old = SignedData.Parse(File.ReadAllBytes(file));
        string? content = null;
        if (!old.HasEncapsulatedContent)
        {
            content = w.File("content.bin");
            File.WriteAllText(content, "unknown");
        }

        // The corpus message may be detached over content we do not have; then the original cannot be verified and the fix refuses, which is itself the behaviour under test.
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = file, Now = Workdir.Now, Apply = true, DetachedContent = content, VerifyCertificates = [Path.Combine(Corpus, "x509/rsa2048-sha256.pem")] });
        if (!old.HasEncapsulatedContent)
        {
            Assert.False(o.Ran);
            Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
            return;
        }

        Assert.True(o.Ran, o.Refusal);
        SignedData fresh = SignedData.Parse(File.ReadAllBytes(w.File("signed-rsa2048-sha256.pq.p7s")));
        Assert.Equal(old.Signers.Count + 1, fresh.Signers.Count);
        AssertFixed([w.File("signed-rsa2048-sha256.pq.p7s")], PqVerdict.QuantumVulnerable);
    }

    [Fact]
    public void ASignedPdfGainsAPostQuantumSignatureAndKeepsTheOldOne()
    {
        using var w = new Workdir();
        string file = CopyIn(w, "pdf/signed-rsa2048.pdf");
        byte[] before = File.ReadAllBytes(file);
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = file, Now = Workdir.Now, Apply = true, VerifyCertificates = [Path.Combine(Corpus, "x509/rsa2048-sha256.pem")] }, new PdfFixHandler());
        Assert.True(o.Ran, o.Refusal);
        Assert.Equal(before, File.ReadAllBytes(file));
        byte[] fresh = File.ReadAllBytes(w.File("signed-rsa2048.pq.pdf"));
        Assert.True(fresh.AsSpan(0, before.Length).SequenceEqual(before), "an incremental update leaves the old bytes as they were");
        PadesReport report = PadesVerifier.Verify(fresh, new PadesVerifyOptions { ReferenceTime = Workdir.Now });
        Assert.Equal(2, report.Signatures.Count);
        Assert.Contains(Scan(w.File("signed-rsa2048.pq.pdf")).Assets.SelectMany(a => a.Algorithms), u => u.Verdict is PqVerdict.PostQuantum or PqVerdict.Hybrid);
    }
}
