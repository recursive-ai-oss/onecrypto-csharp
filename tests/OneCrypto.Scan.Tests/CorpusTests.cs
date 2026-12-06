using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.Cli.Scan;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Scan.Tests;

/// <summary>Scans the committed corpus with every detector and asserts what was found and how it was classified.</summary>
public sealed class CorpusTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
    private static readonly string Corpus = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Source())!, "../../testdata/scan"));
    private static readonly Lazy<InventoryReport> Report = new(() =>
    {
        var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = At, Detectors = ScanCommand.Detectors() });
        scanner.ScanPath(Corpus);
        return scanner.Build();
    });

    private static string Source([CallerFilePath] string p = "") => p;

    // The scanner reports paths with the platform's separator; GetFullPath makes the expected path use it too.
    private static string Full(string relative) => Path.GetFullPath(Path.Combine(Corpus, relative));

    private static IEnumerable<CryptoAsset> Under(string relative) =>
        Report.Value.Assets.Where(a => a.Location.Path == Full(relative));

    private static bool Has(CryptoAsset a, string algorithm, PqVerdict verdict) =>
        a.Algorithms.Any(u => u.Name.StartsWith(algorithm, StringComparison.OrdinalIgnoreCase) && u.Verdict == verdict);

    // File, algorithm name prefix, verdict: each row is one thing the scan has to see in that file.
    public static TheoryData<string, string, PqVerdict> Expected => new()
    {
        { "x509/rsa2048-sha256.pem", "RSA", PqVerdict.QuantumVulnerable },
        { "x509/rsa1024-sha1.pem", "RSA", PqVerdict.Weak },
        { "x509/ec-p256.pem", "ECDSA", PqVerdict.QuantumVulnerable },
        { "x509/ed25519.pem", "Ed25519", PqVerdict.QuantumVulnerable },
        { "x509/ed448.pem", "Ed448", PqVerdict.QuantumVulnerable },
        { "x509/mldsa65.pem", "ML-DSA", PqVerdict.PostQuantum },
        { "x509/mldsa44.pem", "ML-DSA", PqVerdict.PostQuantum },
        { "x509/slhdsa-sha2-128s.pem", "SLH-DSA", PqVerdict.PostQuantum },
        { "x509/rsa-pss.pem", "RSA", PqVerdict.QuantumVulnerable },
        { "x509/rsa2048.csr.pem", "RSA", PqVerdict.QuantumVulnerable },
        { "x509/bundle.p7b", "RSA", PqVerdict.QuantumVulnerable },
        { "keys/mlkem768.key.pem", "ML-KEM", PqVerdict.PostQuantum },
        { "keys/mlkem1024.key.pem", "ML-KEM", PqVerdict.PostQuantum },
        { "keys/mldsa87.key.pem", "ML-DSA", PqVerdict.PostQuantum },
        { "keys/x25519.key.pem", "X25519", PqVerdict.QuantumVulnerable },
        { "keys/rsa2048.pkcs1.pem", "RSA", PqVerdict.QuantumVulnerable },
        { "keys/rsa2048.legacy-aes128.pem", "AES", PqVerdict.SymmetricOk },
        { "keys/rsa2048.enc-pbe-sha1-3des.pem", "PKCS12-PBE", PqVerdict.Weak },
        { "keys/rsa2048.enc-pbes2-aes256.pem", "AES-256", PqVerdict.SymmetricOk },
        { "keys/ec-p256.enc-scrypt.pem", "scrypt", PqVerdict.SymmetricOk },
        { "pkcs12/rsa2048-modern.p12", "AES", PqVerdict.SymmetricOk },
        { "pkcs12/rsa1024-legacy-3des.p12", "PKCS12-PBE", PqVerdict.Weak },
        { "cms/signed-rsa2048-sha256.p7s", "RSA", PqVerdict.QuantumVulnerable },
        { "cms/signed-mldsa65.p7s", "ML-DSA", PqVerdict.PostQuantum },
        { "cms/enveloped-rsa-aes256cbc.p7m", "RSA", PqVerdict.QuantumVulnerable },
        { "cms/enveloped-ecdh-p256-aes128cbc.p7m", "ECDH", PqVerdict.QuantumVulnerable },
        { "cms/authenveloped-rsa-aes256gcm.p7m", "AES-256-GCM", PqVerdict.SymmetricOk },
        { "cms/timestamp-response.tsr", "RSA", PqVerdict.QuantumVulnerable },
        { "ssh/id_ed25519", "Ed25519", PqVerdict.QuantumVulnerable },
        { "ssh/id_rsa1024", "RSA", PqVerdict.Weak },
        { "ssh/id_rsa3072.pub", "RSA", PqVerdict.QuantumVulnerable },
        { "ssh/id_ecdsa521", "ECDSA", PqVerdict.QuantumVulnerable },
        { "ssh/authorized_keys", "RSA", PqVerdict.QuantumVulnerable },
        { "ssh/known_hosts_hashed", "Ed25519", PqVerdict.QuantumVulnerable },
        { "ssh/message.sshsig", "Ed25519", PqVerdict.QuantumVulnerable },
        { "openpgp/rsa2048.pub.asc", "RSA", PqVerdict.QuantumVulnerable },
        { "openpgp/rsa1024.pub.gpg", "RSA", PqVerdict.Weak },
        { "openpgp/cv25519.sec.asc", "Ed25519", PqVerdict.QuantumVulnerable },
        { "openpgp/message-to-rsa2048.asc", "RSA", PqVerdict.QuantumVulnerable },
        { "openpgp/message-rsa2048-sha1.sig", "SHA-1", PqVerdict.Weak },
        { "gnupg-home/pubring.kbx", "RSA", PqVerdict.QuantumVulnerable },
        { "pdf/signed-rsa2048.pdf", "RSA", PqVerdict.QuantumVulnerable },
        { "pdf/signed-ecdsa-p256.pdf", "ECDSA", PqVerdict.QuantumVulnerable },
        { "mail/smime-signed-rsa2048.eml", "RSA", PqVerdict.QuantumVulnerable },
        { "mail/smime-enveloped-rsa2048.eml", "RSA", PqVerdict.QuantumVulnerable },
        { "mail/pgpmime-encrypted-rsa2048.eml", "RSA", PqVerdict.QuantumVulnerable },
        { "mail/inline-pgp-clearsigned.eml", "Ed25519", PqVerdict.QuantumVulnerable },
        { "mail/all.mbox", "ECDSA", PqVerdict.QuantumVulnerable },
        { "x509/mldsa44.pem", "ML-DSA-44", PqVerdict.PostQuantum },
        { "x509/mldsa65.pem", "ML-DSA-65", PqVerdict.PostQuantum },
        { "x509/mldsa87.pem", "ML-DSA-87", PqVerdict.PostQuantum },
        { "x509/slhdsa-sha2-128s.pem", "SLH-DSA-SHA2-128s", PqVerdict.PostQuantum },
        { "x509/mldsa44.csr.pem", "ML-DSA-44", PqVerdict.PostQuantum },
        { "x509/mldsa65.csr.pem", "ML-DSA-65", PqVerdict.PostQuantum },
        { "x509/mldsa87.csr.pem", "ML-DSA-87", PqVerdict.PostQuantum },
        { "x509/slhdsa-sha2-128s.csr.pem", "SLH-DSA", PqVerdict.PostQuantum },
        { "x509/mlkem768.pem", "ML-KEM-768", PqVerdict.PostQuantum },
        { "x509/mlkem768-x25519.pem", "Composite ML-KEM (MlKem768X25519)", PqVerdict.Hybrid },
        { "keys/mlkem768-x25519.key.pem", "Composite ML-KEM (MlKem768X25519)", PqVerdict.Hybrid },
        { "cms/enveloped-mlkem768-x25519-aes256cbc.p7m", "Composite ML-KEM (MlKem768X25519)", PqVerdict.Hybrid },
        { "x509/hss-lms.pem", "HSS-LMS", PqVerdict.PostQuantum },
        { "x509/xmss.pem", "XMSS", PqVerdict.PostQuantum },
        { "x509/xmssmt.pem", "XMSSMT", PqVerdict.PostQuantum },
        { "keys/mldsa65.seed-only.key.pem", "ML-DSA-65", PqVerdict.PostQuantum },
        { "keys/mldsa65.priv-only.key.pem", "ML-DSA-65", PqVerdict.PostQuantum },
        { "keys/mldsa65.seed-priv.key.pem", "ML-DSA-65", PqVerdict.PostQuantum },
        { "keys/mlkem768.seed-only.key.pem", "ML-KEM-768", PqVerdict.PostQuantum },
        { "keys/mlkem768.priv-only.key.pem", "ML-KEM-768", PqVerdict.PostQuantum },
        { "keys/mlkem768.seed-priv.key.pem", "ML-KEM-768", PqVerdict.PostQuantum },
        { "keys/mldsa44.priv-only.key.pem", "ML-DSA-44", PqVerdict.PostQuantum },
        { "keys/mldsa87.seed-only.key.pem", "ML-DSA-87", PqVerdict.PostQuantum },
        { "keys/slhdsa-shake-256f.key.pem", "SLH-DSA-SHAKE-256f", PqVerdict.PostQuantum },
        { "cms/enveloped-mlkem768-aes256cbc.p7m", "ML-KEM-768", PqVerdict.PostQuantum },
        { "cms/signed-mldsa65.p7s", "ML-DSA-65", PqVerdict.PostQuantum },
        { "mail/all.pst", "RSA", PqVerdict.QuantumVulnerable },
        { "mail/all.pst", "Ed25519", PqVerdict.QuantumVulnerable },
        { "mail/msg/000003-enveloped-rsa.msg", "RSA", PqVerdict.QuantumVulnerable },
        { "mail/msg/000004-signed-ecdsa.msg", "ECDSA", PqVerdict.QuantumVulnerable },
        { "archives/zipcrypto.zip", "ZipCrypto", PqVerdict.Weak },
        { "archives/winzip-aes256.zip", "AES-256", PqVerdict.SymmetricOk },
        { "archives/encrypted-headers.7z", "AES-256", PqVerdict.SymmetricOk },
    };

    [Theory]
    [MemberData(nameof(Expected))]
    public void TheFileYieldsTheAlgorithmWithTheVerdict(string file, string algorithm, PqVerdict verdict)
    {
        Assert.Contains(Under(file), a => Has(a, algorithm, verdict));
    }

    [Theory]
    [InlineData("archives/plain.zip!rsa2048-sha256.pem")]
    [InlineData("archives/plain.7z!ec-p256.key.pem")]
    [InlineData("archives/plain.tar.gz!id_rsa1024")]
    [InlineData("archives/nested-zip-in-zip.zip!middle.zip!inner.zip!ec-p256.key.pem")]
    public void MembersOfArchivesAreInventoriedWhereTheyAre(string location)
    {
        string expected = Full(location.Split('!')[0]) + "!" + string.Join('!', location.Split('!').Skip(1));
        Assert.Contains(Report.Value.Assets, a => a.Location.ToString() == expected);
    }

    [Fact]
    public void TheExpansionBombAndTheDeepArchiveStopAtTheLimitsWithTypedIssues()
    {
        Assert.Contains(Report.Value.Issues, i => i.Kind == ScanIssueKind.LimitExceeded && i.Location.Path.EndsWith("bomb-128mib.zip", StringComparison.Ordinal));
        Assert.Contains(Report.Value.Issues, i => i.Kind == ScanIssueKind.LimitExceeded && i.Location.Path.EndsWith("deep-12.zip", StringComparison.Ordinal));
        Assert.True(Report.Value.Statistics.MaxDepthReached <= 8);
    }

    [Fact]
    public void EncryptedArchiveMembersAreReportedNotCrashed()
    {
        Assert.Contains(Report.Value.Issues, i => i.Kind == ScanIssueKind.Encrypted && i.Location.Path.EndsWith("zipcrypto.zip", StringComparison.Ordinal));
    }

    [Fact]
    public void EveryFindingNamesAnExistingAssetAndAFixCommand()
    {
        InventoryReport r = Report.Value;
        var ids = r.Assets.Select(a => a.Id).ToHashSet();
        Assert.NotEmpty(r.Findings);
        Assert.All(r.Findings, f =>
        {
            Assert.Contains(f.AssetId, ids);
            Assert.StartsWith("onecrypto fix ", f.Command, StringComparison.Ordinal);
        });
        Assert.Equal(r.Assets.Select(a => a.Id).Distinct().Count(), r.Assets.Count);
    }

    [Fact]
    public void FixVerbsFollowTheKindOfAsset()
    {
        InventoryReport r = Report.Value;
        bool Offers(string file, FixVerb verb) => r.Findings.Any(f => f.Location.Path == Full(file) && f.Verb == verb);
        Assert.True(Offers("x509/rsa2048-sha256.pem", FixVerb.Reissue));
        Assert.True(Offers("pdf/signed-rsa2048.pdf", FixVerb.ReSign));
        Assert.True(Offers("cms/enveloped-rsa-aes256cbc.p7m", FixVerb.ReEncrypt));
        Assert.True(Offers("ssh/id_rsa1024", FixVerb.Rotate));
    }

    [Fact]
    public void PostQuantumAssetsProduceNoFindings()
    {
        Assert.DoesNotContain(Report.Value.Findings, f => f.Location.Path == Full("x509/mldsa65.pem") && f.Severity > Severity.Info);
        Assert.DoesNotContain(Report.Value.Findings, f => f.Location.Path == Full("keys/mlkem768.key.pem"));
    }

    [Fact]
    public void ScanningTwiceGivesTheSameCbom()
    {
        string Cbom()
        {
            var s = new InventoryScanner(new ScanOptions { ReferenceTime = At, Detectors = ScanCommand.Detectors() });
            s.ScanPath(Full("x509"));
            using var ms = new MemoryStream();
            CbomWriter.Write(s.Build(), ms);
            return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(ms.ToArray()));
        }

        Assert.Equal(Cbom(), Cbom());
    }
}
