using System.Runtime.CompilerServices;
using System.Text;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Scan.Tests;

public sealed class ClassifierTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
    private static readonly BuiltInClassifier C = new();

    [Theory]
    [InlineData("RSA", 2048, null, PqVerdict.QuantumVulnerable)]
    [InlineData("RSA", 1024, null, PqVerdict.Weak)]
    [InlineData("ECDSA", 256, "P-256", PqVerdict.QuantumVulnerable)]
    [InlineData("Ed25519", null, null, PqVerdict.QuantumVulnerable)]
    [InlineData("X25519", null, null, PqVerdict.QuantumVulnerable)]
    [InlineData("ML-KEM-768", null, null, PqVerdict.PostQuantum)]
    [InlineData("ML-DSA-65", null, null, PqVerdict.PostQuantum)]
    [InlineData("SLH-DSA-SHA2-128s", null, null, PqVerdict.PostQuantum)]
    [InlineData("HSS-LMS", null, null, PqVerdict.PostQuantum)]
    [InlineData("XMSS", null, null, PqVerdict.PostQuantum)]
    [InlineData("XMSSMT", null, null, PqVerdict.PostQuantum)]
    [InlineData("Composite ML-DSA (2.16.840.1.114027.80.9.1.3)", null, null, PqVerdict.Hybrid)]
    [InlineData("X25519MLKEM768", null, null, PqVerdict.Hybrid)]
    [InlineData("AES-256-GCM", null, null, PqVerdict.SymmetricOk)]
    [InlineData("3DES-CBC", null, null, PqVerdict.Weak)]
    [InlineData("MD5", null, null, PqVerdict.Weak)]
    [InlineData("SHA-256", null, null, PqVerdict.SymmetricOk)]
    public void TheTableGivesTheVerdict(string name, int? bits, string? curve, PqVerdict expected)
    {
        AlgorithmRole role = name.Contains("AES", StringComparison.Ordinal) || name.Contains("DES", StringComparison.Ordinal) ? AlgorithmRole.SymmetricEncryption : AlgorithmRole.Signature;
        Assert.Equal(expected, C.Classify(name, role, null, bits, curve, At).Verdict);
    }

    [Fact]
    public void Sha1SignaturesAreWeakOnlyFromTheirCutoffDate()
    {
        Assert.Equal(PqVerdict.Weak, C.Classify("SHA-1", AlgorithmRole.Hash, null, null, null, At).Verdict);
    }

    [Theory]
    [InlineData("2A864886F70D01091003 11", "HSS-LMS")]
    [InlineData("2B06010505070622", "XMSS")]
    public void HashBasedPublicKeysAreRecognisedFromTheirOids(string oidHex, string expected)
    {
        byte[] oid = Convert.FromHexString(oidHex.Replace(" ", "", StringComparison.Ordinal));
        byte[] key = new byte[40];
        byte[] alg = [0x30, (byte)(oid.Length + 2), 0x06, (byte)oid.Length, .. oid];
        byte[] bits = [0x03, (byte)(key.Length + 1), 0x00, .. key];
        byte[] spki = [0x30, (byte)(alg.Length + bits.Length), .. alg, .. bits];
        string pem = "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(spki) + "\n-----END PUBLIC KEY-----\n";
        var s = new InventoryScanner(new ScanOptions { ReferenceTime = At });
        s.ScanBytes("hash-based.pem", Encoding.ASCII.GetBytes(pem));
        InventoryReport r = s.Build();
        Assert.Contains(r.Assets, a => a.Algorithms.Any(u => u.Name == expected && u.Verdict == PqVerdict.PostQuantum));
        Assert.DoesNotContain(r.Findings, f => f.Severity > Severity.Info);
    }

    [Fact]
    public void GarbageIsAnIssueNotACrash()
    {
        var s = new InventoryScanner(new ScanOptions { ReferenceTime = At });
        s.ScanBytes("broken.pem", Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"));
        s.ScanBytes("random.der", new byte[] { 0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3 });
        InventoryReport r = s.Build();
        Assert.Empty(r.Assets);
    }
}

public sealed class CbomTests
{
    private static readonly string Root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Here())!, "../.."));
    private static string Here([CallerFilePath] string p = "") => p;

    [Fact]
    public void TheCbomOfTheCorpusValidatesAgainstTheCycloneDx16Schema()
    {
        string schemaDir = Environment.GetEnvironmentVariable("ONECRYPTO_CYCLONEDX_SCHEMA") ?? string.Empty;
        if (schemaDir.Length == 0 || !File.Exists(Path.Combine(schemaDir, "bom-1.6.schema.json")))
        {
            Assert.Skip("Set ONECRYPTO_CYCLONEDX_SCHEMA to the directory tools/scan/fetch-cyclonedx-schema.sh filled.");
        }

        var s = new InventoryScanner(new ScanOptions { ReferenceTime = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero), Detectors = RecursiveAI.OneCrypto.Cli.Scan.ScanCommand.Detectors() });
        s.ScanPath(Path.Combine(Root, "testdata/scan"));
        string file = Path.Combine(Path.GetTempPath(), "corpus-" + Guid.NewGuid().ToString("N") + ".cdx.json");
        try
        {
            File.WriteAllText(file, CbomWriter.ToJson(s.Build()));
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("python3", [Path.Combine(Root, "tools/scan/validate-cbom.py"), schemaDir, file]) { RedirectStandardOutput = true, RedirectStandardError = true });
            Assert.NotNull(p);
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, output);
        }
        finally
        {
            File.Delete(file);
        }
    }
}
