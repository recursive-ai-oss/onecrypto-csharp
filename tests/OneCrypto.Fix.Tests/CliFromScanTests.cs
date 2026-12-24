using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.Cli.Fixes;
using RecursiveAI.OneCrypto.Cli.Scan;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>'onecrypto fix --from scan.json': the scan result drives the fixes, nothing is written without --apply, and a damaged result file is a usage error.</summary>
public sealed class CliFromScanTests
{
    private static readonly string Corpus = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Source())!, "../../testdata/scan"));

    private static string Source([CallerFilePath] string p = "") => p;

    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        int code = FixCommand.Run([.. args, "--unencrypted-key"], o, e);
        return (code, o.ToString(), e.ToString());
    }

    private static string ScanJson(Workdir w, string file)
    {
        var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = Workdir.Now, Detectors = ScanCommand.Detectors() });
        scanner.ScanPath(file);
        string json = w.File("scan.json");
        using (FileStream s = File.Create(json))
        {
            InventoryReportWriter.WriteJson(scanner.Build(), s);
        }

        return json;
    }

    [Fact]
    public void ADryRunWritesNothingAndApplyWritesIntoTheOutputDirectory()
    {
        using var w = new Workdir();
        string cert = w.File("rsa2048-sha256.pem");
        File.Copy(Path.Combine(Corpus, "x509/rsa2048-sha256.pem"), cert);
        byte[] before = File.ReadAllBytes(cert);
        string json = ScanJson(w, cert);
        string outDir = w.File("out");

        (int code, string text, string err) = Run("--from", json, "--out", outDir + "/");
        Assert.Equal(0, code);
        Assert.Contains("dry run", text, StringComparison.Ordinal);
        Assert.Contains("--apply", err, StringComparison.Ordinal);
        Assert.False(Directory.Exists(outDir) && Directory.EnumerateFileSystemEntries(outDir).Any());
        Assert.Equal(["rsa2048-sha256.pem", "scan.json"], Directory.EnumerateFiles(w.Path).Select(Path.GetFileName).Order().ToArray());

        (code, text, _) = Run("--from", json, "--out", outDir + "/", "--apply");
        Assert.Equal(0, code);
        Assert.Contains("wrote ", text, StringComparison.Ordinal);
        string[] written = Directory.GetFiles(outDir);
        Assert.NotEmpty(written);
        Assert.All(written, f => Assert.Contains(".pq.", Path.GetFileName(f), StringComparison.Ordinal));
        Assert.Equal(before, File.ReadAllBytes(cert));

        // A second run does not overwrite what the first wrote.
        (code, text, _) = Run("--from", json, "--out", outDir + "/", "--apply");
        Assert.Equal(1, code);
        Assert.Contains("refused", text, StringComparison.Ordinal);
    }

    [Fact]
    public void AFindingInsideAContainerIsRefusedWithAReason()
    {
        using var w = new Workdir();
        string json = w.File("scan.json");
        File.WriteAllText(json, """{"findings":[{"id":"f1","asset":"a1","summary":"s","algorithm":"RSA-2048","deadline":"2030","verb":"Reissue","command":"onecrypto fix reissue x --to ml-dsa-65","location":"mail.zip!cert.pem"}]}""");
        (int code, string text, _) = Run("--from", json, "--apply");
        Assert.Equal(1, code);
        Assert.Contains("refused", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"findings":3}""")]
    [InlineData("""{"findings":[3]}""")]
    [InlineData("""{"findings":[{"verb":"Reissue"}]}""")]
    [InlineData("""{"findings":[{"verb":"Reissue","id":1}]}""")]
    public void ADamagedScanResultIsAUsageErrorAndNothingIsWritten(string content)
    {
        using var w = new Workdir();
        string json = w.File("scan.json");
        File.WriteAllText(json, content);
        (int code, _, string err) = Run("--from", json, "--apply");
        Assert.Equal(2, code);
        Assert.Contains("cannot read the scan result", err, StringComparison.Ordinal);
        Assert.Single(Directory.GetFiles(w.Path));
    }

    [Fact]
    public void FromCannotBeCombinedWithAVerbOrAFile()
    {
        (int code, _, string err) = Run("reissue", "x.pem", "--from", "scan.json");
        Assert.Equal(2, code);
        Assert.Contains("--from replaces", err, StringComparison.Ordinal);
    }
}
