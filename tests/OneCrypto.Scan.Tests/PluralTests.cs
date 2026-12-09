using RecursiveAI.OneCrypto.Cli.Scan;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Scan.Tests;

/// <summary>Counts in the scan summary agree with their nouns: no "1 items".</summary>
public sealed class PluralTests
{
    private static InventoryReport ScanFiles(int count)
    {
        string dir = Path.Combine(Path.GetTempPath(), "onecrypto-plural-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            for (int i = 0; i < count; i++)
            {
                File.WriteAllText(Path.Combine(dir, "note" + i + ".txt"), "nothing cryptographic here");
            }

            var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero), Detectors = ScanCommand.Detectors() });
            scanner.ScanPath(dir);
            return scanner.Build();
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Theory]
    [InlineData(0, "0 items scanned")]
    [InlineData(1, "1 item scanned")]
    [InlineData(2, "2 items scanned")]
    public void SummaryAgreesWithTheItemCount(int files, string expected)
    {
        InventoryReport r = ScanFiles(files);
        string line = ScanCommand.SummaryLine(r);
        Assert.StartsWith(expected, line, StringComparison.Ordinal);
        Assert.DoesNotContain("1 items", line, StringComparison.Ordinal);
        Assert.DoesNotContain("1 findings", line, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, "0 findings")]
    [InlineData(1, "1 finding,")]
    [InlineData(2, "2 findings")]
    public void CountPicksTheForm(int n, string expected)
    {
        Assert.Contains(expected, ScanCommand.Count(n, "finding", "findings") + ",", StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, "0 assets")]
    [InlineData(1, "1 asset")]
    [InlineData(2, "2 assets")]
    public void MarkdownSummaryAgrees(int files, string unused)
    {
        _ = unused;
        InventoryReport r = ScanFiles(files);
        var w = new StringWriter();
        InventoryReportWriter.WriteMarkdown(r, w);
        string text = w.ToString();
        Assert.Contains(files == 1 ? "Scanned 1 item (" : $"Scanned {files} items (", text, StringComparison.Ordinal);
        Assert.DoesNotContain("1 items", text, StringComparison.Ordinal);
    }
}
