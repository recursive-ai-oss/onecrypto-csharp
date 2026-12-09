using System.Linq;
using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Writes an <see cref="InventoryReport"/> as Markdown for people and as plain JSON for scripts. The CycloneDX bill of materials is <see cref="CbomWriter"/>.</summary>
public static class InventoryReportWriter
{
    private static string Count(long n, string singular, string plural) => n == 1 ? "1 " + singular : n.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + plural;

    /// <summary>Writes the fix list, a summary by verdict and kind, and the items that could not be read, as Markdown.</summary>
    public static void WriteMarkdown(InventoryReport report, TextWriter w)
    {
        w.WriteLine("# Cryptographic inventory");
        w.WriteLine();
        w.WriteLine($"Scanned {Count(report.Statistics.ItemsExamined, "item", "items")} ({Count(report.Statistics.BytesRead, "byte", "bytes")}) at {report.ReferenceTime.UtcDateTime:yyyy-MM-dd HH:mm}Z: {Count(report.Assets.Count, "asset", "assets")}, {Count(report.Findings.Count, "finding", "findings")}, {Count(report.Issues.Count, "item", "items")} not read.");
        w.WriteLine();
        w.WriteLine("## Fix list");
        w.WriteLine();
        if (report.Findings.Count == 0)
        {
            w.WriteLine("Nothing needs action.");
        }
        else
        {
            w.WriteLine("| Severity | Reason | Where | What | Date | Fix |");
            w.WriteLine("|---|---|---|---|---|---|");
            foreach (Finding f in report.Findings)
            {
                w.WriteLine($"| {f.Severity} | {Reason(f.Reason)} | `{Cell(f.Location.ToString())}` | {Cell(f.Summary)} | {Cell(f.Deadline)} | `{Cell(f.Command)}` |");
            }
        }

        w.WriteLine();
        w.WriteLine("## Inventory by verdict");
        w.WriteLine();
        w.WriteLine("| Verdict | Algorithms in use |");
        w.WriteLine("|---|---|");
        foreach (IGrouping<PqVerdict, AlgorithmUse> g in report.Assets.SelectMany(a => a.Algorithms.Take(1)).GroupBy(u => u.Verdict).OrderBy(g => g.Key))
        {
            w.WriteLine($"| {g.Key} | {string.Join(", ", g.GroupBy(u => u.Name + (u.KeySizeBits is int b ? "-" + b : string.Empty)).OrderByDescending(x => x.Count()).Select(x => $"{x.Key} ×{x.Count()}"))} |");
        }

        w.WriteLine();
        w.WriteLine("## Assets by kind");
        w.WriteLine();
        foreach (IGrouping<AssetKind, CryptoAsset> g in report.Assets.GroupBy(a => a.Kind).OrderBy(g => g.Key))
        {
            w.WriteLine($"- {g.Key}: {g.Count()}");
        }

        if (report.Issues.Count > 0)
        {
            w.WriteLine();
            w.WriteLine("## Not read");
            w.WriteLine();
            foreach (ScanIssue i in report.Issues)
            {
                w.WriteLine($"- `{Cell(i.Location.ToString())}` ({i.Kind}): {Cell(i.Reason)}");
            }
        }
    }

    private static string Cell(string s) => s.Replace("|", "\\|", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal).Replace("`", "'", StringComparison.Ordinal);

    private static string Reason(FindingReason r) => r switch
    {
        FindingReason.QuantumVulnerable => "quantum-vulnerable",
        FindingReason.HarvestNowDecryptLater => "harvest-now-decrypt-later",
        FindingReason.Weak => "weak or deprecated",
        _ => "expiry",
    };

    /// <summary>Writes the whole report as JSON: statistics, findings, issues and assets with their algorithms and properties.</summary>
    public static void WriteJson(InventoryReport report, Stream output, bool indented = true)
    {
        using var w = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = indented });
        w.WriteStartObject();
        w.WriteString("referenceTime", report.ReferenceTime.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
        w.WriteStartObject("statistics");
        w.WriteNumber("itemsExamined", report.Statistics.ItemsExamined);
        w.WriteNumber("itemsWithAssets", report.Statistics.ItemsWithAssets);
        w.WriteNumber("bytesRead", report.Statistics.BytesRead);
        w.WriteNumber("maxDepthReached", report.Statistics.MaxDepthReached);
        w.WriteNumber("elapsedMilliseconds", (long)report.Statistics.Elapsed.TotalMilliseconds);
        w.WriteEndObject();
        w.WriteStartArray("findings");
        foreach (Finding f in report.Findings)
        {
            w.WriteStartObject();
            w.WriteString("id", f.Id);
            w.WriteString("asset", f.AssetId);
            w.WriteString("severity", f.Severity.ToString().ToLowerInvariant());
            w.WriteString("reason", f.Reason.ToString());
            w.WriteString("summary", f.Summary);
            w.WriteString("algorithm", f.Algorithm);
            w.WriteString("deadline", f.Deadline);
            w.WriteString("verb", f.Verb.ToString());
            w.WriteString("command", f.Command);
            w.WriteString("location", f.Location.ToString());
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteStartArray("issues");
        foreach (ScanIssue i in report.Issues)
        {
            w.WriteStartObject();
            w.WriteString("location", i.Location.ToString());
            w.WriteString("kind", i.Kind.ToString());
            w.WriteString("reason", i.Reason);
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteStartArray("assets");
        foreach (CryptoAsset a in report.Assets)
        {
            w.WriteStartObject();
            w.WriteString("id", a.Id);
            w.WriteString("kind", a.Kind.ToString());
            w.WriteString("format", a.Format);
            w.WriteString("name", a.Name);
            w.WriteString("location", a.Location.ToString());
            if (a.NotBefore is DateTimeOffset nb)
            {
                w.WriteString("notBefore", nb.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
            }

            if (a.NotAfter is DateTimeOffset na)
            {
                w.WriteString("notAfter", na.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
            }

            w.WriteStartArray("algorithms");
            foreach (AlgorithmUse u in a.Algorithms)
            {
                w.WriteStartObject();
                w.WriteString("name", u.Name);
                w.WriteString("role", u.Role.ToString());
                w.WriteString("verdict", u.Verdict.ToString());
                if (u.Oid is not null)
                {
                    w.WriteString("oid", u.Oid);
                }

                if (u.KeySizeBits is int b)
                {
                    w.WriteNumber("keySizeBits", b);
                }

                if (u.Curve is not null)
                {
                    w.WriteString("curve", u.Curve);
                }

                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteStartObject("properties");
            foreach (KeyValuePair<string, string> p in a.Properties)
            {
                w.WriteString(p.Key, p.Value);
            }

            w.WriteEndObject();
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteEndObject();
    }

    /// <summary>The Markdown report as a string.</summary>
    public static string ToMarkdown(InventoryReport report)
    {
        var sb = new StringBuilder();
        using var sw = new StringWriter(sb);
        WriteMarkdown(report, sw);
        return sb.ToString();
    }
}
