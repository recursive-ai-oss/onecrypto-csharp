using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Scanning;

namespace OneCrypto.Smoke;

/// <summary>
/// The inventory scan in an app that has to be trimmed and AOT-compiled: a PEM certificate (a generated test certificate whose private
/// half was discarded) is found, classified as quantum-vulnerable, and written into a CycloneDX document; the happy-path entry point
/// runs over a file path as well.
/// </summary>
internal static class ScanSmoke
{
    private const string Certificate =
        """
        -----BEGIN CERTIFICATE-----
                MIIBYDCCAQWgAwIBAgIUa+4x4IgAdFl9D8Txz8vzarI6fbUwCgYIKoZIzj0EAwIw
                HTEbMBkGA1UEAwwSc21va2UuZXhhbXBsZS50ZXN0MCAXDTI2MTAzMTE1NTIyMVoY
                DzIxMjYxMDA3MTU1MjIxWjAdMRswGQYDVQQDDBJzbW9rZS5leGFtcGxlLnRlc3Qw
                WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATszCdhxyMoSBdQyqYPJC8nZHnnK08m
                Ml7VKIrGMXxkwwdphvIBVG0bwfl5dDEyh5DZl6xnxZhcEvesNsGgL6+goyEwHzAd
                BgNVHQ4EFgQU2tZYz13iddbxYDRwuXUeJIFwAAIwCgYIKoZIzj0EAwIDSQAwRgIh
                AIkpBvMTZspZyrRtQhNQTa0SQNk0orWknDn/YHWDZCjfAiEA//x8l4K+z+JbJgR+
                CS8hJQAiAUXqPnW6dNTLew7zOI0=
                -----END CERTIFICATE-----

        """;

    public static bool Run()
    {
        var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero), Detectors = [.. CoreDetectors.Default, new RecursiveAI.OneCrypto.OpenPgp.OpenPgpDetector()] });
        scanner.ScanBytes("smoke.pem", Encoding.ASCII.GetBytes(Certificate));
        InventoryReport report = scanner.Build();
        if (!report.Assets.Any(a => a.Kind == AssetKind.Certificate && a.Algorithms.Any(u => u.Verdict == PqVerdict.QuantumVulnerable)) || report.Findings.Count == 0)
        {
            return false;
        }

        string json = CbomWriter.ToJson(report);
        if (!json.Contains("\"cryptographic-asset\"", StringComparison.Ordinal) || !json.Contains("1.6", StringComparison.Ordinal))
        {
            return false;
        }

        string file = Path.Combine(Path.GetTempPath(), "scan-smoke-" + Guid.NewGuid().ToString("N") + ".pem");
        try
        {
            File.WriteAllText(file, Certificate);
            return CryptoInventory.Scan([file]).Assets.Count >= 1;
        }
        finally
        {
            File.Delete(file);
        }
    }
}
