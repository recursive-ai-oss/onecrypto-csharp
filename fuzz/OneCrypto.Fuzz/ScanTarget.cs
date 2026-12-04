using System.Linq;
using RecursiveAI.OneCrypto.Cli.Scan;
using RecursiveAI.OneCrypto.Scanning;

namespace OneCrypto.Fuzz;

/// <summary>
/// The inventory scan over arbitrary bytes under a file name taken from the first input byte (so the sniffer sees every extension),
/// with every detector and small limits: nothing may escape the scanner, and the limits must hold.
/// </summary>
internal static class ScanTarget
{
    private static readonly string[] Names =
    [
        "a.pem", "a.der", "a.p12", "a.p7m", "a.p7s", "a.eml", "a.mbox", "a.zip", "a.7z", "a.tar.gz", "a.pdf", "a.asc", "a.gpg", "a.kbx", "known_hosts", "authorized_keys",
        "id_rsa", "a.sshsig", "a.tsr", "a.crl", "a.csr", "trustdb.gpg", "a.key", "unnamed",
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            return;
        }

        var scanner = new InventoryScanner(new ScanOptions
        {
            ReferenceTime = DateTimeOffset.UnixEpoch.AddYears(56),
            Detectors = ScanCommand.Detectors(),
            MaxDepth = 4,
            MaxReadBytes = 1 << 20,
            MaxExpandedBytes = 8 << 20,
            MaxMemberBytes = 1 << 20,
            MaxItems = 2000,
        });
        scanner.ScanBytes(Names[data[0] % Names.Length], data[1..].ToArray());
        InventoryReport r = scanner.Build();
        if (r.Statistics.MaxDepthReached > 4)
        {
            throw new InvalidOperationException("The depth limit did not hold.");
        }

        _ = CbomWriter.ToJson(r);
    }

    public static IEnumerable<byte[]> Seeds()
    {
        string? root = Environment.GetEnvironmentVariable("ONECRYPTO_SCAN_CORPUS");
        for (DirectoryInfo? d = new(Directory.GetCurrentDirectory()); root is null && d is not null; d = d.Parent)
        {
            if (Directory.Exists(Path.Combine(d.FullName, "testdata", "scan")))
            {
                root = Path.Combine(d.FullName, "testdata", "scan");
            }
        }

        if (root is null)
        {
            yield break;
        }

        foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
        {
            var info = new FileInfo(f);
            if (info.Length is > 0 and < 65536)
            {
                string n = info.Name;
                int i = Array.FindIndex(Names, x => n.EndsWith(x[1..], StringComparison.Ordinal) || n == x);
                yield return [(byte)Math.Max(i, 0), .. File.ReadAllBytes(f)];
            }
        }
    }
}
