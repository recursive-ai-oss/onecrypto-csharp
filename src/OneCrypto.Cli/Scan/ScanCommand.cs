using System.Globalization;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Cli.Scan;

/// <summary><c>onecrypto scan</c>: the cryptographic inventory, the CycloneDX CBOM and the fix list.</summary>
internal static class ScanCommand
{
    public const string Help = """
        Usage: onecrypto scan [options] <path>...

        Inventories the cryptography in files, directories, archives, mail
        stores, signed PDFs, OpenPGP and OpenSSH material, and says what
        needs changing for post-quantum readiness. It only reads.

        Options:
          --cbom FILE        write a CycloneDX 1.6 CBOM (JSON); '-' is stdout
          --report FILE      write the fix list as Markdown
          --json             print the full inventory as JSON on stdout
          --tls HOST[:PORT]  probe a TLS endpoint for post-quantum key
                             exchange (opt-in; the only network access).
                             May be repeated; the port defaults to 443
          --os-stores        include the operating system certificate stores
          --at TIME          judge dates at TIME (ISO 8601; default: now)
          --password-file F  first line of F opens PKCS #12 files and
                             encrypted keys (or set ONECRYPTO_SCAN_PASSWORD)
          --max-depth N      archive nesting followed (default 8)
          --max-expanded N   bytes expanded from archives (default 2 GiB)
          --follow-symlinks  follow symbolic links (default: skip them)
          --fail-on LEVEL    exit 1 if a finding of LEVEL or above exists
                             (info, low, medium, high)
          --help             this text

        Without --json the fix list is printed as a short summary.
        Exit status: 0 done, 1 a finding at --fail-on, 2 bad usage.
        """;

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        var paths = new List<string>();
        var tls = new List<string>();
        string? cbom = null, report = null, passwordFile = null;
        bool json = false, osStores = false, follow = false;
        DateTimeOffset? at = null;
        int maxDepth = 8;
        long maxExpanded = 2L << 30;
        Severity? failOn = null;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            switch (a)
            {
                case "--help" or "-h":
                    stdout.WriteLine(Help);
                    return 0;
                case "--cbom":
                    cbom = Next();
                    break;
                case "--report":
                    report = Next();
                    break;
                case "--json":
                    json = true;
                    break;
                case "--tls":
                    if (Next() is { } t)
                    {
                        tls.Add(t);
                    }
                    else
                    {
                        return Usage(stderr, "--tls needs HOST[:PORT]");
                    }

                    break;
                case "--os-stores":
                    osStores = true;
                    break;
                case "--follow-symlinks":
                    follow = true;
                    break;
                case "--at":
                    if (!DateTimeOffset.TryParse(Next(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset when))
                    {
                        return Usage(stderr, "--at needs an ISO 8601 time");
                    }

                    at = when;
                    break;
                case "--password-file":
                    passwordFile = Next();
                    break;
                case "--max-depth":
                    if (!int.TryParse(Next(), NumberStyles.None, CultureInfo.InvariantCulture, out maxDepth) || maxDepth < 0)
                    {
                        return Usage(stderr, "--max-depth needs a number");
                    }

                    break;
                case "--max-expanded":
                    if (!long.TryParse(Next(), NumberStyles.None, CultureInfo.InvariantCulture, out maxExpanded))
                    {
                        return Usage(stderr, "--max-expanded needs a number of bytes");
                    }

                    break;
                case "--fail-on":
                    if (!Enum.TryParse(Next(), ignoreCase: true, out Severity sev))
                    {
                        return Usage(stderr, "--fail-on needs info, low, medium or high");
                    }

                    failOn = sev;
                    break;
                default:
                    if (a.StartsWith("--", StringComparison.Ordinal))
                    {
                        return Usage(stderr, $"unknown option {a}");
                    }

                    paths.Add(a);
                    break;
            }
        }

        if (paths.Count == 0 && tls.Count == 0 && !osStores)
        {
            return Usage(stderr, "nothing to scan: give paths, --tls or --os-stores");
        }

        string? password = Environment.GetEnvironmentVariable("ONECRYPTO_SCAN_PASSWORD");
        if (passwordFile is not null)
        {
            try
            {
                password = File.ReadLines(passwordFile).FirstOrDefault();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return Usage(stderr, "cannot read the password file: " + e.Message);
            }
        }

        var options = new ScanOptions
        {
            ReferenceTime = at,
            Detectors = Detectors(),
            MaxDepth = maxDepth,
            MaxExpandedBytes = maxExpanded,
            FollowSymbolicLinks = follow,
            Password = password is null ? null : _ => password,
        };
        var scanner = new InventoryScanner(options);
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        try
        {
            foreach (string p in paths)
            {
                scanner.ScanPath(p, cts.Token);
            }

            ScanContext ctx = scanner.CreateContext(cts.Token);
            if (osStores)
            {
                OsStoreInventory.Scan(ctx);
            }

            foreach (string endpoint in tls)
            {
                if (!TryParseEndpoint(endpoint, out string host, out int port))
                {
                    return Usage(stderr, $"'{endpoint}' is not HOST[:PORT]");
                }

                TlsProbeResult r = TlsEndpointProbe.ProbeAsync(host, port, cancellationToken: cts.Token).GetAwaiter().GetResult();
                TlsEndpointProbe.AddTo(ctx, r);
            }
        }
        catch (OperationCanceledException)
        {
            stderr.WriteLine("onecrypto scan: cancelled");
            return 130;
        }

        InventoryReport result = scanner.Build();
        try
        {
            if (cbom is not null)
            {
                if (cbom == "-")
                {
                    using Stream o = Console.OpenStandardOutput();
                    CbomWriter.Write(result, o);
                }
                else
                {
                    using FileStream f = File.Create(cbom);
                    CbomWriter.Write(result, f);
                }
            }

            if (report is not null)
            {
                using var w = new StreamWriter(report, false, new System.Text.UTF8Encoding(false));
                InventoryReportWriter.WriteMarkdown(result, w);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            stderr.WriteLine("onecrypto scan: cannot write output: " + e.Message);
            return 2;
        }

        if (json)
        {
            using Stream o = Console.OpenStandardOutput();
            InventoryReportWriter.WriteJson(result, o);
        }
        else if (cbom != "-")
        {
            Summary(result, stdout);
        }

        return failOn is Severity s && result.Findings.Any(f => f.Severity >= s) ? 1 : 0;
    }

    /// <summary>The detectors in the order they run: signed PDFs, mail, archives, OpenPGP, then the core formats.</summary>
    internal static IReadOnlyList<IAssetDetector> Detectors() =>
    [
        new PdfSignatureDetector(),
        new OneMailDetector(),
        new OneArchiveDetector(),
        new OpenPgpDetector(),
        .. CoreDetectors.Default,
    ];

    /// <summary>"1 item", "2 items", "0 items": the noun agrees with the count.</summary>
    internal static string Count(long n, string singular, string plural) => n == 1 ? $"1 {singular}" : $"{n} {plural}";

    internal static string SummaryLine(InventoryReport r) =>
        $"{Count(r.Statistics.ItemsExamined, "item", "items")} scanned, {Count(r.Assets.Count, "cryptographic asset", "cryptographic assets")}, {Count(r.Findings.Count, "finding", "findings")}, {Count(r.Issues.Count, "item", "items")} not read.";

    internal static void Summary(InventoryReport r, TextWriter w)
    {
        w.WriteLine(SummaryLine(r));
        foreach (Finding f in r.Findings.Take(50))
        {
            w.WriteLine($"{f.Severity.ToString().ToUpperInvariant(),-6} {f.Location}");
            w.WriteLine($"       {f.Summary}");
            if (f.Deadline.Length > 0)
            {
                w.WriteLine($"       {f.Deadline}");
            }

            w.WriteLine($"       fix: {f.Command}");
        }

        if (r.Findings.Count > 50)
        {
            w.WriteLine($"... and {r.Findings.Count - 50} more (use --report or --json for all).");
        }
    }

    internal static bool TryParseEndpoint(string s, out string host, out int port)
    {
        host = s;
        port = 443;
        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']', StringComparison.Ordinal);
            if (close < 0)
            {
                return false;
            }

            host = s[1..close];
            if (close + 1 < s.Length)
            {
                return s[close + 1] == ':' && int.TryParse(s.AsSpan(close + 2), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is > 0 and <= 65535;
            }

            return host.Length > 0;
        }

        int colon = s.LastIndexOf(':');
        if (colon > 0 && s.IndexOf(':', StringComparison.Ordinal) == colon)
        {
            host = s[..colon];
            return int.TryParse(s.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is > 0 and <= 65535;
        }

        return host.Length > 0;
    }

    private static int Usage(TextWriter stderr, string message)
    {
        stderr.WriteLine("onecrypto scan: " + message);
        stderr.WriteLine("Run 'onecrypto scan --help' for the options.");
        return 2;
    }
}
