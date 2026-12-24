using System.Diagnostics;

using RecursiveAI.OneCrypto.Pkcs;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>What a scan reads and where it stops. Every limit is on by default; a limit that stops an item is reported as a <see cref="ScanIssueKind.LimitExceeded"/> issue, never silently.</summary>
public sealed class ScanOptions
{
    /// <summary>The instant against which expiry and transition dates are judged. Default: the time <see cref="InventoryScanner"/> was created.</summary>
    public DateTimeOffset? ReferenceTime { get; init; }

    /// <summary>The time source used when <see cref="ReferenceTime"/> is not set. Default: the system clock.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>The algorithm table. Default: <see cref="BuiltInClassifier"/> over <see cref="Policy.CryptoPolicy.Standard"/>.</summary>
    public IReadinessClassifier? Classifier { get; init; }

    /// <summary>The detectors, tried in order until one handles an item. Default: <see cref="CoreDetectors.Default"/>. Detectors from other packages (OpenPGP, PDF, mail, archives) are added here.</summary>
    public IReadOnlyList<IAssetDetector>? Detectors { get; init; }

    /// <summary>The deepest nesting followed: an archive in an archive in a mail in a store. Default 8.</summary>
    public int MaxDepth { get; init; } = 8;

    /// <summary>The largest file a byte-oriented detector reads whole. Larger files are still given to stream-oriented detectors (archives, mail stores). Default 32 MiB.</summary>
    public long MaxReadBytes { get; init; } = 32L << 20;

    /// <summary>The most bytes expanded out of archives and containers in one scan, all nesting included. Default 2 GiB.</summary>
    public long MaxExpandedBytes { get; init; } = 2L << 30;

    /// <summary>The most items (files and members) examined in one scan. Default 2,000,000.</summary>
    public long MaxItems { get; init; } = 2_000_000;

    /// <summary>The most members one archive or store may hold before the scan stops descending into it. Default 200,000.</summary>
    public int MaxMembersPerContainer { get; init; } = 200_000;

    /// <summary>The largest single member expanded into memory. Default 64 MiB.</summary>
    public long MaxMemberBytes { get; init; } = 64L << 20;

    /// <summary>Whether symbolic links are followed. Default false: a link is skipped, so a scan cannot leave the tree it was given or loop.</summary>
    public bool FollowSymbolicLinks { get; init; }

    /// <summary>
    /// Passwords for PKCS #12 files and encrypted keys, asked by the file's name. When it returns a password the contents are opened and their
    /// certificates and keys inventoried; otherwise only the outer algorithms are read. Default: none. The key derivation these passwords cost is bounded over
    /// the whole scan: 2^26 units, one PBKDF2 or PKCS #12 iteration or one unit of scrypt's N * r * p each. An item that does not fit in what is left is not
    /// opened and is reported as <see cref="ScanIssueKind.LimitExceeded"/>; cheaper items after it still are.
    /// </summary>
    public Func<string, string?>? Password { get; init; }

    /// <summary>Days before <c>NotAfter</c> at which an unexpired asset is reported as expiring. Default 30.</summary>
    public int ExpiryWarningDays { get; init; } = 30;
}

/// <summary>One file or member handed to the detectors.</summary>
public sealed class ScanItem
{
    private readonly Func<Stream> _open;

    /// <summary>Creates an item.</summary>
    /// <param name="location">Where it is.</param>
    /// <param name="length">Its length in bytes.</param>
    /// <param name="open">Opens a fresh readable stream over it each time it is called.</param>
    /// <param name="head">The first bytes (up to 4 KiB), for sniffing.</param>
    /// <param name="depth">How many containers it sits in.</param>
    public ScanItem(ScanLocation location, long length, Func<Stream> open, ReadOnlyMemory<byte> head, int depth)
    {
        Location = location;
        Length = length;
        _open = open;
        Head = head;
        Depth = depth;
    }

    /// <summary>Where the item is.</summary>
    public ScanLocation Location { get; }

    /// <summary>Its length in bytes.</summary>
    public long Length { get; }

    /// <summary>The first bytes (up to 4 KiB).</summary>
    public ReadOnlyMemory<byte> Head { get; }

    /// <summary>The number of containers around it (0 for a file on disk).</summary>
    public int Depth { get; }

    /// <summary>The last path segment: the file or member name.</summary>
    public string Name => Location.Members.Count > 0 ? Location.Members[^1] : System.IO.Path.GetFileName(Location.Path);

    /// <summary>Opens a fresh stream over the item. The caller disposes it.</summary>
    public Stream Open() => _open();

    /// <summary>Reads the whole item when it is no longer than <paramref name="limit"/> bytes.</summary>
    public bool TryRead(long limit, out byte[] data)
    {
        if (Length > limit)
        {
            data = [];
            return false;
        }

        using Stream s = _open();
        using var ms = new MemoryStream(checked((int)Math.Min(Length, int.MaxValue)));
        s.CopyTo(ms);
        data = ms.ToArray();
        return true;
    }
}

/// <summary>A detector's answer for an item.</summary>
public enum DetectResult
{
    /// <summary>Not this detector's format; try the next.</summary>
    NotMine,
    /// <summary>The detector recognised the item (whether or not it found assets) and no other detector should look at it.</summary>
    Handled,
}

/// <summary>Reads one family of formats and reports the assets in them. Detectors are static tables, never discovered by reflection.</summary>
public interface IAssetDetector
{
    /// <summary>A short name for diagnostics.</summary>
    string Name { get; }

    /// <summary>
    /// Examines an item. A detector returns <see cref="DetectResult.NotMine"/> quickly for what it does not read, adds assets through
    /// <paramref name="context"/>, and reports a damaged item of its format as an issue rather than throwing. Nested content goes back
    /// through <see cref="ScanContext.ScanChild"/>.
    /// </summary>
    DetectResult Detect(ScanItem item, ScanContext context);
}

/// <summary>What a detector can do while it runs: add assets and issues, classify algorithms, descend into members.</summary>
public sealed class ScanContext
{
    private readonly InventoryScanner _scanner;

    internal ScanContext(InventoryScanner scanner, ScanOptions options, IReadinessClassifier classifier, DateTimeOffset at, CancellationToken ct)
    {
        _scanner = scanner;
        Options = options;
        Classifier = classifier;
        ReferenceTime = at;
        CancellationToken = ct;
    }

    /// <summary>The options of this scan.</summary>
    public ScanOptions Options { get; }

    /// <summary>The algorithm table.</summary>
    public IReadinessClassifier Classifier { get; }

    /// <summary>The instant against which dates are judged.</summary>
    public DateTimeOffset ReferenceTime { get; }

    internal KdfBudget PasswordWork => _scanner.PasswordWork;

    /// <summary>The cancellation token of the scan.</summary>
    public CancellationToken CancellationToken { get; }

    /// <summary>Records an asset and returns its id. Its algorithms are classified by whoever built it.</summary>
    public string Add(CryptoAsset asset) => _scanner.AddAsset(asset);

    /// <summary>The assets recorded so far, in order. Detectors use it to annotate what a nested call just added.</summary>
    public IReadOnlyList<CryptoAsset> Assets => _scanner.AssetsView;

    /// <summary>Records an issue.</summary>
    public void Issue(ScanLocation where, ScanIssueKind kind, string reason) => _scanner.AddIssue(new ScanIssue(where, kind, reason));

    /// <summary>Builds a classified algorithm entry through the scan's classifier.</summary>
    public AlgorithmUse Algorithm(string name, AlgorithmRole role, string? oid = null, int? keySizeBits = null, string? curve = null) =>
        Classifier.Classify(name, role, oid, keySizeBits, curve, ReferenceTime);

    /// <summary>
    /// Examines a member of the current item (an archive entry, a message, an attachment) with the same detectors, one level deeper.
    /// Depth, expanded-size and item-count limits apply and are reported when reached.
    /// </summary>
    /// <returns>Whether any asset was found in it.</returns>
    public bool ScanChild(ScanLocation location, byte[] data, int parentDepth)
    {
        if (!_scanner.ChargeExpansion(location, data.Length, parentDepth + 1))
        {
            return false;
        }

        return _scanner.ScanItem(new ScanItem(location, data.Length, () => new MemoryStream(data, writable: false), data.AsMemory(0, Math.Min(data.Length, 4096)), parentDepth + 1), CancellationToken);
    }

    /// <summary>Checks a nesting step and the expanded-size budget before a container member is expanded. Reports the limit when it is reached.</summary>
    public bool CanExpand(ScanLocation location, long bytes, int parentDepth) => _scanner.ChargeExpansion(location, bytes, parentDepth + 1, charge: false);

    /// <summary>Records that a member of <paramref name="bytes"/> bytes is being expanded.</summary>
    public bool Expand(ScanLocation location, long bytes, int parentDepth) => _scanner.ChargeExpansion(location, bytes, parentDepth + 1);
}

/// <summary>
/// Walks files, directories and byte buffers through a list of detectors and collects the assets, issues and fix list.
/// One scanner is one scan: create it, add what to read, then call <see cref="Build"/>. It is not thread-safe.
/// </summary>
public sealed class InventoryScanner
{
    private readonly ScanOptions _options;
    private readonly IReadOnlyList<IAssetDetector> _detectors;
    private readonly IReadinessClassifier _classifier;
    private readonly DateTimeOffset _at;
    private readonly List<CryptoAsset> _assets = [];
    private readonly List<ScanIssue> _issues = [];
    private readonly ScanStatistics _stats = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private long _expanded;

    // The key derivation the passwords of this scan may cost, over all items together.
    internal KdfBudget PasswordWork { get; } = new(1L << 26);
    private bool _itemLimitReported;
    private bool _expandedLimitReported;
    private int _nextId;

    /// <summary>Creates a scanner. With no options it uses the core detectors, the built-in table, the system clock and the default limits.</summary>
    public InventoryScanner(ScanOptions? options = null)
    {
        _options = options ?? new ScanOptions();
        _detectors = _options.Detectors ?? CoreDetectors.Default;
        _classifier = _options.Classifier ?? Policy.CryptoPolicy.Standard.AsClassifier();
        _at = _options.ReferenceTime ?? _options.TimeProvider.GetUtcNow();
    }

    /// <summary>The context detectors run in; callers that add assets by hand (the OS stores, the TLS probe) use it.</summary>
    public ScanContext CreateContext(CancellationToken cancellationToken = default) => new(this, _options, _classifier, _at, cancellationToken);

    /// <summary>
    /// Scans a file or a directory tree. Directories are walked in name order so the result is the same on every run; symbolic links are
    /// skipped unless <see cref="ScanOptions.FollowSymbolicLinks"/> is set. A path that does not exist is reported as an unreadable issue.
    /// </summary>
    public void ScanPath(string path, CancellationToken cancellationToken = default)
    {
        if (File.Exists(path))
        {
            ScanFile(path, cancellationToken);
            return;
        }

        if (!Directory.Exists(path))
        {
            AddIssue(new ScanIssue(ScanLocation.ForFile(path), ScanIssueKind.Unreadable, "The path does not exist."));
            return;
        }

        var pending = new Stack<string>();
        pending.Push(path);
        var visited = new HashSet<string>(StringComparer.Ordinal);
        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string dir = pending.Pop();
            if (_options.FollowSymbolicLinks && !visited.Add(SafeFullPath(dir)))
            {
                continue;
            }

            string[] entries;
            try
            {
                entries = Directory.GetFileSystemEntries(dir);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                AddIssue(new ScanIssue(ScanLocation.ForFile(dir), ScanIssueKind.Unreadable, e.Message));
                continue;
            }

            Array.Sort(entries, StringComparer.Ordinal);
            var subdirectories = new List<string>();
            foreach (string entry in entries)
            {
                FileAttributes attr;
                try
                {
                    attr = File.GetAttributes(entry);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    AddIssue(new ScanIssue(ScanLocation.ForFile(entry), ScanIssueKind.Unreadable, e.Message));
                    continue;
                }

                if ((attr & FileAttributes.ReparsePoint) != 0 && !_options.FollowSymbolicLinks)
                {
                    continue;
                }

                if ((attr & FileAttributes.Directory) != 0)
                {
                    subdirectories.Add(entry);
                }
                else
                {
                    ScanFile(entry, cancellationToken);
                }
            }

            // Pushed in reverse so that the stack pops the subdirectories in name order.
            for (int i = subdirectories.Count - 1; i >= 0; i--)
            {
                pending.Push(subdirectories[i]);
            }
        }
    }

    private static string SafeFullPath(string p)
    {
        try
        {
            return Path.GetFullPath(new FileInfo(p).ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? p);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return p;
        }
    }

    private void ScanFile(string path, CancellationToken ct)
    {
        FileInfo info;
        byte[] head;
        try
        {
            info = new FileInfo(path);
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan);
            head = new byte[(int)Math.Min(info.Length, 4096)];
            int read = 0;
            while (read < head.Length)
            {
                int n = fs.Read(head, read, head.Length - read);
                if (n == 0)
                {
                    break;
                }

                read += n;
            }

            if (read < head.Length)
            {
                head = head[..read];
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            AddIssue(new ScanIssue(ScanLocation.ForFile(path), ScanIssueKind.Unreadable, e.Message));
            _stats.ItemsExamined++;
            return;
        }

        var item = new ScanItem(ScanLocation.ForFile(path), info.Length, () => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, FileOptions.SequentialScan), head, 0);
        ScanItem(item, ct);
    }

    /// <summary>Scans bytes that are not in a file (a buffer from a socket, a database, a test). <paramref name="name"/> is shown as the location and its extension helps sniffing.</summary>
    public void ScanBytes(string name, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        byte[] copy = data.ToArray();
        ScanItem(new ScanItem(ScanLocation.ForFile(name), copy.Length, () => new MemoryStream(copy, writable: false), copy.AsMemory(0, Math.Min(copy.Length, 4096)), 0), cancellationToken);
    }

    internal bool ScanItem(ScanItem item, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (_stats.ItemsExamined >= _options.MaxItems)
        {
            if (!_itemLimitReported)
            {
                _itemLimitReported = true;
                AddIssue(new ScanIssue(item.Location, ScanIssueKind.LimitExceeded, $"More than {_options.MaxItems} items; the scan stopped examining items here."));
            }

            return false;
        }

        _stats.ItemsExamined++;
        _stats.BytesRead += item.Length;
        _stats.MaxDepthReached = Math.Max(_stats.MaxDepthReached, item.Depth);
        ScanContext ctx = CreateContext(ct);
        int before = _assets.Count;
        bool handled = false;
        foreach (IAssetDetector d in _detectors)
        {
            DetectResult r;
            try
            {
                r = d.Detect(item, ctx);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception e) when (e is not (OutOfMemoryException or StackOverflowException))
            {
                // A detector that throws on hostile input has a bug, but the scan goes on: the item is listed so nothing is skipped silently.
                AddIssue(new ScanIssue(item.Location, ScanIssueKind.Malformed, $"{d.Name}: {e.GetType().Name}: {Trim(e.Message)}"));
                r = DetectResult.Handled;
            }

            if (r == DetectResult.Handled)
            {
                handled = true;
                break;
            }
        }

        if (!handled && LooksCryptographic(item))
        {
            AddIssue(new ScanIssue(item.Location, ScanIssueKind.Unrecognised, "The name or the first bytes say cryptographic data, but no detector reads this format."));
        }

        bool found = _assets.Count > before;
        if (found)
        {
            _stats.ItemsWithAssets++;
        }

        return found;
    }

    private static string Trim(string s) => s.Length > 200 ? s[..200] : s;

    private static readonly string[] s_cryptoExtensions =
    [
        ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".p7b", ".p7c", ".p7m", ".p7s", ".csr", ".crl", ".ocsp",
        ".gpg", ".pgp", ".asc", ".sig", ".kbx", ".tsr", ".tsq", ".age", ".jks", ".keystore", ".kdbx",
    ];

    private static bool LooksCryptographic(ScanItem item)
    {
        string ext = Path.GetExtension(item.Name).ToLowerInvariant();
        if (Array.IndexOf(s_cryptoExtensions, ext) >= 0)
        {
            return true;
        }

        ReadOnlySpan<byte> h = item.Head.Span;
        return h.IndexOf("-----BEGIN "u8) >= 0;
    }

    internal bool ChargeExpansion(ScanLocation where, long bytes, int depth, bool charge = true)
    {
        if (depth > _options.MaxDepth)
        {
            AddIssue(new ScanIssue(where, ScanIssueKind.LimitExceeded, $"Nesting deeper than {_options.MaxDepth} levels; not examined."));
            return false;
        }

        if (bytes > _options.MaxMemberBytes)
        {
            AddIssue(new ScanIssue(where, ScanIssueKind.LimitExceeded, $"The member is {bytes} bytes, over the {_options.MaxMemberBytes}-byte member limit; not expanded."));
            return false;
        }

        if (_expanded + bytes > _options.MaxExpandedBytes)
        {
            if (!_expandedLimitReported)
            {
                _expandedLimitReported = true;
                AddIssue(new ScanIssue(where, ScanIssueKind.LimitExceeded, $"More than {_options.MaxExpandedBytes} bytes expanded out of containers; no further members are expanded."));
            }

            return false;
        }

        if (charge)
        {
            _expanded += bytes;
        }

        return true;
    }

    internal string AddAsset(CryptoAsset asset)
    {
        asset.Id = "asset-" + (++_nextId).ToString(System.Globalization.CultureInfo.InvariantCulture);
        _assets.Add(asset);
        return asset.Id;
    }

    internal IReadOnlyList<CryptoAsset> AssetsView => _assets;

    internal void AddIssue(ScanIssue issue) => _issues.Add(issue);

    /// <summary>Finishes the scan: classifies every asset into the fix list and returns the report.</summary>
    public InventoryReport Build()
    {
        _stats.Elapsed = _clock.Elapsed;
        IReadOnlyList<Finding> findings = FixList.Create(_assets, _classifier, _at, _options.ExpiryWarningDays);
        return new InventoryReport(_assets.ToArray(), findings, _issues.ToArray(), _stats, _at);
    }
}
