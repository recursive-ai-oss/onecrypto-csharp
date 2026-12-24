using RecursiveAI.OneCompress;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>The two container types of ETSI EN 319 162-1 (§4.3, §4.4).</summary>
public enum AsicKind
{
    /// <summary>ASiC-S: one data file at the root and one signature or time-stamp file in META-INF.</summary>
    Simple,

    /// <summary>ASiC-E: any number of data files, each signature or time-stamp covering the files an ASiCManifest lists.</summary>
    Extended,
}

/// <summary>What kind of evidence a container file holds.</summary>
public enum AsicEvidenceKind
{
    /// <summary>A CAdES object (<c>*.p7s</c>).</summary>
    CadesSignature,

    /// <summary>An RFC 3161 time-stamp token (<c>*.tst</c>).</summary>
    TimeStampToken,

    /// <summary>A file of XAdES signatures (<c>signatures*.xml</c>).</summary>
    XadesSignatures,

    /// <summary>An evidence record (<c>*.ers</c> or <c>*evidencerecord*.xml</c>); recognised and reported, not validated.</summary>
    EvidenceRecord,
}

/// <summary>Why a container, or a part of one, is refused or reported (EN 319 162-1 clauses 4 and A).</summary>
public enum AsicIssue
{
    /// <summary>The bytes are not a ZIP file this reader can open.</summary>
    NotAZipFile,

    /// <summary>A limit was exceeded (entry count, one entry's size, the total size, the compression ratio or a name's length): a zip bomb or an oversized container.</summary>
    LimitExceeded,

    /// <summary>An entry is encrypted; ASiC containers do not use ZIP encryption (§5.3.1, ISO/IEC 21320-1).</summary>
    EncryptedEntry,

    /// <summary>Two entries have the same name, so what is signed is ambiguous.</summary>
    DuplicateEntry,

    /// <summary>An entry name is absolute, climbs out of the container or contains a control character.</summary>
    UnsafeEntryName,

    /// <summary>The <c>mimetype</c> entry is not the first entry (§A.1).</summary>
    MimeTypeNotFirst,

    /// <summary>The <c>mimetype</c> entry is compressed or encrypted (§A.1).</summary>
    MimeTypeCompressed,

    /// <summary>The <c>mimetype</c> entry has extra fields in its header (§A.1).</summary>
    MimeTypeHasExtraField,

    /// <summary>The <c>mimetype</c> content does not fit the container type (§4.3.3.1, §4.4.4.1).</summary>
    WrongMimeType,

    /// <summary>The container has no <c>mimetype</c> entry. Allowed (§4.3.3.2 point 1), so only reported.</summary>
    MissingMimeType,

    /// <summary>
    /// Nothing signs the files: no signature, time-stamp or manifest file was found in META-INF; the container holds only time-stamps; or a signature covers no data
    /// file, or it cannot be told whether it does. The message says which.
    /// </summary>
    NoSignatureFile,

    /// <summary>An ASiC-S container has more or fewer files at the root than the one data file (§4.3.3.2 point 2), or more than one evidence file in META-INF (point 4).</summary>
    SimpleStructure,

    /// <summary>An ASiCManifest cannot be read or does not follow the schema (§A.4).</summary>
    BadManifest,

    /// <summary>A manifest names a data object that is not in the container, or one outside it (§A.6).</summary>
    ManifestReferenceMissing,

    /// <summary>A manifest's digest of a data object does not match the object (§4.4.4.2 d).</summary>
    DigestMismatch,

    /// <summary>A manifest's signature or time-stamp file is missing from the container.</summary>
    SignatureFileMissing,

    /// <summary>A data file outside META-INF is covered by no signature, time-stamp or manifest.</summary>
    UncoveredDataObject,

    /// <summary>The signature file is a type this build does not validate (XAdES without an adapter, an evidence record).</summary>
    UnsupportedEvidence,

    /// <summary>An ASiC-E container with XAdES signatures lacks META-INF/manifest.xml, which EN 319 162-1 requires for that combination.</summary>
    ManifestXmlMissing,

    /// <summary>An ASiCArchiveManifest cannot be read, or its SigReference is not a time-stamp token of the container (§A.7).</summary>
    BadArchiveManifest,

    /// <summary>The chain of ASiCArchiveManifest files is broken: no current manifest, a loop, a link that is missing, a manifest that does not digest what the earlier one protected, or an archive time-stamp that does not verify (§A.7 point 2).</summary>
    ArchiveChainBroken,
}

/// <summary>A structural finding about a container: what, where and the clause it comes from.</summary>
/// <param name="Issue">The typed reason.</param>
/// <param name="Entry">The entry it concerns, or empty.</param>
/// <param name="Message">What is wrong, in plain words.</param>
/// <param name="Reference">The clause of EN 319 162-1 it comes from.</param>
/// <param name="Fatal">True when the container's signatures cannot be trusted because of it.</param>
public sealed record AsicFinding(AsicIssue Issue, string Entry, string Message, string Reference, bool Fatal = true);

/// <summary>Raised when a container cannot be read at all. <see cref="AsicContainer.TryRead(ReadOnlyMemory{byte}, AsicLimits?, out AsicContainer?, out AsicFinding?)"/> reports the same reason without throwing.</summary>
public sealed class AsicParseException : FormatException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="issue">Why.</param>
    /// <param name="message">What happened.</param>
    public AsicParseException(AsicIssue issue, string message)
        : base(message)
    {
        Issue = issue;
    }

    /// <summary>Creates an exception for an unspecified failure.</summary>
    public AsicParseException()
        : base("The container cannot be read.")
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    /// <param name="message">What happened.</param>
    public AsicParseException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and a cause.</summary>
    /// <param name="message">What happened.</param>
    /// <param name="innerException">The cause.</param>
    public AsicParseException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Why the container was refused.</summary>
    public AsicIssue Issue { get; }
}

/// <summary>Limits for reading containers; all on by default.</summary>
public sealed class AsicLimits
{
    /// <summary>The defaults.</summary>
    public static AsicLimits Default { get; } = new();

    /// <summary>Most entries (default 10,000).</summary>
    public int MaxEntries { get; init; } = 10_000;

    /// <summary>Most uncompressed octets of one entry (default 256 MiB; the container is held in memory).</summary>
    public long MaxEntryBytes { get; init; } = 256L << 20;

    /// <summary>Most uncompressed octets in all (default 512 MiB).</summary>
    public long MaxTotalBytes { get; init; } = 512L << 20;

    /// <summary>Largest uncompressed-to-compressed ratio of an entry bigger than <see cref="RatioFreeBytes"/> (default 200).</summary>
    public long MaxExpansionRatio { get; init; } = 200;

    /// <summary>Entries up to this size are not checked against the ratio (default 4 MiB).</summary>
    public long RatioFreeBytes { get; init; } = 4L << 20;

    /// <summary>Longest entry name in characters (default 1,024).</summary>
    public int MaxNameLength { get; init; } = 1024;

    /// <summary>Largest manifest or signature file, which is parsed (default 16 MiB).</summary>
    public int MaxMetadataBytes { get; init; } = 16 << 20;
}

/// <summary>One file of a container, with the bytes as stored (after decompression) and how it was stored.</summary>
public sealed class AsicEntry
{
    /// <summary>Creates an entry to write.</summary>
    /// <param name="name">The path with <c>/</c> separators.</param>
    /// <param name="content">The octets.</param>
    public AsicEntry(string name, ReadOnlyMemory<byte> content)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        Name = name;
        Content = content;
    }

    /// <summary>The path inside the container, with <c>/</c> separators.</summary>
    public string Name { get; }

    /// <summary>The uncompressed content.</summary>
    public ReadOnlyMemory<byte> Content { get; }

    /// <summary>The ZIP compression method as read (0 stored, 8 deflated), or -1 for an entry not read from a container.</summary>
    public int Method { get; init; } = -1;

    /// <summary>True when the entry's local header carried extra fields as read.</summary>
    public bool HasExtraFields { get; init; }

    /// <summary>True for a directory entry.</summary>
    public bool IsDirectory => Name.EndsWith('/');

    /// <summary>True for a file in the root META-INF folder.</summary>
    public bool IsMetadata => Name.StartsWith("META-INF/", StringComparison.Ordinal);
}

/// <summary>
/// An ASiC container (ETSI EN 319 162-1) read into memory: the entries in the order they are stored, with their original octets, plus what the structure
/// says about them. Reading never trusts names, sizes or ratios: the limits of <see cref="AsicLimits"/> apply while the data is decompressed.
/// </summary>
public sealed class AsicContainer
{
    /// <summary>The media type of an ASiC-S container (§4.3.3.1).</summary>
    public const string SimpleMimeType = "application/vnd.etsi.asic-s+zip";

    /// <summary>The media type of an ASiC-E container (§4.4.4.1).</summary>
    public const string ExtendedMimeType = "application/vnd.etsi.asic-e+zip";

    private readonly List<AsicFinding> _findings;

    /// <summary>Creates a container to write.</summary>
    /// <param name="entries">The entries, in the order they are written. A <c>mimetype</c> entry must come first when present.</param>
    /// <exception cref="ArgumentException">Two entries have the same name.</exception>
    public AsicContainer(IEnumerable<AsicEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        Entries = [.. entries];
        _findings = [];
        CheckNames(Entries, nameof(entries));
    }

    internal AsicContainer(List<AsicEntry> entries, List<AsicFinding> findings)
    {
        Entries = entries;
        _findings = findings;
    }

    /// <summary>The entries in stored order.</summary>
    public IReadOnlyList<AsicEntry> Entries { get; }

    /// <summary>Structural findings made while reading (mimetype rules, names, duplicates); empty for a container built in memory.</summary>
    public IReadOnlyList<AsicFinding> ReadFindings => _findings;

    /// <summary>The entry with this exact name, or null.</summary>
    /// <param name="name">The path.</param>
    public AsicEntry? Find(string name) => Entries.FirstOrDefault(e => string.Equals(e.Name, name, StringComparison.Ordinal));

    /// <summary>The content of the <c>mimetype</c> entry, or null.</summary>
    public string? MimeType => Find("mimetype") is { } m ? System.Text.Encoding.ASCII.GetString(m.Content.Span) : null;

    /// <summary>The data files: every file outside the root META-INF folder, excluding <c>mimetype</c> and directories.</summary>
    public IEnumerable<AsicEntry> DataFiles => Entries.Where(static e => !e.IsDirectory && !e.IsMetadata && e.Name != "mimetype");

    /// <summary>
    /// Which type the structure says this is: ASiC-E when an ASiCManifest is present, there is more than one data file, or the media type says ASiC-E and the only
    /// evidence is XAdES signatures (which need no manifest, so an ASiC-E with one data file looks like this); otherwise ASiC-S.
    /// </summary>
    public AsicKind Kind => Entries.Any(static e => AsicNames.IsManifest(e.Name)) || DataFiles.Count() != 1 || XadesOnlyExtended ? AsicKind.Extended : AsicKind.Simple;

    private bool XadesOnlyExtended => MimeType == ExtendedMimeType && EvidenceFiles.Any() && EvidenceFiles.All(static e => e.Kind == AsicEvidenceKind.XadesSignatures);

    /// <summary>The evidence files in META-INF with their kinds.</summary>
    public IEnumerable<(AsicEntry Entry, AsicEvidenceKind Kind)> EvidenceFiles
    {
        get
        {
            foreach (AsicEntry e in Entries.Where(static e => e.IsMetadata && !e.IsDirectory))
            {
                if (AsicNames.EvidenceKind(e.Name) is { } k)
                {
                    yield return (e, k);
                }
            }
        }
    }

    /// <summary>Reads a container from memory.</summary>
    /// <param name="zip">The octets of the ZIP file.</param>
    /// <param name="limits">Limits, or null for <see cref="AsicLimits.Default"/>.</param>
    /// <exception cref="AsicParseException">The octets are not a usable ZIP file, or a limit was exceeded.</exception>
    public static AsicContainer Read(ReadOnlyMemory<byte> zip, AsicLimits? limits = null) => AsicZip.Read(zip, limits ?? AsicLimits.Default);

    /// <summary>Reads a container from memory, returning the reason instead of throwing.</summary>
    /// <param name="zip">The octets of the ZIP file.</param>
    /// <param name="limits">Limits, or null for <see cref="AsicLimits.Default"/>.</param>
    /// <param name="container">The container.</param>
    /// <param name="failure">Why not, when it returns false.</param>
    public static bool TryRead(ReadOnlyMemory<byte> zip, AsicLimits? limits, out AsicContainer? container, out AsicFinding? failure)
    {
        try
        {
            container = Read(zip, limits);
            failure = null;
            return true;
        }
        catch (AsicParseException e)
        {
            container = null;
            failure = new AsicFinding(e.Issue, string.Empty, e.Message, "ETSI EN 319 162-1 §4.2");
            return false;
        }
    }

    /// <summary>
    /// Writes the container as ZIP. The <c>mimetype</c> entry, when there is one, is written first, stored, with no extra field (§A.1); other entries are deflated.
    /// Entry order is the order of <see cref="Entries"/>.
    /// </summary>
    /// <returns>The ZIP octets.</returns>
    public byte[] Write() => AsicZip.Write(this);

    /// <summary>A copy of this container with an entry added, or replaced when the name exists (its place is kept).</summary>
    /// <param name="entry">The entry.</param>
    /// <exception cref="ArgumentException">The name differs only in case or in trailing dots and spaces from another entry's, or lies under a file's name or over one.</exception>
    public AsicContainer With(AsicEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var list = new List<AsicEntry>(Entries);
        int at = list.FindIndex(e => string.Equals(e.Name, entry.Name, StringComparison.Ordinal));
        if (at >= 0)
        {
            list[at] = entry;
        }
        else
        {
            list.Add(entry);
        }

        CheckNames(list, nameof(entry));
        return new AsicContainer(list, [.. _findings]);
    }

    // Every container built by a caller, so that none is written that reading would refuse for its names.
    private static void CheckNames(IReadOnlyList<AsicEntry> entries, string parameter)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (AsicEntry e in entries)
        {
            // EN 319 162-1 §4.4: a manifest or signature names a file by its path, so a path names one file.
            if (!names.Add(AsicNames.Key(e.Name)))
            {
                throw new ArgumentException($"Two entries are named {e.Name}, or names that differ only in case or in trailing dots and spaces.", parameter);
            }
        }

        if (AsicNames.UnderAFile(entries) is { } below)
        {
            throw new ArgumentException($"The entry {below} lies under the name of a file.", parameter);
        }
    }

    /// <summary>Maps OneArchive's failures to the container's typed reasons.</summary>
    internal static AsicParseException Map(CompressionException e) => e switch
    {
        CompressionLimitException => new AsicParseException(AsicIssue.LimitExceeded, "A limit was exceeded while reading the container: " + e.Message),
        _ => new AsicParseException(AsicIssue.NotAZipFile, "The ZIP file cannot be read: " + e.Message),
    };
}
