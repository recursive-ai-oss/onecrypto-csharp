using System.Security.Cryptography;
using RecursiveAI.OneArchive;
using RecursiveAI.OneArchive.Zip;
using RecursiveAI.OneCompress;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>The names ETSI EN 319 162-1 gives to container files (§4.3.3.2, §4.4.4.2, §A.6).</summary>
internal static class AsicNames
{
    public const string SimpleSignature = "META-INF/signature.p7s";
    public const string SimpleTimeStamp = "META-INF/timestamp.tst";
    public const string Manifest = "META-INF/ASiCManifest.xml";

    /// <summary>"META-INF/ASiCManifest*.xml": a manifest that a signature or time-stamp covers (not an ASiCArchiveManifest).</summary>
    public static bool IsManifest(string name) =>
        name.StartsWith("META-INF/ASiCManifest", StringComparison.Ordinal) && name.EndsWith(".xml", StringComparison.Ordinal) && name.IndexOf('/', "META-INF/".Length) < 0;

    public static bool IsArchiveManifest(string name) =>
        name.StartsWith("META-INF/", StringComparison.Ordinal) && name.Contains("ASiCArchiveManifest", StringComparison.Ordinal) && name.EndsWith(".xml", StringComparison.Ordinal);

    public static AsicEvidenceKind? EvidenceKind(string name)
    {
        if (!name.StartsWith("META-INF/", StringComparison.Ordinal) || name.IndexOf('/', "META-INF/".Length) >= 0)
        {
            return null;
        }

        string file = name["META-INF/".Length..];
        if (file.Contains("evidencerecord", StringComparison.OrdinalIgnoreCase) && (file.EndsWith(".ers", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".xml", StringComparison.OrdinalIgnoreCase)))
        {
            return AsicEvidenceKind.EvidenceRecord;
        }

        if (file.Contains("signature", StringComparison.OrdinalIgnoreCase) && file.EndsWith(".p7s", StringComparison.OrdinalIgnoreCase))
        {
            return AsicEvidenceKind.CadesSignature;
        }

        if (file.Contains("timestamp", StringComparison.OrdinalIgnoreCase) && file.EndsWith(".tst", StringComparison.OrdinalIgnoreCase))
        {
            return AsicEvidenceKind.TimeStampToken;
        }

        if (file.StartsWith("signatures", StringComparison.OrdinalIgnoreCase) && file.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
        {
            return AsicEvidenceKind.XadesSignatures;
        }

        return null;
    }

    /// <summary>
    /// The form in which names are compared, without regard to case: each part without its trailing dots and spaces. A part of nothing but dots and spaces is
    /// kept as it is, so that no part becomes empty.
    /// </summary>
    public static string Key(string name) =>
        string.Join('/', name.Split('/').Select(static part => part.TrimEnd('.', ' ') is { Length: > 0 } trimmed ? trimmed : part));

    /// <summary>The first name under another entry's file name, which unpacking would turn into a folder, or null. Names are compared as <see cref="Key"/> gives them.</summary>
    public static string? UnderAFile(IReadOnlyList<AsicEntry> entries)
    {
        var files = new HashSet<string>(entries.Where(static e => !e.IsDirectory).Select(static e => Key(e.Name)), StringComparer.OrdinalIgnoreCase);
        foreach (AsicEntry e in entries)
        {
            string key = Key(e.Name);
            for (int at = key.IndexOf('/'); at >= 0; at = key.IndexOf('/', at + 1))
            {
                if (files.Contains(key[..at]))
                {
                    return e.Name;
                }
            }
        }

        return null;
    }

    /// <summary>A name that cannot be trusted as a path inside the container; a folder's name may end in one '/'.</summary>
    public static bool IsUnsafe(string name) => Unsafe(name) is not null;

    /// <summary>Why a name cannot be trusted as a path inside the container, or null when it can.</summary>
    public static string? Unsafe(string name)
    {
        if (name.Length == 0 || name[0] == '/' || name.Contains('\\') || name.Contains(':'))
        {
            return "is empty or absolute, or holds a backslash or a colon";
        }

        if (name.Any(static c => c < 0x20 || c == 0x7F))
        {
            return "holds a control character";
        }

        foreach (string part in (name[^1] == '/' ? name[..^1] : name).Split('/'))
        {
            if (part is "" or "." or "..")
            {
                return "has an empty part, '.' or '..' in its path";
            }

            // Info-ZIP unzip drops a trailing ";digits" (a VMS version number), so such a name lands on another file's.
            int semicolon = part.LastIndexOf(';');
            if (semicolon >= 0 && !part.AsSpan(semicolon + 1).ContainsAnyExceptInRange('0', '9'))
            {
                return "ends in ';' and any digits, which some programs drop as a version number";
            }
        }

        return null;
    }
}

/// <summary>Reads and writes ZIP through OneArchive. Nothing else in this package opens a ZIP.</summary>
internal static class AsicZip
{
    public static AsicContainer Read(ReadOnlyMemory<byte> zip, AsicLimits limits)
    {
        var entries = new List<AsicEntry>();
        var findings = new List<AsicFinding>();
        try
        {
            using var stream = new MemoryStream(zip.ToArray(), writable: false);
            var archiveLimits = new ArchiveLimits
            {
                MaxEntryCount = limits.MaxEntries,
                MaxPathLength = limits.MaxNameLength,
                MaxTotalSize = limits.MaxTotalBytes,
                MaxExpansionRatio = limits.MaxExpansionRatio,
            };
            using var reader = new ZipReader(stream, new ZipReaderOptions { Limits = archiveLimits }, leaveOpen: true);
            long total = 0;
            // Names that differ only in case, or in trailing dots and spaces, may be unpacked onto one another.
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rawNames = new HashSet<string>(StringComparer.Ordinal);
            var listed = new List<ZipEntry>();
            while (reader.GetNextEntry() is { } entry)
            {
                if (entries.Count >= limits.MaxEntries)
                {
                    throw new AsicParseException(AsicIssue.LimitExceeded, $"The container has more than {limits.MaxEntries} entries.");
                }

                string name = entry.Name;
                if (name.Length > limits.MaxNameLength)
                {
                    throw new AsicParseException(AsicIssue.LimitExceeded, "An entry name is longer than the limit.");
                }

                var zipEntry = (ZipEntry)entry;
                listed.Add(zipEntry);
                if (zipEntry.IsEncrypted)
                {
                    throw new AsicParseException(AsicIssue.EncryptedEntry, $"The entry {name} is encrypted; ASiC containers are not encrypted (EN 319 162-1 §5.3.1).");
                }

                // The reader drops a folder name's extra closing slashes, so the stored octets are asked for an empty part too.
                if ((AsicNames.Unsafe(name) ?? (zipEntry.RawName.Span.IndexOf("//"u8) >= 0 ? "has an empty part in its path" : null)) is { } why)
                {
                    throw new AsicParseException(AsicIssue.UnsafeEntryName, $"The entry name {Printable(name)} {why}.");
                }

                if (!seen.Add(AsicNames.Key(name)))
                {
                    throw new AsicParseException(AsicIssue.DuplicateEntry, $"The entry name {Printable(name)} occurs twice, or differs from another only in case or trailing dots and spaces, so what a signature covers would be ambiguous.");
                }

                AsicZipStrict.CheckEntry(zipEntry, rawNames);
                byte[] content = [];
                if (entry.Kind == ArchiveEntryKind.File)
                {
                    content = ReadEntry(reader, entry, zipEntry, limits, ref total);
                }

                entries.Add(new AsicEntry(entry.Kind == ArchiveEntryKind.Directory && !name.EndsWith('/') ? name + "/" : name, content)
                {
                    Method = (int)zipEntry.CompressionMethod,
                    HasExtraFields = zipEntry.ExtraFields.Count > 0,
                });
            }

            AsicZipStrict.CheckLayout(zip.Span, listed);
            if (AsicNames.UnderAFile(entries) is { } below)
            {
                throw new AsicParseException(AsicIssue.DuplicateEntry, $"The entry {Printable(below)} lies under the name of a file, so unpacking would replace one with the other.");
            }

            // EN 319 162-1 §A.1: the mimetype entry is first, stored, and has no extra field.
            int at = entries.FindIndex(static e => e.Name == "mimetype");
            if (at > 0)
            {
                findings.Add(new AsicFinding(AsicIssue.MimeTypeNotFirst, "mimetype", "The mimetype entry is not the first entry of the container.", "ETSI EN 319 162-1 §A.1", Fatal: false));
            }

            if (at >= 0)
            {
                if (entries[at].Method != 0)
                {
                    findings.Add(new AsicFinding(AsicIssue.MimeTypeCompressed, "mimetype", "The mimetype entry is compressed.", "ETSI EN 319 162-1 §A.1", Fatal: false));
                }

                if (entries[at].HasExtraFields)
                {
                    findings.Add(new AsicFinding(AsicIssue.MimeTypeHasExtraField, "mimetype", "The mimetype entry has an extra field in its header.", "ETSI EN 319 162-1 §A.1", Fatal: false));
                }
            }
            else
            {
                findings.Add(new AsicFinding(AsicIssue.MissingMimeType, "mimetype", "The container has no mimetype entry (allowed, §4.3.3.2 point 1).", "ETSI EN 319 162-1 §4.3.3.2", Fatal: false));
            }
        }
        catch (CompressionException e)
        {
            throw AsicContainer.Map(e);
        }
        catch (InvalidDataException e)
        {
            throw new AsicParseException("The ZIP file cannot be read: " + e.Message, e);
        }

        return new AsicContainer(entries, findings);
    }

    private static byte[] ReadEntry(ZipReader reader, ArchiveEntry entry, ZipEntry? zipEntry, AsicLimits limits, ref long total)
    {
        if (entry.Size > limits.MaxEntryBytes)
        {
            throw new AsicParseException(AsicIssue.LimitExceeded, $"The entry {entry.Name} declares {entry.Size} octets, above the limit of {limits.MaxEntryBytes}.");
        }

        using Stream s = reader.OpenEntryStream();
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        long compressed = Math.Max(1, zipEntry?.CompressedSize ?? 1);
        int n;
        while ((n = s.Read(chunk, 0, chunk.Length)) > 0)
        {
            buffer.Write(chunk, 0, n);
            total += n;

            // The declared sizes are not trusted: the count is of what actually came out.
            if (buffer.Length > limits.MaxEntryBytes || total > limits.MaxTotalBytes)
            {
                throw new AsicParseException(AsicIssue.LimitExceeded, $"The container expands beyond the limit while reading {entry.Name}.");
            }

            if (buffer.Length > limits.RatioFreeBytes && buffer.Length / compressed > limits.MaxExpansionRatio)
            {
                throw new AsicParseException(AsicIssue.LimitExceeded, $"The entry {entry.Name} expands more than {limits.MaxExpansionRatio} times (a decompression bomb).");
            }
        }

        return buffer.ToArray();
    }

    private static string Printable(string s) => new(s.Select(static c => c < 0x20 || c == 0x7F ? '?' : c).Take(80).ToArray());

    public static byte[] Write(AsicContainer container)
    {
        int mime = -1;
        for (int i = 0; i < container.Entries.Count; i++)
        {
            if (container.Entries[i].Name == "mimetype")
            {
                mime = i;
            }
        }

        if (mime > 0)
        {
            throw new InvalidOperationException("The mimetype entry has to be the first entry of an ASiC container (EN 319 162-1 §A.1).");
        }

        using var output = new MemoryStream();
        using (var writer = new ZipWriter(output, new ZipWriterOptions { Method = ZipMethod.Deflate, Zip64 = ZipZip64Mode.Never, DataDescriptors = ZipDataDescriptorMode.Never }, leaveOpen: true))
        {
            foreach (AsicEntry e in container.Entries)
            {
                if (AsicNames.IsUnsafe(e.Name))
                {
                    throw new ArgumentException($"The entry name {e.Name} is not a safe relative path.", nameof(container));
                }

                if (e.Name == "mimetype")
                {
                    // OneArchive's writer applies one method to all entries, so the stored mimetype goes in as a raw entry: method 0, no extra field, first (EN 319 162-1 §A.1).
                    using var raw = new MemoryStream(e.Content.ToArray(), writable: false);
                    writer.WriteRawEntry(new ZipRawEntry
                    {
                        RawName = System.Text.Encoding.ASCII.GetBytes(e.Name),
                        Method = ZipMethod.Store,
                        Crc32 = Crc32(e.Content.Span),
                        CompressedSize = e.Content.Length,
                        UncompressedSize = e.Content.Length,
                    }, raw);
                    continue;
                }

                var entry = new ZipEntry
                {
                    Name = e.Name,
                    Kind = e.IsDirectory ? ArchiveEntryKind.Directory : ArchiveEntryKind.File,
                    Size = e.Content.Length,
                    Method = e.IsDirectory ? ZipMethod.Store : ZipMethod.Deflate,
                };
                writer.WriteEntry(entry, e.Content);
            }

            writer.Finish();
        }

        return output.ToArray();
    }

    /// <summary>CRC-32 (ISO 3309, as ZIP uses it) of public data.</summary>
    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int k = 0; k < 8; k++)
            {
                crc = (crc >> 1) ^ (0xEDB88320u & (uint)-(int)(crc & 1));
            }
        }

        return ~crc;
    }

    /// <summary>The digest of data, by the xmldsig digest-method URI of the manifest.</summary>
    public static bool TryDigest(string uri, ReadOnlySpan<byte> data, out byte[] digest)
    {
        digest = [];
        HashAlgorithmName? name = AlgorithmFor(uri);
        if (name is null)
        {
            return false;
        }

        try
        {
            digest = AdesDigest.Hash(name.Value, data);
            return true;
        }
        catch (PlatformNotSupportedException)
        {
            return false;
        }
    }

    public static HashAlgorithmName? AlgorithmFor(string uri) => uri switch
    {
        "http://www.w3.org/2000/09/xmldsig#sha1" => HashAlgorithmName.SHA1,
        "http://www.w3.org/2001/04/xmldsig-more#sha224" => null,
        "http://www.w3.org/2001/04/xmlenc#sha256" => HashAlgorithmName.SHA256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => HashAlgorithmName.SHA384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => HashAlgorithmName.SHA512,
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256" => HashAlgorithmName.SHA3_256,
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384" => HashAlgorithmName.SHA3_384,
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512" => HashAlgorithmName.SHA3_512,
        _ => null,
    };

    public static string UriFor(HashAlgorithmName name) => name.Name switch
    {
        "SHA1" => "http://www.w3.org/2000/09/xmldsig#sha1",
        "SHA256" => "http://www.w3.org/2001/04/xmlenc#sha256",
        "SHA384" => "http://www.w3.org/2001/04/xmldsig-more#sha384",
        "SHA512" => "http://www.w3.org/2001/04/xmlenc#sha512",
        "SHA3-256" => "http://www.w3.org/2007/05/xmldsig-more#sha3-256",
        "SHA3-384" => "http://www.w3.org/2007/05/xmldsig-more#sha3-384",
        "SHA3-512" => "http://www.w3.org/2007/05/xmldsig-more#sha3-512",
        _ => throw new ArgumentException("No digest-method URI for " + name.Name),
    };
}
