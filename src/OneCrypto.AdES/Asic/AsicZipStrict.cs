using System.Buffers.Binary;
using System.Text;
using RecursiveAI.OneArchive;
using RecursiveAI.OneArchive.Zip;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Other ZIP readers have to see the same files with the same content as this one, or what is verified is not what gets unpacked. ZIP gives several places to say
/// what an entry is (PKWARE APPNOTE 4.3, 4.4); where they can be read differently the container is refused.
/// </summary>
internal static class AsicZipStrict
{
    private const ushort UnicodePath = 0x7075;

    /// <summary>One entry as the central directory lists it: its names and whether it is a folder.</summary>
    public static void CheckEntry(ZipEntry entry, HashSet<string> rawNames)
    {
        ReadOnlySpan<byte> raw = entry.RawName.Span;
        if (!rawNames.Add(Encoding.Latin1.GetString(raw)))
        {
            throw new AsicParseException(AsicIssue.DuplicateEntry, $"Two entries are stored under the name of {entry.Name}.");
        }

        if (entry.Kind is not (ArchiveEntryKind.File or ArchiveEntryKind.Directory))
        {
            throw Unsafe(entry.Name, "is a link or a special file");
        }

        // The DOS directory attribute and the Unix file type each make some reader take the entry for a folder.
        bool folder = raw is [.., (byte)'/'];
        if (!folder && ((entry.ExternalAttributes & 0x10) != 0 || (entry.ExternalAttributes >> 16 & 0xF000) == 0x4000 || entry.Kind == ArchiveEntryKind.Directory))
        {
            throw Unsafe(entry.Name, "is marked as a folder but is not named as one");
        }

        // An empty folder is stored as nothing, or as an empty deflate stream.
        if (folder && (entry.UncompressedSize != 0 || entry.CompressedSize > (entry.CompressionMethod == ZipMethod.Deflate ? 2 : 0)))
        {
            throw Unsafe(entry.Name, "is a folder with content");
        }

        foreach (ZipExtraField field in entry.ExtraFields)
        {
            if (field.Id == UnicodePath)
            {
                CheckUnicodePath(raw, field.Data.Span);
            }
        }
    }

    /// <summary>
    /// The layout: the local headers agree with the central directory about names, and nothing that looks like a ZIP record lies outside the listed entries, the
    /// central directory and the end records, where a reader that walks the file would find it.
    /// </summary>
    public static void CheckLayout(ReadOnlySpan<byte> zip, List<ZipEntry> entries)
    {
        int end = zip.LastIndexOf("PK\u0005\u0006"u8);
        if (end < 0 || zip.Length - end < 22)
        {
            throw Hidden();
        }

        // APPNOTE 4.3.14, 4.3.15: the zip64 end record and its locator sit between the central directory and the end record.
        int directoryEnd = end;
        bool zip64 = end >= 20 && zip[(end - 20)..].StartsWith("PK\u0006\u0007"u8);
        ulong size = BinaryPrimitives.ReadUInt32LittleEndian(zip[(end + 12)..]);
        if (zip64)
        {
            directoryEnd = zip[..(end - 20)].LastIndexOf("PK\u0006\u0006"u8);
            if (directoryEnd < 0 || end - directoryEnd < 76)
            {
                throw Hidden();
            }

            size = BinaryPrimitives.ReadUInt64LittleEndian(zip[(directoryEnd + 40)..]);
        }

        if (size > (ulong)directoryEnd)
        {
            throw Hidden();
        }

        int directory = directoryEnd - (int)size;
        int at = directory;
        int records = 0;
        while (directoryEnd - at >= 46 && zip[at..].StartsWith("PK\u0001\u0002"u8))
        {
            at += 46 + U16(zip, at + 28) + U16(zip, at + 30) + U16(zip, at + 32);
            records++;
        }

        if (at != directoryEnd || records != entries.Count)
        {
            throw Hidden();
        }

        // APPNOTE 4.4.1.4: readers take the directory from either end record, so both have to say what was read here. The plain one may say all ones instead,
        // which sends a reader to the zip64 one.
        ReadOnlySpan<byte> plain = zip[end..];
        bool Says(ulong value, ulong actual, ulong allOnes) => value == actual || (zip64 && value == allOnes);
        bool agree = Says((ulong)U16(plain, 4), 0, ushort.MaxValue) && Says((ulong)U16(plain, 6), 0, ushort.MaxValue)
            && Says((ulong)U16(plain, 8), (ulong)records, ushort.MaxValue) && Says((ulong)U16(plain, 10), (ulong)records, ushort.MaxValue)
            && Says(U32(plain, 12), size, uint.MaxValue) && Says(U32(plain, 16), (ulong)directory, uint.MaxValue);
        if (zip64)
        {
            ReadOnlySpan<byte> record = zip[directoryEnd..];
            agree &= U64(zip, end - 12) == (ulong)directoryEnd && U32(record, 16) == 0 && U32(record, 20) == 0
                && U64(record, 24) == (ulong)records && U64(record, 32) == (ulong)records && U64(record, 48) == (ulong)directory;
        }

        if (!agree)
        {
            throw Hidden();
        }

        long covered = 0;
        foreach (ZipEntry entry in entries.OrderBy(static e => e.LocalHeaderOffset))
        {
            long start = entry.LocalHeaderOffset;
            if (start < covered || start + 30 > directory)
            {
                throw Hidden();
            }

            int header = (int)start;
            int name = U16(zip, header + 26);
            int extra = U16(zip, header + 28);
            covered = start + 30 + name + extra + entry.CompressedSize;
            // Folders and empty files are not opened, so their header is looked at here.
            if (!zip[header..].StartsWith("PK\u0003\u0004"u8) || covered > directory || !zip.Slice(header + 30, name).SequenceEqual(entry.RawName.Span))
            {
                throw Hidden();
            }

            // A reader that walks the file ends a stored entry with a data descriptor at the first thing that looks like one. Data files are signed; these are not.
            if ((entry.HasDataDescriptor || (U16(zip, header + 6) & 8) != 0) && (int)entry.CompressionMethod == 0 && Class(entry.RawName.Span) is 1 or 2
                && zip.Slice(header + 30 + name + extra, (int)entry.CompressedSize).IndexOf("PK\u0007\u0008"u8) >= 0)
            {
                throw Hidden();
            }

            for (ReadOnlySpan<byte> fields = zip.Slice(header + 30 + name, extra); fields.Length >= 4;)
            {
                int length = Math.Min(U16(fields, 2), fields.Length - 4);
                if (U16(fields, 0) == UnicodePath)
                {
                    CheckUnicodePath(entry.RawName.Span, fields.Slice(4, length));
                }

                fields = fields[(4 + length)..];
            }
        }

        // What lies between: in front of the first entry, between entries (data descriptors belong there), and after the directory.
        long previous = 0;
        foreach (ZipEntry entry in entries.OrderBy(static e => e.LocalHeaderOffset))
        {
            int header = (int)entry.LocalHeaderOffset;
            NoRecord(zip, (int)previous, header);
            previous = header + 30 + U16(zip, header + 26) + U16(zip, header + 28) + entry.CompressedSize;
        }

        NoRecord(zip, (int)previous, directory);
        if (zip64)
        {
            ulong record = BinaryPrimitives.ReadUInt64LittleEndian(zip[(directoryEnd + 4)..]);
            NoRecord(zip, record <= (ulong)(end - 20 - directoryEnd - 12) ? directoryEnd + 12 + (int)record : throw Hidden(), end - 20);
        }

        NoRecord(zip, end + 22, zip.Length);
    }

    private static void CheckUnicodePath(ReadOnlySpan<byte> raw, ReadOnlySpan<byte> field)
    {
        // Version, CRC-32 of the raw name, the name in UTF-8. A reader may use either name. An older archive writes a non-ASCII name in its own code page, so the
        // bytes differ there; what the entry is must not.
        ReadOnlySpan<byte> unicode = field.Length >= 5 ? field[5..] : default;
        if (!raw.SequenceEqual(unicode) && (Ascii.IsValid(raw) || Class(raw) != Class(unicode)))
        {
            throw Unsafe(Encoding.Latin1.GetString(raw), "has a second name in its Unicode path field");
        }
    }

    private static int Class(ReadOnlySpan<byte> name) =>
        name is [.., (byte)'/'] ? 0 : name.SequenceEqual("mimetype"u8) ? 1 : name.StartsWith("META-INF/"u8) ? 2 : 3;

    private static void NoRecord(ReadOnlySpan<byte> zip, int from, int to)
    {
        for (int i = from; i < to && i + 4 <= zip.Length; i++)
        {
            if (zip[i] == 'P' && zip[i + 1] == 'K' && (zip[i + 2], zip[i + 3]) is (3, 4) or (1, 2) or (5, 6) or (6, 6) or (6, 7))
            {
                throw Hidden();
            }
        }
    }

    private static int U16(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);

    private static uint U32(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt32LittleEndian(data[at..]);

    private static ulong U64(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt64LittleEndian(data[at..]);

    private static AsicParseException Unsafe(string name, string why) =>
        new(AsicIssue.UnsafeEntryName, $"The entry {new string([.. name.Take(80).Select(static c => char.IsControl(c) ? '?' : c)])} {why}, so ZIP readers would not agree on what it is.");

    private static AsicParseException Hidden() =>
        new(AsicIssue.NotAZipFile, "The ZIP holds records its central directory does not list, or disagrees with itself, so ZIP readers would not agree on its files.");
}
