using System.Buffers.Binary;
using System.Text;
using RecursiveAI.OneArchive;
using RecursiveAI.OneArchive.Zip;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Rules that narrow what is read as a container, so that other programs are less likely to unpack something else than what is verified. ZIP gives several
/// places to say what an entry is (PKWARE APPNOTE 4.3, 4.4): every byte has to belong to the structure read here, and those places have to agree. No agreement
/// among all readers is promised.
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

        if ((entry.ExternalAttributes & 0x08) != 0)
        {
            throw Unsafe(entry.Name, "is marked as a volume label");
        }

        foreach (ZipExtraField field in entry.ExtraFields)
        {
            if (IsForeignTypeField(field.Id))
            {
                throw Unsafe(entry.Name, "has an extra field that can make it a link or a special file");
            }

            if (field.Id == UnicodePath)
            {
                CheckUnicodePath(raw, field.Data.Span);
            }
        }
    }

    /// <summary>
    /// The layout: the first local header is at offset 0; entries, their data descriptors, the central directory, the end records and the archive comment follow
    /// each other with nothing between them and nothing behind but the zero padding of a last block; local headers agree with the directory; and the file does not also start as a tar archive or
    /// an ISO 9660 image.
    /// </summary>
    public static void CheckLayout(ReadOnlySpan<byte> zip, List<ZipEntry> entries)
    {
        // bsdtar and 7-Zip recognise these two away from offset 0 and may unpack them instead: a tar header is known by its checksum, ISO 9660 (ECMA-119 8.1)
        // and UDF by the identifier of the volume descriptor in sector 16.
        if (IsTarHeader(zip) || (zip.Length >= 32774 && (zip.Slice(32769, 5).SequenceEqual("CD001"u8) || zip.Slice(32769, 5).SequenceEqual("BEA01"u8))))
        {
            throw new AsicParseException(AsicIssue.NotAZipFile, "The file also starts as another kind of archive, which some programs would unpack instead of the ZIP.");
        }

        // An end record inside the archive comment is refused below, with every other record signature. Readers look for the end record no further from the end of
        // the file than the longest comment, so the comment and the padding behind it together may not be longer than that.
        int end = zip.LastIndexOf("PK\u0005\u0006"u8);
        if (end < 0 || zip.Length - end < 22 || zip.Length - end - 22 > ushort.MaxValue || !EndsTheFile(zip, end + 22 + U16(zip, end + 20)))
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

            // One disk, and a zip64 end record with no extensible data, so that the locator follows it at once.
            if (U32(zip, end - 16) != 0 || U32(zip, end - 4) != 1 || U64(zip, directoryEnd + 4) != 44 || directoryEnd + 56 != end - 20)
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
        while (directoryEnd - at >= 46 && zip[at..].StartsWith("PK\u0001\u0002"u8) && U16(zip, at + 34) == 0)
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

        ZipEntry[] ordered = [.. entries.OrderBy(static e => e.LocalHeaderOffset)];
        long expected = 0;
        for (int i = 0; i < ordered.Length; i++)
        {
            ZipEntry entry = ordered[i];
            long start = entry.LocalHeaderOffset;
            long next = i + 1 < ordered.Length ? ordered[i + 1].LocalHeaderOffset : directory;
            if (start != expected || start + 30 > directory || next > directory)
            {
                throw Hidden();
            }

            int header = (int)start;
            int name = U16(zip, header + 26);
            int extra = U16(zip, header + 28);
            long behind = start + 30 + name + extra + entry.CompressedSize;
            // Folders and empty files are not opened, so their header is looked at here.
            if (!zip[header..].StartsWith("PK\u0003\u0004"u8) || behind > next || !zip.Slice(header + 30, name).SequenceEqual(entry.RawName.Span))
            {
                throw Hidden();
            }

            // APPNOTE 4.4: a reader may go by either header, so flags and method are the same in both.
            int flags = U16(zip, header + 6);
            if (flags != (ushort)entry.Flags || U16(zip, header + 8) != (ushort)entry.Method)
            {
                throw Hidden();
            }

            bool descriptor = (flags & 8) != 0;
            ReadOnlySpan<byte> fields = zip.Slice(header + 30 + name, extra);
            CheckLocalExtra(entry, fields);
            CheckLocalValues(zip[header..], fields, entry, descriptor);

            // Behind the data: the data descriptor where bit 3 says so, and otherwise the next record.
            ReadOnlySpan<byte> gap = zip[(int)behind..(int)next];
            if (descriptor)
            {
                CheckDescriptor(gap, entry);
            }
            else if (!gap.IsEmpty)
            {
                throw Hidden();
            }

            // A reader that walks the file ends a stored entry at the first thing that looks like a data descriptor.
            if (descriptor && (int)entry.CompressionMethod == 0
                && (!gap.StartsWith("PK\u0007\u0008"u8) || zip.Slice((int)(behind - entry.CompressedSize), (int)entry.CompressedSize).IndexOf("PK\u0007\u0008"u8) >= 0))
            {
                throw Hidden();
            }

            expected = next;
        }

        if (expected != directory)
        {
            throw Hidden();
        }

        NoRecord(zip, end + 22, zip.Length);
    }

    // The archive comment ends with the file. libarchive (bsdtar), writing to a pipe, fills its last block of 10 240 octets with zeros; only that is let by.
    private static bool EndsTheFile(ReadOnlySpan<byte> zip, int end) =>
        end == zip.Length || (end < zip.Length && zip.Length - end < 10240 && zip.Length % 10240 == 0 && !zip[end..].ContainsAnyExcept((byte)0));

    // A tar header in the first 512 octets: the checksum field (148..155) holds the sum of the header, unsigned or signed, with that field taken as spaces.
    // Readers differ in how they read the number, so any run of octal digits in the field, all of them together, and the binary form each count.
    private static bool IsTarHeader(ReadOnlySpan<byte> zip)
    {
        if (zip.Length < 512)
        {
            return false;
        }

        long unsigned = 8 * ' ';
        long signed = 8 * ' ';
        for (int i = 0; i < 512; i++)
        {
            if (i is < 148 or > 155)
            {
                unsigned += zip[i];
                signed += (sbyte)zip[i];
            }
        }

        ReadOnlySpan<byte> field = zip.Slice(148, 8);
        if ((field[0] & 0x80) != 0)
        {
            long binary = (long)(U64BigEndian(field) & long.MaxValue);
            return binary == unsigned || binary == signed;
        }

        long run = 0;
        long all = 0;
        bool digits = false;
        foreach (byte c in field)
        {
            if (c is >= (byte)'0' and <= (byte)'7')
            {
                run = (run * 8) + (c - '0');
                all = (all * 8) + (c - '0');
                digits = true;
                if (run == unsigned || run == signed)
                {
                    return true;
                }
            }
            else
            {
                run = 0;
            }
        }

        return digits && (all == unsigned || all == signed);
    }

    private static ulong U64BigEndian(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadUInt64BigEndian(data);

    // libarchive's, ASi's and PKWARE Unix's fields can each make an entry a link or a special file.
    private static bool IsForeignTypeField(int id) => id is 0x6c78 or 0x756e or 0x000d;

    private static void CheckLocalExtra(ZipEntry entry, ReadOnlySpan<byte> fields)
    {
        ReadOnlySpan<byte> raw = entry.RawName.Span;
        ReadOnlySpan<byte> local = default;
        for (; fields.Length >= 4;)
        {
            int id = U16(fields, 0);
            int length = Math.Min(U16(fields, 2), fields.Length - 4);
            if (IsForeignTypeField(id))
            {
                throw Unsafe(entry.Name, "has an extra field that can make it a link or a special file");
            }

            if (id == UnicodePath)
            {
                local = fields.Slice(4, length);
                CheckUnicodePath(raw, local);
            }

            fields = fields[(4 + length)..];
        }

        // Outside ASCII a second name may differ from the stored bytes, so both headers have to give the same one.
        if (!Ascii.IsValid(raw))
        {
            ReadOnlySpan<byte> central = default;
            foreach (ZipExtraField field in entry.ExtraFields)
            {
                if (field.Id == UnicodePath)
                {
                    central = field.Data.Span;
                }
            }

            if (!central.SequenceEqual(local))
            {
                throw Unsafe(entry.Name, "has another Unicode path field in its local header than in the directory");
            }
        }
    }

    // APPNOTE 4.4.4, 4.5.3: the local header gives the directory's CRC-32 and sizes, or with a data descriptor zeros in their place. With zip64 a size may be
    // all ones, which sends a reader to the zip64 extra field: the uncompressed and then the compressed size.
    private static void CheckLocalValues(ReadOnlySpan<byte> header, ReadOnlySpan<byte> extra, ZipEntry entry, bool descriptor)
    {
        ReadOnlySpan<byte> zip64 = default;
        for (ReadOnlySpan<byte> fields = extra; fields.Length >= 4;)
        {
            int length = Math.Min(U16(fields, 2), fields.Length - 4);
            if (U16(fields, 0) == 1)
            {
                zip64 = fields.Slice(4, length);
            }

            fields = fields[(4 + length)..];
        }

        bool wide = zip64.Length >= 16;
        bool Holds(ulong value, long actual) => value == (ulong)actual || (descriptor && value == 0);
        bool Size(uint value, long actual) => Holds(value, actual) || (value == uint.MaxValue && wide);
        if (!Holds(U32(header, 14), entry.Crc32) || !Size(U32(header, 18), entry.CompressedSize) || !Size(U32(header, 22), entry.UncompressedSize)
            || (wide && !(Holds(U64(zip64, 0), entry.UncompressedSize) && Holds(U64(zip64, 8), entry.CompressedSize))))
        {
            throw Hidden();
        }
    }

    // APPNOTE 4.3.9: CRC-32 and both sizes, of four octets each or of eight, with or without a signature in front, and nothing else. A reader that walks the
    // file checks them.
    private static void CheckDescriptor(ReadOnlySpan<byte> gap, ZipEntry entry)
    {
        ReadOnlySpan<byte> d = gap.Length is 16 or 24 && gap.StartsWith("PK\u0007\u0008"u8) ? gap[4..] : gap;
        bool agrees = d.Length switch
        {
            12 => U32(d, 4) == entry.CompressedSize && U32(d, 8) == entry.UncompressedSize,
            20 => U64(d, 4) == (ulong)entry.CompressedSize && U64(d, 12) == (ulong)entry.UncompressedSize,
            _ => false,
        };
        if (!agrees || U32(d, 0) != entry.Crc32)
        {
            throw Hidden();
        }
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
