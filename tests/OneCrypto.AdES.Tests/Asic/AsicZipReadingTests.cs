using System.Buffers.Binary;
using System.Text;
using RecursiveAI.OneCompress.Checksums;
using RecursiveAI.OneCrypto.AdES.Asic;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

/// <summary>A container is read only when other ZIP readers would see the same files in it (PKWARE APPNOTE 4.3, 4.4).</summary>
public class AsicZipReadingTests
{
    private sealed record Item(byte[] Name, string Data = "", uint Attributes = 0, byte[]? Extra = null, byte[]? LocalExtra = null, bool Descriptor = false, byte[]? Deflated = null);

    private static Item File(string name, string data = "content") => new(Encoding.UTF8.GetBytes(name), data);

    // The Info-ZIP Unicode Path field: version 1, CRC-32 of the header's name, the UTF-8 name.
    private static byte[] UnicodePath(byte[] raw, string name)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(name);
        byte[] field = new byte[9 + utf8.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(field, 0x7075);
        BinaryPrimitives.WriteUInt16LittleEndian(field.AsSpan(2), (ushort)(5 + utf8.Length));
        field[4] = 1;
        BinaryPrimitives.WriteUInt32LittleEndian(field.AsSpan(5), Crc32.Compute(raw));
        utf8.CopyTo(field, 9);
        return field;
    }

    // A stored-only ZIP with every field under the test's control. `between` goes after the first entry, without being listed.
    private static byte[] Zip(Item[] items, byte[]? front = null, byte[]? between = null, byte[]? comment = null, byte[]? after = null)
    {
        var zip = new MemoryStream();
        var w = new BinaryWriter(zip);
        var directory = new MemoryStream();
        var d = new BinaryWriter(directory);
        w.Write(front ?? []);
        for (int i = 0; i < items.Length; i++)
        {
            Item item = items[i];
            byte[] data = Encoding.UTF8.GetBytes(item.Data);
            uint crc = Crc32.Compute(data);
            ushort flags = (ushort)(item.Descriptor ? 8 : 0);
            ushort method = (ushort)(item.Deflated is null ? 0 : 8);
            byte[] packed = item.Deflated ?? data;
            byte[] local = item.LocalExtra ?? [];
            byte[] central = item.Extra ?? [];
            uint offset = (uint)zip.Position;
            w.Write(0x04034b50u);
            w.Write((ushort)20); w.Write(flags); w.Write(method); w.Write(0x00210000u);
            w.Write(item.Descriptor ? 0u : crc); w.Write(item.Descriptor ? 0u : (uint)packed.Length); w.Write(item.Descriptor ? 0u : (uint)data.Length);
            w.Write((ushort)item.Name.Length); w.Write((ushort)local.Length);
            w.Write(item.Name); w.Write(local); w.Write(packed);
            if (item.Descriptor)
            {
                w.Write(0x08074b50u); w.Write(crc); w.Write((uint)packed.Length); w.Write((uint)data.Length);
            }

            if (i == 0)
            {
                w.Write(between ?? []);
            }

            d.Write(0x02014b50u);
            d.Write((ushort)20); d.Write((ushort)20); d.Write(flags); d.Write(method); d.Write(0x00210000u);
            d.Write(crc); d.Write((uint)packed.Length); d.Write((uint)data.Length);
            d.Write((ushort)item.Name.Length); d.Write((ushort)central.Length); d.Write((ushort)0);
            d.Write((ushort)0); d.Write((ushort)0); d.Write(item.Attributes); d.Write(offset);
            d.Write(item.Name); d.Write(central);
        }

        uint start = (uint)zip.Position;
        w.Write(directory.ToArray());
        w.Write(0x06054b50u); w.Write(0u);
        w.Write((ushort)items.Length); w.Write((ushort)items.Length); w.Write((uint)directory.Length); w.Write(start);
        w.Write((ushort)(comment?.Length ?? 0)); w.Write(comment ?? []);
        w.Write(after ?? []);
        return zip.ToArray();
    }

    private static AsicFinding? Read(byte[] zip)
    {
        AsicContainer.TryRead(zip, AsicLimits.Default, out _, out AsicFinding? failure);
        return failure;
    }

    private static readonly Item s_type = File("mimetype", AsicContainer.ExtendedMimeType);
    private static readonly Item s_signed = File("a.txt");

    [Theory]
    [InlineData(0x10u)]
    [InlineData(0x41ED0000u)]
    public void AFileMarkedAsAFolderIsRefused(uint attributes) =>
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([s_type, s_signed, File("payload.sh") with { Attributes = attributes }]))!.Issue);

    [Theory]
    [InlineData(0x10u)]
    [InlineData(0x41ED0000u)]
    [InlineData(0u)]
    public void AFolderEntryIsReadWhenItIsNamedAsOneAndEmpty(uint attributes)
    {
        Assert.Null(Read(Zip([s_type, File("dir/", "") with { Attributes = attributes }, File("dir/b.txt")])));
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([s_type, File("dir/", "hidden") with { Attributes = attributes }]))!.Issue);
    }

    [Fact]
    public void TwoEntriesUnderOneRawNameAreRefused()
    {
        byte[] raw = [0x82, (byte)'.', (byte)'t'];
        Item first = new(raw, "one", Extra: UnicodePath(raw, "first"));
        Item second = new(raw, "two", Extra: UnicodePath(raw, "second"));
        Assert.Equal(AsicIssue.DuplicateEntry, Read(Zip([s_type, first, second]))!.Issue);
    }

    [Theory]
    [InlineData("payload.sh", "META-INF/x", false)]
    [InlineData("a.txt", "META-INF/y", false)]
    [InlineData("a.txt", "b.txt", false)]
    [InlineData("a.txt", "b.txt", true)]
    [InlineData("é.txt", "META-INF/y", false)]
    [InlineData("é.txt", "mimetype", false)]
    public void ASecondNameThatAnotherReaderWouldNotUseIsRefused(string rawName, string unicode, bool inTheLocalHeaderOnly)
    {
        byte[] raw = Encoding.UTF8.GetBytes(rawName);
        byte[] field = UnicodePath(raw, unicode);
        Item item = new(raw, "x", Extra: inTheLocalHeaderOnly ? null : field, LocalExtra: inTheLocalHeaderOnly ? field : null);
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([File("other.txt"), item]))!.Issue);
    }

    [Fact]
    public void AnOlderArchiveWithANameInItsOwnCodePageIsRead()
    {
        byte[] raw = [0x82, (byte)'.', (byte)'t', (byte)'x', (byte)'t'];
        byte[] field = UnicodePath(raw, "é.txt");
        byte[] zip = Zip([s_type, new Item(raw, "x", Extra: field, LocalExtra: field), File("same.txt") with { Extra = UnicodePath("same.txt"u8.ToArray(), "same.txt") }]);
        Assert.True(AsicContainer.TryRead(zip, AsicLimits.Default, out AsicContainer? c, out _));
        Assert.NotNull(c!.Find("é.txt"));
    }

    [Fact]
    public void DataDescriptorsACommentAndPaddingAreRead() =>
        Assert.Null(Read(Zip([s_type, s_signed with { Descriptor = true }, File("b.txt") with { Descriptor = true }], comment: "made by hand"u8.ToArray())));

    // The second entry of this container has a data descriptor; its local header starts at the second signature.
    private static (byte[] Zip, int Header) WithDescriptor(byte[]? localExtra = null)
    {
        byte[] zip = Zip([s_type, s_signed with { Descriptor = true, LocalExtra = localExtra }]);
        return (zip, 4 + zip.AsSpan(4).IndexOf("PK\u0003\u0004"u8));
    }

    [Fact]
    public void ADataDescriptorBitThatOnlyTheDirectoryHasIsRefused()
    {
        (byte[] zip, int header) = WithDescriptor();
        zip[header + 6] = 0;
        Assert.Equal(AsicIssue.NotAZipFile, Read(zip)!.Issue);
    }

    [Theory]
    [InlineData(14)]
    [InlineData(18)]
    [InlineData(22)]
    public void ALocalHeaderBehindADataDescriptorBitHoldsZerosOrTheRightValues(int field)
    {
        (byte[] zip, int header) = WithDescriptor();
        int directory = zip.AsSpan().LastIndexOf("PK\u0001\u0002"u8);
        zip.AsSpan(directory + field + 2, 4).CopyTo(zip.AsSpan(header + field));
        Assert.Null(Read(zip));
        zip[header + field] ^= 1;
        Assert.Equal(AsicIssue.NotAZipFile, Read(zip)!.Issue);
    }

    [Fact]
    public void ALocalHeaderMaySendTheReaderToItsZip64Field()
    {
        byte[] field = new byte[20];
        field[0] = 1;
        field[2] = 16;
        (byte[] zip, int header) = WithDescriptor(field);
        zip.AsSpan(header + 18, 8).Fill(0xFF);
        Assert.Null(Read(zip));
        zip[header + 30 + s_signed.Name.Length + 4] = 1;
        Assert.Equal(AsicIssue.NotAZipFile, Read(zip)!.Issue);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(8)]
    [InlineData(12)]
    public void ADataDescriptorThatDiffersFromTheDirectoryIsRefused(int field)
    {
        (byte[] zip, int header) = WithDescriptor();
        int descriptor = header + zip.AsSpan(header).IndexOf("PK\u0007\u0008"u8);
        zip[descriptor + field] ^= 1;
        Assert.Equal(AsicIssue.NotAZipFile, Read(zip)!.Issue);
    }

    [Theory]
    [InlineData("front")]
    [InlineData("between")]
    [InlineData("after")]
    public void BytesOutsideTheStructureAreRefused(string where)
    {
        byte[] junk = "junk"u8.ToArray();
        byte[] zip = Zip([s_type, s_signed], front: where == "front" ? junk : null, between: where == "between" ? junk : null, after: where == "after" ? junk : null);
        Assert.NotNull(Read(zip));
    }

    [Fact]
    public void OnlyTheZeroPaddingOfALastBlockMayFollowTheComment()
    {
        byte[] zip = Zip([s_type, s_signed]);
        byte[] padded = new byte[10240];
        zip.CopyTo(padded, 0);
        Assert.Null(Read(padded));
        padded[^1] = 1;
        Assert.NotNull(Read(padded));
        Assert.NotNull(Read([.. zip, 0, 0, 0, 0]));
    }

    [Fact]
    public void AFileThatIsAlsoATarArchiveIsRefused()
    {
        // With a data descriptor the local header holds no checksum, so the first 512 octets do not depend on the field written into the data.
        const int Field = 148 - 35;
        string data = new(' ', 600);
        byte[] zip = Zip([new Item("a.txt"u8.ToArray(), data, Descriptor: true)]);
        Assert.Null(Read(zip));
        int sum = zip.Take(512).Sum(static b => b);
        data = data.Remove(Field, 7).Insert(Field, Convert.ToString(sum, 8).PadLeft(6, '0') + "\0");
        Assert.Equal(AsicIssue.NotAZipFile, Read(Zip([new Item("a.txt"u8.ToArray(), data, Descriptor: true)]))!.Issue);
    }

    [Theory]
    [InlineData("CD001")]
    [InlineData("BEA01")]
    public void AFileThatIsAlsoADiscImageIsRefused(string marker)
    {
        string data = new string(' ', 32769 - 35) + marker + new string(' ', 100);
        Assert.Equal(AsicIssue.NotAZipFile, Read(Zip([File("a.txt", data)]))!.Issue);
    }

    [Theory]
    [InlineData(6)]
    [InlineData(8)]
    public void FlagsAndMethodAreTheSameInBothHeaders(int field)
    {
        byte[] zip = Zip([s_signed]);
        zip[field + 1] ^= 8;
        Assert.NotNull(Read(zip));
    }

    [Theory]
    [InlineData(0x6c78, false)]
    [InlineData(0x6c78, true)]
    [InlineData(0x756e, true)]
    [InlineData(0x000d, false)]
    public void AnExtraFieldThatCanMakeALinkIsRefused(int id, bool local)
    {
        byte[] field = [(byte)id, (byte)(id >> 8), 0, 0];
        Item item = s_signed with { Extra = local ? null : field, LocalExtra = local ? field : null };
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([s_type, item]))!.Issue);
    }

    [Fact]
    public void OutsideAsciiBothHeadersGiveTheSameSecondName()
    {
        byte[] raw = [0x82, (byte)'.', (byte)'t'];
        Item item = new(raw, "x", Extra: UnicodePath(raw, "é.t"), LocalExtra: UnicodePath(raw, "è.t"));
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([s_type, item]))!.Issue);
    }

    [Theory]
    [InlineData("A.TXT")]
    [InlineData("a.txt/")]
    [InlineData("A.txt/x/")]
    public void ANameThatWouldOverwriteAFileIsRefused(string name)
    {
        Item other = File(name, name.EndsWith('/') ? "" : "other");
        Assert.Equal(AsicIssue.DuplicateEntry, Read(Zip([s_type, other, s_signed]))!.Issue);
        Assert.Throws<ArgumentException>(() => new AsicContainer([new AsicEntry("a.txt", "a"u8.ToArray()), new AsicEntry(name, "b"u8.ToArray())]));
    }

    [Fact]
    public void ADeflatedEntryUsesAllItsPackedBytes()
    {
        // A final stored block of RFC 1951: header 01, length, its complement, the octets.
        byte[] deflated = [1, 1, 0, 0xFE, 0xFF, (byte)'x'];
        Assert.Null(Read(Zip([File("a.txt", "x") with { Deflated = deflated }])));
        Assert.NotNull(Read(Zip([File("a.txt", "x") with { Deflated = [.. deflated, 0] }])));
    }

    [Fact]
    public void AVolumeLabelIsRefused() =>
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([s_type, s_signed with { Attributes = 0x08 }]))!.Issue);

    [Theory]
    [InlineData("sub//a.txt/")]
    [InlineData("sub//a.txt")]
    [InlineData("sub/a.txt//")]
    [InlineData("./a.txt")]
    [InlineData("sub/./a.txt")]
    public void ANameWithAnEmptyPartOrADotIsRefused(string name)
    {
        Item other = File(name, name.EndsWith('/') ? "" : "other");
        Assert.Equal(AsicIssue.UnsafeEntryName, Read(Zip([s_type, File("sub/a.txt"), other]))!.Issue);
    }

    [Theory]
    [InlineData("A.TXT")]
    [InlineData("a.txt/")]
    [InlineData("a.txt/b")]
    public void WithRefusesANameThatWouldOverwriteAFile(string name)
    {
        var container = new AsicContainer([new AsicEntry("a.txt", "a"u8.ToArray())]);
        Assert.Throws<ArgumentException>(() => container.With(new AsicEntry(name, "b"u8.ToArray())));
        Assert.Single(container.With(new AsicEntry("a.txt", "c"u8.ToArray())).Entries);
    }

    [Theory]
    [InlineData("a.txt.")]
    [InlineData("a.txt ")]
    [InlineData("A.TXT. .")]
    [InlineData("a.txt./b")]
    public void ANameThatDiffersFromAFileOnlyInTrailingDotsAndSpacesIsRefused(string name)
    {
        Assert.Equal(AsicIssue.DuplicateEntry, Read(Zip([s_type, s_signed, File(name)]))!.Issue);
        Assert.Throws<ArgumentException>(() => new AsicContainer([new AsicEntry("a.txt", "a"u8.ToArray()), new AsicEntry(name, "b"u8.ToArray())]));
    }

    [Fact]
    public void ALoneNameEndingInADotOrASpaceIsRead() =>
        Assert.Null(Read(Zip([s_type, File("a.txt."), File("b "), File("dir./c"), File("..."), File(" ")])));

    [Fact]
    public void TheCommentAndThePaddingTogetherAreNoLongerThanTheLongestComment()
    {
        static byte[] Padded(int comment)
        {
            byte[] zip = Zip([s_type, s_signed], comment: Encoding.ASCII.GetBytes(new string('c', comment)));
            Array.Resize(ref zip, (zip.Length + 10239) / 10240 * 10240);
            return zip;
        }

        Assert.Null(Read(Padded(60000)));
        Assert.Equal(AsicIssue.NotAZipFile, Read(Padded(65000))!.Issue);
    }

    [Fact]
    public void TheMessageNamesTheReason() => Assert.Contains("version number", Read(Zip([s_type, File("a.txt;1")]))!.Message);

    [Theory]
    [InlineData("a.txt;1", false)]
    [InlineData("d;12/b.txt", false)]
    [InlineData("a;b.txt", true)]
    [InlineData("a.txt;", false)]
    public void ANameWithAVersionNumberIsRefused(string name, bool read) => Assert.Equal(read, Read(Zip([s_type, File(name)])) is null);

    [Fact]
    public void AStoredEntryNeedsASignedDataDescriptorThatItsContentDoesNotImitate()
    {
        Assert.NotNull(Read(Zip([s_type, File("b.txt", "PK\u0007\u0008") with { Descriptor = true }])));
        byte[] zip = Zip([s_signed with { Descriptor = true }]);
        int at = zip.AsSpan().IndexOf("PK\u0007\u0008"u8);
        byte[] unsigned = [.. zip[..at], .. zip[(at + 4)..]];
        int end = unsigned.AsSpan().LastIndexOf("PK\u0005\u0006"u8);
        BinaryPrimitives.WriteUInt32LittleEndian(unsigned.AsSpan(end + 16), (uint)at + 12);
        Assert.NotNull(Read(unsigned));
    }

    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public void MoreThanOneDiskIsRefused(int field)
    {
        byte[] zip = Zip([s_signed]);
        zip[zip.AsSpan().LastIndexOf("PK\u0005\u0006"u8) + field] = 1;
        Assert.NotNull(Read(zip));
    }

    [Theory]
    [InlineData("front")]
    [InlineData("between")]
    [InlineData("comment")]
    [InlineData("after")]
    public void ARecordThatOnlySomeReadersWouldSeeIsRefused(string where)
    {
        // A whole archive of one other file: its local header, central directory and end record.
        byte[] other = Zip([File("a.txt", "other")]);
        byte[] zip = Zip([s_type, s_signed], front: where == "front" ? other[..40] : null, between: where == "between" ? other[..40] : null,
            comment: where == "comment" ? other : null, after: where == "after" ? other[..40] : null);
        Assert.NotNull(Read(zip));
        Assert.Null(Read(Zip([s_type, s_signed])));
    }

    // APPNOTE 4.3.14, 4.3.15: the zip64 end record and its locator, put in front of the plain end record of a ZIP without a comment.
    private static byte[] Zip64(byte[] plain)
    {
        int end = plain.Length - 22;
        ulong count = BinaryPrimitives.ReadUInt16LittleEndian(plain.AsSpan(end + 10));
        var zip = new MemoryStream();
        var w = new BinaryWriter(zip);
        w.Write(plain.AsSpan(0, end));
        w.Write(0x06064b50u); w.Write(44UL); w.Write((ushort)45); w.Write((ushort)45); w.Write(0UL);
        w.Write(count); w.Write(count);
        w.Write((ulong)BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(end + 12)));
        w.Write((ulong)BinaryPrimitives.ReadUInt32LittleEndian(plain.AsSpan(end + 16)));
        w.Write(0x07064b50u); w.Write(0u); w.Write((ulong)end); w.Write(1u);
        w.Write(plain.AsSpan(end));
        return zip.ToArray();
    }

    private static byte[] Changed(byte[] zip, int fromEnd, byte value)
    {
        byte[] changed = (byte[])zip.Clone();
        changed[^fromEnd] = value;
        return changed;
    }

    [Fact]
    public void TheEndRecordsHaveToAgree()
    {
        byte[] plain = Zip([s_type, s_signed]);
        byte[] zip64 = Zip64(plain);
        Assert.Null(Read(zip64));
        byte[] allOnes = (byte[])zip64.Clone();
        allOnes.AsSpan(allOnes.Length - 14, 12).Fill(0xFF);
        Assert.Null(Read(allOnes));

        // Count on this disk, total count, directory size, directory offset of the plain end record.
        foreach (int field in new[] { 14, 12, 10, 6 })
        {
            Assert.NotNull(Read(Changed(zip64, field, 1)));
            Assert.NotNull(Read(Changed(plain, field, 1)));
        }

        // The locator's offset of the zip64 record, and that record's directory offset: each ends 22 + 20 octets before the end.
        Assert.NotNull(Read(Changed(zip64, 22 + 12, 1)));
        Assert.NotNull(Read(Changed(zip64, 22 + 20 + 8, 1)));
    }

    [Theory]
    [InlineData("dir/", "")]
    [InlineData("empty.txt", "")]
    public void EveryListedEntryHasALocalHeader(string name, string data)
    {
        byte[] zip = Zip([File(name, data), s_signed]);
        Assert.Null(Read(zip));
        zip[0] = (byte)'X';
        Assert.Equal(AsicIssue.NotAZipFile, Read(zip)!.Issue);
    }

    [Fact]
    public void AStoredMetadataEntryWithADataDescriptorInsideItsDataIsRefused()
    {
        Item metadata = File("META-INF/notes.xml", "<a/>") with { Descriptor = true };
        Assert.Null(Read(Zip([s_type, s_signed, metadata])));
        Assert.Equal(AsicIssue.NotAZipFile, Read(Zip([s_type, s_signed, metadata with { Data = "<a/>PK\u0007\u0008" }]))!.Issue);
    }

    [Fact]
    public void TheDataDescriptorBitOfTheLocalHeaderCountsToo()
    {
        // Bit 3 of the general purpose flags, at offset 6 of the first local header; the central directory does not have it.
        byte[] zip = Zip([File("META-INF/notes.xml", "<a/>PK\u0007\u0008"), s_type, s_signed]);
        Assert.Null(Read(zip));
        zip[6] = 8;
        Assert.Equal(AsicIssue.NotAZipFile, Read(zip)!.Issue);
    }

    [Theory]
    [InlineData("dss-E-LT.asice")]
    [InlineData("dss-E-T.asice")]
    [InlineData("dss-S-B.asics")]
    [InlineData("dss-S-LTA.asics")]
    public void ContainersOfAnotherProducerAreRead(string name) =>
        Assert.Null(Read(System.IO.File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "testdata", "asic", "dss", name))));
}
