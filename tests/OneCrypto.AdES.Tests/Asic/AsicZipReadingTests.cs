using System.Buffers.Binary;
using System.Text;
using RecursiveAI.OneCompress.Checksums;
using RecursiveAI.OneCrypto.AdES.Asic;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

/// <summary>A container is read only when other ZIP readers would see the same files in it (PKWARE APPNOTE 4.3, 4.4).</summary>
public class AsicZipReadingTests
{
    private sealed record Item(byte[] Name, string Data = "", uint Attributes = 0, byte[]? Extra = null, byte[]? LocalExtra = null, bool Descriptor = false);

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
            byte[] local = item.LocalExtra ?? [];
            byte[] central = item.Extra ?? [];
            uint offset = (uint)zip.Position;
            w.Write(0x04034b50u);
            w.Write((ushort)20); w.Write(flags); w.Write((ushort)0); w.Write(0x00210000u);
            w.Write(item.Descriptor ? 0u : crc); w.Write(item.Descriptor ? 0u : (uint)data.Length); w.Write(item.Descriptor ? 0u : (uint)data.Length);
            w.Write((ushort)item.Name.Length); w.Write((ushort)local.Length);
            w.Write(item.Name); w.Write(local); w.Write(data);
            if (item.Descriptor)
            {
                w.Write(0x08074b50u); w.Write(crc); w.Write((uint)data.Length); w.Write((uint)data.Length);
            }

            if (i == 0)
            {
                w.Write(between ?? []);
            }

            d.Write(0x02014b50u);
            d.Write((ushort)20); d.Write((ushort)20); d.Write(flags); d.Write((ushort)0); d.Write(0x00210000u);
            d.Write(crc); d.Write((uint)data.Length); d.Write((uint)data.Length);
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
        Assert.Null(Read(Zip([s_type, s_signed with { Descriptor = true }, File("b.txt") with { Descriptor = true }], comment: "made by hand"u8.ToArray(), after: new byte[4])));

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
