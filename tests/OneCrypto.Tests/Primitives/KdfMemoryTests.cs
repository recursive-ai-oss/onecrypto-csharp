using System.Globalization;
using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Tests.Primitives;

public class KdfMemoryTests
{
    private static readonly byte[] Password = "correct horse battery staple"u8.ToArray();
    private static readonly byte[] Salt = new byte[16];

    // The working memory (8 MiB here) is not on the collected heap, where it would pile up between collections. One lane, so
    // that every allocation is on this thread; the smallest of several figures, because the counter is noisy under collections.
    [Theory]
    [InlineData("argon2id")]
    [InlineData("scrypt")]
    public void DerivationsOneAfterAnotherLeaveNoWorkingMemoryOnTheHeap(string kdf)
    {
        byte[] key = new byte[32];
        Action derive = kdf == "scrypt"
            ? () => Scrypt.DeriveKey(Password, Salt, 1 << 13, 8, 1, key)
            : () => Argon2.DeriveKey(Argon2Type.Argon2id, Password, Salt, 8 * 1024, 1, 1, key);
        derive();
        byte[] first = [.. key];
        long smallest = long.MaxValue;
        for (int i = 0; i < 20; i++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            derive();
            smallest = Math.Min(smallest, GC.GetAllocatedBytesForCurrentThread() - before);
            Assert.Equal(first, key);
        }

        Assert.True(smallest < 1 << 20, $"{smallest} bytes allocated by one derivation");
    }

    [Fact]
    public void KeptWorkingMemoryIsFreedOnceNothingUsesIt()
    {
        Scrypt.DeriveKey(Password, Salt, 1 << 11, 8, 1, 32);
        bool freed = SpinWait.SpinUntil(() => WorkMemory.SpareBytes == 0, TimeSpan.FromSeconds(60));
        Assert.True(freed, $"{WorkMemory.SpareBytes} bytes still kept");
    }

    [Theory]
    [InlineData("0::/a/b\n", "", "memory.max", "memory.current", "active_file", "inactive_file")]
    [InlineData("5:cpu,memory:/a/b\n", "memory", "memory.limit_in_bytes", "memory.usage_in_bytes", "total_active_file", "total_inactive_file")]
    public void RoomIsTheSmallestLeftInTheGroupItsParentsAndTheMachine(
        string groups, string mount, string limit, string used, string active, string inactive)
    {
        DirectoryInfo root = Directory.CreateTempSubdirectory();
        try
        {
            string proc = Path.Combine(root.FullName, "proc"), cgroups = Path.Combine(root.FullName, "cgroup");
            void Put(string path, string text)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, text);
            }

            void Group(string name, string max, long current)
            {
                Put(Path.Combine(cgroups, mount, name, limit), max + "\n");
                Put(Path.Combine(cgroups, mount, name, used), current + "\n");
                Put(Path.Combine(cgroups, mount, name, "memory.stat"), $"anon 1\n{active} 30\n{inactive} 20\n");
            }

            Put(Path.Combine(proc, "meminfo"), "MemTotal:       1000 kB\n");
            Put(Path.Combine(proc, "self/statm"), "9 0 0\n");
            Put(Path.Combine(proc, "self/cgroup"), groups);
            Assert.Equal(1_024_000, MemoryHeadroom.Read(proc, cgroups));
            Group("a/b", "max", 500);
            Group("a", "2000", 550);
            Assert.Equal(1500, MemoryHeadroom.Read(proc, cgroups));
            Group("a/b", "600", 450);
            Assert.Equal(200, MemoryHeadroom.Read(proc, cgroups));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    // The check runs when memory is short and several times for one refusal, so it must not add much to the heap.
    [Fact]
    public void LookingForRoomAllocatesLittle()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        long smallest = long.MaxValue;
        for (int i = 0; i < 20; i++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            Assert.True(MemoryHeadroom.Read("/proc", "/sys/fs/cgroup") > 0);
            smallest = Math.Min(smallest, GC.GetAllocatedBytesForCurrentThread() - before);
        }

        Assert.True(smallest < 32 << 10, $"{smallest} bytes allocated");
    }

    // A freed block must go back to the system: a memory limit counts pages an allocator holds on to. glibc stops doing that for
    // a size once it has seen it freed (mallopt(3), M_MMAP_THRESHOLD), so several rounds are needed. Another thread may map
    // the same addresses again at once, so not every round has to show it.
    [Fact]
    public void AFreedBlockIsNoLongerMapped()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        const int Length = (24 << 20) + (12 << 10); // a size no other test uses, so that no other test takes the kept block
        int unmapped = 0;
        for (int round = 0; round < 6; round++)
        {
            nint address;
            using (var memory = WorkMemory.Allocate(Length))
            {
                Span<byte> block = memory.Slice<byte>(0, Length);
                block.Fill(1);
                address = Unsafe.ByteOffset(ref Unsafe.NullRef<byte>(), ref block[0]);
            }

            if (SpinWait.SpinUntil(() => !IsMapped(address + (Length / 2)), TimeSpan.FromSeconds(4)))
            {
                unmapped++;
            }
        }

        Assert.True(unmapped >= 3, $"unmapped after {unmapped} of 6 rounds");
    }

    // /proc/self/maps: each line starts with "first-end" in hexadecimal.
    private static bool IsMapped(nint address) => File.ReadLines("/proc/self/maps").Any(line =>
    {
        string[] range = line[..line.IndexOf(' ', StringComparison.Ordinal)].Split('-');
        return (ulong)address >= ulong.Parse(range[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            && (ulong)address < ulong.Parse(range[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    });

    [Fact]
    public void MoreThanTheMachineHasIsAnOutOfMemoryException()
    {
        Assert.ThrowsAny<OutOfMemoryException>(() => WorkMemory.Allocate(long.MaxValue / 2));
        using WorkMemory next = WorkMemory.Allocate(4096);
        next.Slice<ulong>(0, 512).Fill(1);
        Assert.Throws<ArgumentOutOfRangeException>(() => next.Slice<ulong>(8, 512));
    }
}
