using System.Buffers.Text;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// How many more bytes a Linux process can take before the kernel ends it: the smallest room left in the control group it
/// runs in, in any group above that one, and in the machine's memory. File pages and reclaimable kernel memory do not count
/// as used, because the kernel gives them back first. The files are read into a buffer on the stack: this runs when memory is
/// short, so it must not add much to the heap.
/// </summary>
internal static class MemoryHeadroom
{
    // Far more than any of the files read here holds.
    private const int BufferLength = 8192;

    /// <summary>The room left, in bytes; <see cref="long.MaxValue"/> where it cannot be told.</summary>
    /// <param name="proc">The proc file system, <c>/proc</c>.</param>
    /// <param name="cgroups">Where control groups are mounted, <c>/sys/fs/cgroup</c>.</param>
    public static long Read(string proc, string cgroups)
    {
        long room = long.MaxValue;
        Span<byte> buffer = stackalloc byte[BufferLength]; // fixed 8 KiB buffer; reads stop at its end

        // /proc/meminfo "MemTotal: n kB"; /proc/self/statm: the second field is the resident pages.
        long total = Field(Read(Path.Combine(proc, "meminfo"), buffer), "MemTotal:"u8);
        ReadOnlySpan<byte> statm = Read(Path.Combine(proc, "self/statm"), buffer);
        int space = statm.IndexOf((byte)' ');
        if (total > 0 && space >= 0 && Utf8Parser.TryParse(statm[(space + 1)..], out long pages, out _))
        {
            room = (total * 1024) - (pages * Environment.SystemPageSize);
        }

        // One line per hierarchy, "id:controllers:path"; version 2 has no controller list.
        foreach (string line in Encoding.UTF8.GetString(Read(Path.Combine(proc, "self/cgroup"), buffer)).Split('\n'))
        {
            string[] parts = line.Split(':', 3);
            if (parts.Length != 3)
            {
                continue;
            }

            if (parts[1].Length == 0)
            {
                room = Math.Min(room, Walk(cgroups, parts[2], "memory.max", "memory.current", version2: true));
            }
            else if (parts[1].Split(',').Contains("memory"))
            {
                room = Math.Min(room, Walk(Path.Combine(cgroups, "memory"), parts[2], "memory.limit_in_bytes", "memory.usage_in_bytes", version2: false));
            }
        }

        return room;
    }

    private static long Walk(string mount, string path, string limitFile, string usageFile, bool version2)
    {
        long room = long.MaxValue;
        Span<byte> buffer = stackalloc byte[BufferLength]; // fixed 8 KiB buffer, reused for every file of every level
        string relative = path.Trim('/');
        while (true)
        {
            string group = Path.Combine(mount, relative);

            // A group without a limit says "max", which is not a number.
            if (Number(Read(Path.Combine(group, limitFile), buffer)) is long limit
                && Number(Read(Path.Combine(group, usageFile), buffer)) is long used)
            {
                ReadOnlySpan<byte> stat = Read(Path.Combine(group, "memory.stat"), buffer);
                used -= version2
                    ? Field(stat, "active_file"u8) + Field(stat, "inactive_file"u8) + Field(stat, "slab_reclaimable"u8)
                    : Field(stat, "total_active_file"u8) + Field(stat, "total_inactive_file"u8);
                room = Math.Min(room, limit - Math.Max(used, 0));
            }

            if (relative.Length == 0)
            {
                return room;
            }

            relative = relative[..Math.Max(relative.LastIndexOf('/'), 0)];
        }
    }

    // The number after a name at the start of a line, or 0.
    private static long Field(ReadOnlySpan<byte> text, ReadOnlySpan<byte> name)
    {
        while (!text.IsEmpty)
        {
            int end = text.IndexOf((byte)'\n');
            ReadOnlySpan<byte> line = end < 0 ? text : text[..end];
            text = end < 0 ? default : text[(end + 1)..];
            if (line.Length > name.Length && line[name.Length] == (byte)' ' && line.StartsWith(name))
            {
                return Number(line[name.Length..]) ?? 0;
            }
        }

        return 0;
    }

    private static long? Number(ReadOnlySpan<byte> text)
    {
        text = text.Trim(" kB\n"u8);
        return Utf8Parser.TryParse(text, out long value, out int used) && used == text.Length && value >= 0 ? value : null;
    }

    // The file's content, or nothing if it cannot be read.
    private static ReadOnlySpan<byte> Read(string path, Span<byte> buffer)
    {
        if (!File.Exists(path))
        {
            return default;
        }

        try
        {
            using SafeFileHandle file = File.OpenHandle(path);
            int length = 0;
            int read;
            while (length < buffer.Length && (read = RandomAccess.Read(file, buffer[length..], length)) > 0)
            {
                length += read;
            }

            return buffer[..length];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return default;
        }
    }
}
