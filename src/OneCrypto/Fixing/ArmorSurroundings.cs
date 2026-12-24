using System.Linq;
using System.Text;

namespace RecursiveAI.OneCrypto.Fixing;

// A file a fix writes again is the original with one block replaced: what stands before and after the block is copied byte for byte. RFC 9580 §6.2 and RFC 7468 §2
// both define a block by its BEGIN and END lines and leave the rest of a file to whoever wrote it.
internal readonly record struct BlockLayout(long Start, long End, IReadOnlyList<string> OtherBlocks)
{
    private const int LinePrefix = 128;

    /// <summary>
    /// Finds the first block whose BEGIN line starts with <paramref name="begin"/>: <see cref="Start"/> is the offset of that line, <see cref="End"/> the offset after its
    /// END line. <see cref="OtherBlocks"/> holds the labels of every BEGIN line outside it. Null when there is no whole block.
    /// </summary>
    public static BlockLayout? Find(Stream input, string begin, bool indented = false)
    {
        var buffer = new byte[64 * 1024];
        var line = new byte[LinePrefix];
        var others = new List<string>();
        long offset = 0, lineStart = 0, start = -1, end = -1;
        int length = 0, read;

        void Line(long next)
        {
            string text = Encoding.ASCII.GetString(line, 0, length).TrimEnd(' ', '\t', '\r');
            string trimmed = text.TrimStart(' ', '\t');
            if (start < 0 && (indented ? trimmed : text).StartsWith(begin, StringComparison.Ordinal))
            {
                start = lineStart;
            }
            else if (start >= 0 && end < 0)
            {
                if (trimmed.StartsWith("-----END ", StringComparison.Ordinal))
                {
                    end = next;
                }
            }
            else if ((indented ? trimmed : text).StartsWith("-----BEGIN ", StringComparison.Ordinal))
            {
                others.Add((indented ? trimmed : text)[11..].TrimEnd('-'));
            }

            length = 0;
            lineStart = next;
        }

        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            for (int i = 0; i < read; i++)
            {
                offset++;
                if (buffer[i] == (byte)'\n')
                {
                    Line(offset);
                }
                else if (length < line.Length)
                {
                    line[length++] = buffer[i];
                }
            }
        }

        if (length > 0)
        {
            Line(offset);
        }

        return start >= 0 && end >= 0 ? new BlockLayout(start, end, others) : null;
    }

    public static BlockLayout? Find(byte[] data, string begin, bool indented = false) => Find(new MemoryStream(data, false), begin, indented);

    /// <summary>Refuses when another block stands beside this one that <paramref name="refused"/> names.</summary>
    public BlockLayout Require(string path, Func<string, bool> refused)
    {
        string? other = OtherBlocks.FirstOrDefault(refused);
        return other is null
            ? this
            : throw new FixException(FixFailure.UnsupportedInput, $"'{path}' also holds a {other} block, which this fix would have to carry over unchanged or drop. Nothing is written: put the part to fix in a file of its own.");
    }

    /// <summary><paramref name="original"/> with this block replaced by <paramref name="block"/>.</summary>
    public byte[] Replace(byte[] original, ReadOnlySpan<byte> block) => [.. original.AsSpan(0, (int)Start), .. block, .. original.AsSpan((int)End)];
}
