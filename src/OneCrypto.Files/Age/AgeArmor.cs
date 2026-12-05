using System.Text;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>Strict ASCII armor for age files (C2SP age, "ASCII armor"): RFC 7468 §3 with the label AGE ENCRYPTED FILE and canonical base64.</summary>
internal static class AgeArmor
{
    public const string BeginLine = "-----BEGIN AGE ENCRYPTED FILE-----";
    public const string EndLine = "-----END AGE ENCRYPTED FILE-----";
}

/// <summary>Writes everything given to it as armor: 64-column base64 lines between the begin and end lines.</summary>
internal sealed class AgeArmorWriter : Stream
{
    private readonly Stream _destination;
    private readonly bool _leaveOpen;
    private readonly byte[] _pending = new byte[48];
    private int _count;
    private bool _started;
    private bool _finished;

    public AgeArmorWriter(Stream destination, bool leaveOpen)
    {
        _destination = destination;
        _leaveOpen = leaveOpen;
    }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    private void WriteText(string text) => _destination.Write(Encoding.ASCII.GetBytes(text));

    private void EmitLine()
    {
        if (!_started)
        {
            WriteText(AgeArmor.BeginLine + "\n");
            _started = true;
        }

        WriteText(Convert.ToBase64String(_pending.AsSpan(0, _count)) + "\n");
        _count = 0;
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        foreach (byte b in buffer)
        {
            _pending[_count++] = b;
            if (_count == 48)
            {
                EmitLine();
            }
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Flush() => _destination.Flush();

    public void Finish()
    {
        if (_finished)
        {
            return;
        }

        _finished = true;
        if (_count > 0 || !_started)
        {
            EmitLine();
        }

        WriteText(AgeArmor.EndLine + "\n");
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Finish();
            if (!_leaveOpen)
            {
                _destination.Dispose();
            }
        }

        base.Dispose(disposing);
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>
/// Reads armor and yields the decoded bytes. It rejects whitespace inside the block, short lines other than the last, non-canonical
/// base64, other labels, headers and checksums, and any data after the end line except whitespace.
/// </summary>
internal sealed class AgeArmorReader : Stream
{
    private readonly AgeInput _input;
    private byte[] _decoded = [];
    private int _pos;
    private byte[]? _pendingLine;
    private bool _started;
    private bool _ended;

    public AgeArmorReader(AgeInput input) => _input = input;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    private static AgeException Bad(string why) => new(AgeError.ArmorMalformed, why);

    private string? NextLine(bool eofOk)
    {
        byte[]? l = _input.ReadLine(1024, AgeError.ArmorMalformed, eofOk);
        if (l is null)
        {
            return null;
        }

        int n = l.Length;
        if (n > 0 && l[n - 1] == (byte)'\r')
        {
            n--; // CRLF line endings are accepted (C2SP age, "ASCII armor")
        }

        return Encoding.Latin1.GetString(l, 0, n);
    }

    private static bool IsSpace(int b) => b is ' ' or '\t' or '\r' or '\n';

    private void Begin()
    {
        _started = true;
        while (IsSpace(_input.Peek()))
        {
            _input.Read(new byte[1]);
        }

        string? begin = NextLine(false);
        if (begin != AgeArmor.BeginLine)
        {
            throw Bad("the armor begin line is missing or wrong");
        }

        _pendingLine = Encoding.Latin1.GetBytes(NextLine(false) ?? throw Bad("the armor has no body"));
    }

    /// <summary>Only whitespace may follow the end line.</summary>
    private void CheckTrailing()
    {
        while (true)
        {
            int b = _input.Peek();
            if (b < 0)
            {
                return;
            }

            if (!IsSpace(b))
            {
                throw Bad("data follows the armor end line");
            }

            _input.Read(new byte[1]);
        }
    }

    private bool Fill()
    {
        if (!_started)
        {
            Begin();
        }

        if (_ended)
        {
            return false;
        }

        string line = Encoding.Latin1.GetString(_pendingLine!);
        if (line == AgeArmor.EndLine)
        {
            // A block with no data decodes to nothing; the reader of the header then reports the missing header.
            _ended = true;
            _decoded = [];
            CheckTrailing();
            return false;
        }

        string? next = NextLine(true) ?? throw Bad("the armor has no end line");
        bool last = next == AgeArmor.EndLine;
        if (line.Length == 0 || line.Length > 64 || (!last && line.Length != 64))
        {
            throw Bad("an armor line has the wrong length");
        }

        if (line.Any(c => !(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=')))
        {
            throw Bad("an armor line has characters outside base64");
        }

        if (line.Length % 4 != 0)
        {
            throw Bad("an armor line is not padded to a multiple of 4");
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(line);
        }
        catch (FormatException)
        {
            throw Bad("an armor line is not valid base64");
        }

        if (Convert.ToBase64String(bytes) != line)
        {
            throw Bad("the armor base64 is not canonical");
        }

        if (!last && line.EndsWith('='))
        {
            throw Bad("padding appears before the last line");
        }

        _decoded = bytes;
        _pos = 0;
        if (last)
        {
            _ended = true;
            CheckTrailing();
        }
        else
        {
            _pendingLine = Encoding.Latin1.GetBytes(next);
        }

        return true;
    }

    public override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (_pos >= _decoded.Length)
        {
            _decoded = [];
            _pos = 0;
            if (!Fill())
            {
                return 0;
            }
        }

        int n = Math.Min(buffer.Length, _decoded.Length - _pos);
        _decoded.AsSpan(_pos, n).CopyTo(buffer);
        _pos += n;
        return n;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
