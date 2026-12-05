using System.Security.Cryptography;
using System.Text;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>One recipient stanza of an age header (C2SP age, "Recipient stanza"): a type, arguments and a binary body.</summary>
public sealed class AgeStanza
{
    /// <summary>Creates a stanza. The first argument is the stanza type; arguments are visible ASCII without spaces.</summary>
    public AgeStanza(IReadOnlyList<string> arguments, ReadOnlyMemory<byte> body)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        if (arguments.Count == 0)
        {
            throw new ArgumentException("A stanza has at least one argument.", nameof(arguments));
        }

        foreach (string a in arguments)
        {
            if (a.Length == 0 || a.Any(c => c is < '!' or > '~'))
            {
                throw new ArgumentException("A stanza argument is one or more visible ASCII characters.", nameof(arguments));
            }
        }

        Arguments = arguments;
        Body = body;
    }

    /// <summary>The stanza type, the first argument.</summary>
    public string Type => Arguments[0];

    /// <summary>All arguments, the type first.</summary>
    public IReadOnlyList<string> Arguments { get; }

    /// <summary>The decoded body.</summary>
    public ReadOnlyMemory<byte> Body { get; }

    internal void Write(StringBuilder sb)
    {
        sb.Append("-> ").Append(string.Join(' ', Arguments)).Append('\n');
        string b64 = AgeBase64.Encode(Body.Span);
        for (int i = 0; i < b64.Length; i += 64)
        {
            sb.Append(b64, i, Math.Min(64, b64.Length - i)).Append('\n');
        }

        // The body ends with a line shorter than 64 columns, which may be empty.
        if (b64.Length % 64 == 0)
        {
            sb.Append('\n');
        }
    }
}

/// <summary>A parsed age header: the stanzas and the exact bytes the header MAC covers.</summary>
public sealed class AgeHeader
{
    internal const string VersionLine = "age-encryption.org/v1";

    internal AgeHeader(IReadOnlyList<AgeStanza> stanzas, byte[] macInput, byte[] mac)
    {
        Stanzas = stanzas;
        MacInput = macInput;
        Mac = mac;
    }

    /// <summary>The recipient stanzas in file order.</summary>
    public IReadOnlyList<AgeStanza> Stanzas { get; }

    /// <summary>The header text up to and including <c>---</c>, as received.</summary>
    internal byte[] MacInput { get; }

    /// <summary>The 32-byte MAC found in the header.</summary>
    internal byte[] Mac { get; }

    /// <summary>The header MAC key: HKDF-SHA-256(ikm = file key, salt = empty, info = "header") (C2SP age, "Header MAC").</summary>
    internal static byte[] MacKey(ReadOnlySpan<byte> fileKey) => AgeKdf.Derive(fileKey, [], "header"u8);

    internal bool MacMatches(ReadOnlySpan<byte> fileKey)
    {
        byte[] key = MacKey(fileKey);
        try
        {
            byte[] expected = HMACSHA256.HashData(key, MacInput);
            return CryptographicOperations.FixedTimeEquals(expected, Mac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Writes the header for a file key (stanzas, then the MAC line).</summary>
    internal static byte[] Write(IReadOnlyList<AgeStanza> stanzas, ReadOnlySpan<byte> fileKey)
    {
        var sb = new StringBuilder();
        sb.Append(VersionLine).Append('\n');
        foreach (AgeStanza s in stanzas)
        {
            s.Write(sb);
        }

        sb.Append("---");
        byte[] macInput = Encoding.ASCII.GetBytes(sb.ToString());
        byte[] key = MacKey(fileKey);
        byte[] mac = HMACSHA256.HashData(key, macInput);
        CryptographicOperations.ZeroMemory(key);
        string tail = " " + AgeBase64.Encode(mac) + "\n";
        byte[] result = new byte[macInput.Length + tail.Length];
        macInput.CopyTo(result, 0);
        Encoding.ASCII.GetBytes(tail, result.AsSpan(macInput.Length));
        return result;
    }

    /// <summary>Limits applied while reading a header.</summary>
    internal const int MaxHeaderBytes = 1 << 20;

    internal const int MaxStanzas = 1024;

    /// <summary>
    /// Parses a header from a line source. Lines end with a line feed only, a stanza body is canonical base64 in full 64-column
    /// lines followed by a shorter, possibly empty, line, and the MAC line is <c>--- </c> plus 43 base64 characters.
    /// </summary>
    internal static AgeHeader Read(AgeInput input)
    {
        var raw = new MemoryStream();
        string NextLine()
        {
            byte[]? line = input.ReadLine(MaxHeaderBytes - (int)raw.Length);
            if (line is null)
            {
                throw new AgeException(AgeError.HeaderMalformed, "the header ends before the MAC line");
            }

            raw.Write(line);
            raw.WriteByte((byte)'\n');
            return Encoding.Latin1.GetString(line);
        }

        string first = NextLine();
        if (!first.StartsWith("age-encryption.org/", StringComparison.Ordinal))
        {
            throw new AgeException(AgeError.HeaderMalformed, "not an age file: the version line is missing");
        }

        if (first != VersionLine)
        {
            throw new AgeException(AgeError.UnsupportedVersion, "only age version v1 is supported");
        }

        var stanzas = new List<AgeStanza>();
        string line2 = NextLine();
        while (true)
        {
            if (line2.StartsWith("---", StringComparison.Ordinal))
            {
                break;
            }

            if (!line2.StartsWith("-> ", StringComparison.Ordinal))
            {
                throw new AgeException(AgeError.HeaderMalformed, "expected a recipient stanza or the MAC line");
            }

            if (stanzas.Count >= MaxStanzas)
            {
                throw new AgeException(AgeError.LimitExceeded, "the header has too many recipient stanzas");
            }

            string[] args = line2[3..].Split(' ');
            foreach (string a in args)
            {
                if (a.Length == 0 || a.Any(c => c is < '!' or > '~'))
                {
                    throw new AgeException(AgeError.HeaderMalformed, "a stanza argument is empty or has invalid characters");
                }
            }

            var body = new StringBuilder();
            while (true)
            {
                string l = NextLine();
                if (l.Length > 64)
                {
                    throw new AgeException(AgeError.HeaderMalformed, "a stanza body line is longer than 64 columns");
                }

                body.Append(l);
                if (l.Length < 64)
                {
                    break;
                }
            }

            if (!AgeBase64.TryDecode(body.ToString(), out byte[] bytes))
            {
                throw new AgeException(AgeError.HeaderMalformed, "a stanza body is not canonical base64");
            }

            stanzas.Add(new AgeStanza(args, bytes));
            line2 = NextLine();
        }

        if (stanzas.Count == 0)
        {
            throw new AgeException(AgeError.HeaderMalformed, "the header has no recipient stanza");
        }

        // line2 is the MAC line; the MAC covers everything through the "---" mark.
        if (line2.Length != 4 + 43 || line2[3] != ' ' || !AgeBase64.TryDecode(line2.AsSpan(4), out byte[] mac) || mac.Length != 32)
        {
            throw new AgeException(AgeError.HeaderMalformed, "the MAC line is malformed");
        }

        byte[] all = raw.ToArray();
        byte[] macInput = all.AsSpan(0, all.Length - (line2.Length - 3) - 1).ToArray();
        return new AgeHeader(stanzas, macInput, mac);
    }
}

/// <summary>A buffered reader that hands out header lines and then the payload bytes, so a header never over-consumes.</summary>
internal sealed class AgeInput
{
    private readonly Stream _stream;
    private readonly byte[] _buffer = new byte[AgePayload.ChunkSize + AgePayload.TagSize + 64];
    private int _start;
    private int _end;

    /// <summary>The next byte without consuming it, or -1 at the end of the input.</summary>
    public int Peek() => Fill() ? _buffer[_start] : -1;

    public AgeInput(Stream stream) => _stream = stream;

    private bool Fill()
    {
        if (_start < _end)
        {
            return true;
        }

        _start = 0;
        _end = _stream.Read(_buffer, 0, _buffer.Length);
        return _end > 0;
    }

    /// <summary>Reads up to the next line feed, without it. Null at end of input before any byte. Bytes beyond <paramref name="max"/> fail.</summary>
    public byte[]? ReadLine(int max, AgeError error = AgeError.HeaderMalformed, bool eofEndsLine = false)
    {
        var line = new List<byte>();
        while (true)
        {
            if (!Fill())
            {
                return line.Count == 0 ? null : eofEndsLine ? [.. line] : throw new AgeException(error, "the input ends in the middle of a line");
            }

            byte b = _buffer[_start++];
            if (b == (byte)'\n')
            {
                return [.. line];
            }

            if (line.Count >= max)
            {
                throw new AgeException(AgeError.LimitExceeded, "a line is too long");
            }

            line.Add(b);
        }
    }

    public int Read(Span<byte> destination)
    {
        if (!Fill())
        {
            return 0;
        }

        int n = Math.Min(destination.Length, _end - _start);
        _buffer.AsSpan(_start, n).CopyTo(destination);
        _start += n;
        return n;
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (_start >= _end)
        {
            _start = 0;
            _end = await _stream.ReadAsync(_buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (_end == 0)
            {
                return 0;
            }
        }

        int n = Math.Min(destination.Length, _end - _start);
        _buffer.AsSpan(_start, n).CopyTo(destination.Span);
        _start += n;
        return n;
    }

    /// <summary>Reads exactly the requested bytes unless the input ends; returns the count.</summary>
    public int ReadFull(Span<byte> destination)
    {
        int total = 0;
        while (total < destination.Length)
        {
            int n = Read(destination[total..]);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }

    public async ValueTask<int> ReadFullAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < destination.Length)
        {
            int n = await ReadAsync(destination[total..], cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}
