namespace RecursiveAI.OneCrypto.Wire.Ssh;

// The value of the source-address critical option (PROTOCOL.certkeys): a comma-separated list of addresses, each with an
// optional prefix length, "in CIDR format". What counts as one was taken from the answers of ssh-keygen: IPv4 in the forms
// of inet_aton (one to four parts, a leading 0 for octal), IPv6 in the forms of inet_pton without a zone, at most 49
// characters an entry, a prefix of digits no longer than the address, and no address bit set after the prefix.
internal static class SshSourceAddress
{
    private const int MaxEntry = 49;

    // The first entry that is not an address or a range, or null when all are.
    public static string? FindInvalid(string list)
    {
        foreach (string entry in list.Split(','))
        {
            if (!IsEntry(entry))
            {
                return entry;
            }
        }

        return null;
    }

    private static bool IsEntry(string entry)
    {
        if (entry.Length > MaxEntry)
        {
            return false;
        }

        int slash = entry.IndexOf('/', StringComparison.Ordinal);
        ReadOnlySpan<char> address = slash < 0 ? entry : entry.AsSpan(0, slash);
        Span<byte> bytes = stackalloc byte[16]; // IPv4 takes the first 4, IPv6 all 16.
        int length;
        if (address.Contains(':'))
        {
            length = TryIPv6(address, bytes) ? 16 : 0;
        }
        else
        {
            length = TryIPv4(address, bytes) ? 4 : 0;
        }

        if (length == 0)
        {
            return false;
        }

        if (slash < 0)
        {
            return true;
        }

        if (!TryNumber(entry.AsSpan(slash + 1), 10, (uint)length * 8, out uint prefix))
        {
            return false;
        }

        for (int bit = (int)prefix; bit < length * 8; bit++)
        {
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryNumber(ReadOnlySpan<char> text, uint radix, uint max, out uint value)
    {
        value = 0;
        ulong n = 0;
        foreach (char c in text)
        {
            uint digit = (uint)(c - '0');
            if (digit >= radix || (n = (n * radix) + digit) > max)
            {
                return false;
            }
        }

        value = (uint)n;
        return text.Length > 0;
    }

    // Every part but the last is one byte; the last fills what is left.
    private static bool TryIPv4(ReadOnlySpan<char> text, Span<byte> bytes)
    {
        string[] parts = text.ToString().Split('.');
        if (parts.Length > 4)
        {
            return false;
        }

        for (int i = 0; i < parts.Length; i++)
        {
            int width = i == parts.Length - 1 ? 4 - i : 1;
            uint radix = parts[i].Length > 1 && parts[i][0] == '0' ? 8u : 10u;
            if (!TryNumber(parts[i], radix, uint.MaxValue >> (8 * (4 - width)), out uint v))
            {
                return false;
            }

            for (int b = 0; b < width; b++)
            {
                bytes[i + b] = (byte)(v >> (8 * (width - 1 - b)));
            }
        }

        return true;
    }

    // RFC 4291 §2.2: groups of one to four hex digits, one "::", and a dotted quad in place of the last two groups.
    private static bool TryIPv6(ReadOnlySpan<char> text, Span<byte> bytes)
    {
        string s = text.ToString();
        int gap = s.IndexOf("::", StringComparison.Ordinal);
        Span<byte> head = stackalloc byte[16]; // TryGroups never writes past the span it is given.
        Span<byte> tail = stackalloc byte[16];
        if (gap < 0)
        {
            return TryGroups(s, true, head, out int all) && all == 16 && head.TryCopyTo(bytes);
        }

        if (!TryGroups(s[..gap], false, head, out int before) || !TryGroups(s[(gap + 2)..], true, tail, out int after) || before + after > 14)
        {
            return false;
        }

        bytes.Clear();
        head[..before].CopyTo(bytes);
        tail[..after].CopyTo(bytes[(16 - after)..]);
        return true;
    }

    private static bool TryGroups(string s, bool last, Span<byte> into, out int count)
    {
        count = 0;
        if (s.Length == 0)
        {
            return true;
        }

        string[] groups = s.Split(':');
        for (int i = 0; i < groups.Length; i++)
        {
            string g = groups[i];
            if (last && i == groups.Length - 1 && g.Contains('.', StringComparison.Ordinal))
            {
                // inet_pton: four decimal parts without leading zeros.
                string[] quad = g.Split('.');
                if (quad.Length != 4 || count > into.Length - 4)
                {
                    return false;
                }

                foreach (string part in quad)
                {
                    if ((part.Length > 1 && part[0] == '0') || !TryNumber(part, 10, 255, out uint b))
                    {
                        return false;
                    }

                    into[count++] = (byte)b;
                }
            }
            else
            {
                if (g.Length is 0 or > 4 || count > into.Length - 2 || !ushort.TryParse(g, System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out ushort v))
                {
                    return false;
                }

                into[count++] = (byte)(v >> 8);
                into[count++] = (byte)v;
            }
        }

        return true;
    }
}
