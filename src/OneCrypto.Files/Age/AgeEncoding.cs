using System.Text;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>What went wrong while reading or decrypting an age file, identity or recipient.</summary>
public enum AgeError
{
    /// <summary>The header does not follow the age v1 grammar.</summary>
    HeaderMalformed,

    /// <summary>The version line names a version other than <c>v1</c>.</summary>
    UnsupportedVersion,

    /// <summary>None of the supplied identities can unwrap any recipient stanza.</summary>
    NoMatchingIdentity,

    /// <summary>A file key was unwrapped but the header MAC does not match: the header was modified.</summary>
    HeaderMacInvalid,

    /// <summary>The payload failed authentication, is truncated, has no final chunk or has data after the final chunk.</summary>
    PayloadInvalid,

    /// <summary>The ASCII armor does not follow the strict encoding.</summary>
    ArmorMalformed,

    /// <summary>An identity or recipient string is malformed.</summary>
    KeyMalformed,

    /// <summary>A resource limit (work factor, header size) was exceeded.</summary>
    LimitExceeded,

    /// <summary>The operation needs an algorithm or key this build or platform cannot provide.</summary>
    Unsupported,
}

/// <summary>Raised for malformed or unauthentic age input. <see cref="Error"/> says which check failed.</summary>
public sealed class AgeException : FormatException
{
    /// <summary>Creates an exception.</summary>
    public AgeException(AgeError error, string message)
        : base(message) => Error = error;

    /// <summary>Creates an exception with no details.</summary>
    public AgeException()
        : this(AgeError.HeaderMalformed, "age input is malformed") { }

    /// <summary>Creates an exception with a message.</summary>
    public AgeException(string message)
        : this(AgeError.HeaderMalformed, message) { }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public AgeException(string message, Exception innerException)
        : base(message, innerException) { }

    /// <summary>The kind of failure.</summary>
    public AgeError Error { get; }
}

/// <summary>Unpadded, canonical standard base64 as the age format uses it (RFC 4648 §4 without <c>=</c>, §3.5 canonical).</summary>
internal static class AgeBase64
{
    public static string Encode(ReadOnlySpan<byte> data) => Convert.ToBase64String(data).TrimEnd('=');

    /// <summary>Decodes, rejecting padding, other alphabets, stray characters and non-zero trailing bits.</summary>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] data)
    {
        data = [];
        if (text.Length % 4 == 1)
        {
            return false;
        }

        foreach (char c in text)
        {
            bool ok = c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/';
            if (!ok)
            {
                return false;
            }
        }

        string padded = new string(text) + new string('=', (4 - (text.Length % 4)) % 4);
        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return false;
        }

        // RFC 4648 §3.5: a decoder rejects encodings whose unused trailing bits are not zero.
        if (!Encode(raw).AsSpan().SequenceEqual(text))
        {
            return false;
        }

        data = raw;
        return true;
    }
}

/// <summary>Bech32 as in BIP 173 but without the 90-character limit, as age uses it for identities and recipients.</summary>
internal static class AgeBech32
{
    private const string Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    public static bool IsLower(string s) => !s.Any(char.IsUpper);

    public static bool IsUpper(string s) => !s.Any(char.IsLower);

    private static uint Polymod(ReadOnlySpan<byte> values)
    {
        uint[] gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        uint chk = 1;
        foreach (byte v in values)
        {
            uint top = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ v;
            for (int i = 0; i < 5; i++)
            {
                if (((top >> i) & 1) != 0)
                {
                    chk ^= gen[i];
                }
            }
        }

        return chk;
    }

    private static byte[] HrpExpand(string hrp)
    {
        var r = new byte[(hrp.Length * 2) + 1];
        for (int i = 0; i < hrp.Length; i++)
        {
            r[i] = (byte)(hrp[i] >> 5);
            r[hrp.Length + 1 + i] = (byte)(hrp[i] & 31);
        }

        return r;
    }

    private static byte[]? ConvertBits(ReadOnlySpan<byte> data, int from, int to, bool pad)
    {
        int acc = 0, bits = 0;
        var result = new List<byte>();
        int maxv = (1 << to) - 1;
        foreach (byte b in data)
        {
            if ((b >> from) != 0)
            {
                return null;
            }

            acc = (acc << from) | b;
            bits += from;
            while (bits >= to)
            {
                bits -= to;
                result.Add((byte)((acc >> bits) & maxv));
            }

            acc &= (1 << bits) - 1;
        }

        if (pad)
        {
            if (bits > 0)
            {
                result.Add((byte)((acc << (to - bits)) & maxv));
            }
        }
        else if (bits >= from || ((acc << (to - bits)) & maxv) != 0)
        {
            return null;
        }

        return [.. result];
    }

    public static string Encode(string hrp, ReadOnlySpan<byte> data)
    {
        hrp = hrp.ToLowerInvariant();
        byte[] values = ConvertBits(data, 8, 5, true)!;
        var all = new List<byte>(HrpExpand(hrp));
        all.AddRange(values);
        all.AddRange(new byte[6]);
        uint mod = Polymod([.. all]) ^ 1;
        var sb = new StringBuilder(hrp.Length + 1 + values.Length + 6);
        sb.Append(hrp).Append('1');
        foreach (byte v in values)
        {
            sb.Append(Charset[v]);
        }

        for (int i = 0; i < 6; i++)
        {
            sb.Append(Charset[(int)((mod >> (5 * (5 - i))) & 31)]);
        }

        return sb.ToString();
    }

    /// <summary>Decodes a Bech32 string; the human-readable part comes back lower-case.</summary>
    public static bool TryDecode(string text, out string hrp, out byte[] data)
    {
        hrp = string.Empty;
        data = [];
        if (text.Length < 8 || (!IsLower(text) && !IsUpper(text)))
        {
            return false;
        }

        string s = text.ToLowerInvariant();
        int sep = s.LastIndexOf('1');
        if (sep < 1 || sep + 7 > s.Length)
        {
            return false;
        }

        foreach (char c in s.AsSpan(0, sep))
        {
            if (c is < (char)33 or > (char)126)
            {
                return false;
            }
        }

        var values = new byte[s.Length - sep - 1];
        for (int i = 0; i < values.Length; i++)
        {
            int p = Charset.IndexOf(s[sep + 1 + i]);
            if (p < 0)
            {
                return false;
            }

            values[i] = (byte)p;
        }

        string h = s[..sep];
        var all = new List<byte>(HrpExpand(h));
        all.AddRange(values);
        if (Polymod([.. all]) != 1)
        {
            return false;
        }

        byte[]? bytes = ConvertBits(values.AsSpan(0, values.Length - 6), 5, 8, false);
        if (bytes is null)
        {
            return false;
        }

        hrp = h;
        data = bytes;
        return true;
    }
}
