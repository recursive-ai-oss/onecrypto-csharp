using System.Globalization;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>One line of an <c>allowed_signers</c> file (ssh-keygen(1), "ALLOWED SIGNERS").</summary>
public sealed class SshAllowedSignersEntry
{
    internal SshAllowedSignersEntry(IReadOnlyList<string> principals, IReadOnlyList<string>? namespaces, DateTimeOffset? validAfter, DateTimeOffset? validBefore, bool certAuthority, SshPublicKey key, string? comment)
    {
        Principals = principals;
        Namespaces = namespaces;
        ValidAfter = validAfter;
        ValidBefore = validBefore;
        CertAuthority = certAuthority;
        Key = key;
        Comment = comment;
    }

    /// <summary>The principal patterns, which may use <c>*</c>, <c>?</c> and a leading <c>!</c> for exclusion.</summary>
    public IReadOnlyList<string> Principals { get; }

    /// <summary>The namespace patterns the entry is limited to, or null for any namespace.</summary>
    public IReadOnlyList<string>? Namespaces { get; }

    /// <summary>The entry is not valid before this instant (inclusive), or null.</summary>
    public DateTimeOffset? ValidAfter { get; }

    /// <summary>The entry is not valid from this instant on (exclusive), or null.</summary>
    public DateTimeOffset? ValidBefore { get; }

    /// <summary>True when the key is a certificate authority (<c>cert-authority</c>). Such entries are read but never match a plain key signature; SSH certificates are not accepted as signers.</summary>
    public bool CertAuthority { get; }

    /// <summary>The allowed key.</summary>
    public SshPublicKey Key { get; }

    /// <summary>The trailing comment, if any.</summary>
    public string? Comment { get; }

    /// <summary>The entry applies at <paramref name="time"/>.</summary>
    public bool IsValidAt(DateTimeOffset time) => (ValidAfter is null || time >= ValidAfter) && (ValidBefore is null || time < ValidBefore);
}

/// <summary>
/// An <c>allowed_signers</c> file: which keys may sign for which principals, in which namespaces and during which period. It does the
/// work of <c>ssh-keygen -Y find-principals</c>, <c>-Y verify</c> and <c>-Y check-novalidate</c>.
/// </summary>
public sealed class SshAllowedSigners
{
    private readonly List<SshAllowedSignersEntry> _entries;

    private SshAllowedSigners(List<SshAllowedSignersEntry> entries) => _entries = entries;

    /// <summary>The entries in file order.</summary>
    public IReadOnlyList<SshAllowedSignersEntry> Entries => _entries;

    /// <summary>Reads an allowed-signers file. Blank lines and lines starting with <c>#</c> are skipped.</summary>
    /// <param name="text">The file.</param>
    /// <param name="timeZone">The zone for timestamps written without <c>Z</c>; the system zone by default, as ssh-keygen uses.</param>
    /// <exception cref="SshParseException">A line is malformed; the message names the line.</exception>
    public static SshAllowedSigners Parse(string text, TimeZoneInfo? timeZone = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        timeZone ??= TimeZoneInfo.Local;
        var list = new List<SshAllowedSignersEntry>();
        int lineNo = 0;
        foreach (string raw in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            lineNo++;
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            try
            {
                list.Add(ParseLine(line, timeZone));
            }
            catch (SshParseException e)
            {
                throw new SshParseException("allowed_signers", e.Error, $"line {lineNo}: {e.Message}");
            }
        }

        return new SshAllowedSigners(list);
    }

    /// <summary>Reads an allowed-signers file, returning false instead of throwing.</summary>
    public static bool TryParse(string text, out SshAllowedSigners? signers)
    {
        try
        {
            signers = Parse(text);
            return true;
        }
        catch (SshParseException)
        {
            signers = null;
            return false;
        }
    }

    private static List<string> SplitFields(string line)
    {
        // Whitespace separates fields except inside double quotes. After the principals, \" is a quote inside a value and
        // does not start or end a quoted string; in the principals field a backslash has no such meaning.
        var fields = new List<string>();
        var cur = new System.Text.StringBuilder();
        bool quote = false;
        for (int n = 0; n < line.Length; n++)
        {
            char c = line[n];
            if (fields.Count > 0 && IsEscapedQuote(line, n))
            {
                cur.Append(c).Append(line[++n]);
            }
            else if (c == '"')
            {
                quote = !quote;
                cur.Append(c);
            }
            else if ((c == ' ' || c == '\t') && !quote)
            {
                if (cur.Length > 0)
                {
                    fields.Add(cur.ToString());
                    cur.Clear();

                    // What follows the key is a comment, in which a quote is an ordinary character (ssh-keygen(1) ALLOWED SIGNERS).
                    if (fields.Count >= 3 && IsKeyType(fields[^2]))
                    {
                        fields.AddRange(line[(n + 1)..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries));
                        return fields;
                    }
                }
            }
            else
            {
                cur.Append(c);
            }
        }

        if (quote)
        {
            throw new SshParseException("allowed_signers", SshError.InvalidValue, "an option has an unterminated quote");
        }

        if (cur.Length > 0)
        {
            fields.Add(cur.ToString());
        }

        return fields;
    }

    private static List<string> SplitOptions(string s)
    {
        var parts = new List<string>();
        var cur = new System.Text.StringBuilder();
        bool quote = false;
        for (int n = 0; n < s.Length; n++)
        {
            char c = s[n];
            if (IsEscapedQuote(s, n))
            {
                cur.Append(c).Append(s[++n]);
            }
            else if (c == '"')
            {
                quote = !quote;
                cur.Append(c);
            }
            else if (c == ',' && !quote)
            {
                parts.Add(cur.ToString());
                cur.Clear();
            }
            else
            {
                cur.Append(c);
            }
        }

        parts.Add(cur.ToString());
        return parts;
    }

    private static bool IsEscapedQuote(string s, int i) => s[i] == '\\' && i + 1 < s.Length && s[i + 1] == '"';

    // A value is either quoted as a whole, with any quote inside it escaped, or holds no quote at all.
    private static string Unquote(string value)
    {
        if (!value.Contains('"', StringComparison.Ordinal))
        {
            return value;
        }

        bool quoted = value.Length >= 2 && value[0] == '"' && value[^1] == '"';
        for (int i = 1; quoted && i < value.Length - 1; i++)
        {
            if (IsEscapedQuote(value, i))
            {
                i++;
                quoted = i < value.Length - 1;
            }
            else
            {
                quoted = value[i] != '"';
            }
        }

        return quoted
            ? value[1..^1].Replace("\\\"", "\"", StringComparison.Ordinal)
            : throw new SshParseException("allowed_signers", SshError.InvalidValue, "an option value is not one quoted string");
    }

    private static SshAllowedSignersEntry ParseLine(string line, TimeZoneInfo zone)
    {
        List<string> f = SplitFields(line);
        if (f.Count < 3)
        {
            throw new SshParseException("allowed_signers", SshError.InvalidValue, "expected principals, a key type and a key");
        }

        string[] principals = f[0].Trim('"').Split(',', StringSplitOptions.RemoveEmptyEntries);
        if (principals.Length == 0)
        {
            throw new SshParseException("allowed_signers", SshError.InvalidValue, "the principals list is empty");
        }

        int i = 1;
        List<string>? namespaces = null;
        DateTimeOffset? after = null, before = null;
        bool ca = false;
        // Options come before the key type; a key type contains no '=' or ','.
        while (i < f.Count && !IsKeyType(f[i]))
        {
            foreach (string opt in SplitOptions(f[i]))
            {
                int eq = opt.IndexOf('=', StringComparison.Ordinal);
                string name = (eq < 0 ? opt : opt[..eq]).ToLowerInvariant();
                string value = eq < 0 ? string.Empty : Unquote(opt[(eq + 1)..]);
                switch (name)
                {
                    case "cert-authority":
                        ca = true;
                        break;
                    case "namespaces":
                        namespaces = [.. value.Split(',', StringSplitOptions.RemoveEmptyEntries)];
                        break;
                    case "valid-after":
                        after = ParseTime(value, zone);
                        break;
                    case "valid-before":
                        before = ParseTime(value, zone);
                        break;
                    default:
                        throw new SshParseException("allowed_signers", SshError.Unsupported, $"unknown option \"{name}\"");
                }
            }

            i++;
        }

        if (i + 1 >= f.Count)
        {
            throw new SshParseException("allowed_signers", SshError.InvalidValue, "the key is missing");
        }

        SshPublicKey key = SshPublicKey.ParseAuthorizedKey(f[i] + " " + f[i + 1]);
        string? comment = i + 2 < f.Count ? string.Join(' ', f.Skip(i + 2)) : null;
        return new SshAllowedSignersEntry(principals, namespaces, after, before, ca, key, comment);
    }

    private static bool IsKeyType(string s) =>
        s.StartsWith("ssh-", StringComparison.Ordinal) || s.StartsWith("ecdsa-", StringComparison.Ordinal) || s.StartsWith("sk-", StringComparison.Ordinal);

    // ssh-keygen(1): YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]; without Z the system time zone applies.
    private static DateTimeOffset ParseTime(string v, TimeZoneInfo zone)
    {
        bool utc = v.EndsWith('Z');
        string d = utc ? v[..^1] : v;
        string[] formats = ["yyyyMMdd", "yyyyMMddHHmm", "yyyyMMddHHmmss"];
        if (!d.All(char.IsAsciiDigit) || !DateTime.TryParseExact(d, formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime t))
        {
            throw new SshParseException("allowed_signers", SshError.InvalidValue, $"the timestamp \"{v}\" is not YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]");
        }

        return utc ? new DateTimeOffset(DateTime.SpecifyKind(t, DateTimeKind.Utc)) : new DateTimeOffset(t, zone.GetUtcOffset(t));
    }

    /// <summary>Matches a name against a pattern list as ssh does: <c>*</c> and <c>?</c> wildcards, and a <c>!</c> pattern that matches excludes the name.</summary>
    internal static bool MatchesList(IEnumerable<string> patterns, string name)
    {
        bool positive = false;
        foreach (string p in patterns)
        {
            if (p.StartsWith('!'))
            {
                if (Glob(p[1..], name))
                {
                    return false;
                }
            }
            else if (Glob(p, name))
            {
                positive = true;
            }
        }

        return positive;
    }

    private static bool Glob(string pattern, string text)
    {
        int p = 0, t = 0, star = -1, mark = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
            {
                p++;
                t++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                mark = t;
            }
            else if (star >= 0)
            {
                p = star + 1;
                t = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }

    private static bool Allows(SshAllowedSignersEntry e, SshPublicKey key, string? ns, DateTimeOffset time) =>
        !e.CertAuthority && e.Key.Equals(key) && e.IsValidAt(time) && (ns is null || e.Namespaces is null || MatchesList(e.Namespaces, ns));

    /// <summary>The principals of the entries that allow <paramref name="key"/> at <paramref name="time"/> (like <c>ssh-keygen -Y find-principals</c>).</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="time">The instant used for <c>valid-after</c> and <c>valid-before</c>.</param>
    /// <param name="ns">When given, entries limited to other namespaces are skipped.</param>
    public IReadOnlyList<string> FindPrincipals(SshPublicKey key, DateTimeOffset time, string? ns = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        return [.. _entries.Where(e => Allows(e, key, ns, time)).SelectMany(e => e.Principals).Distinct()];
    }

    /// <summary>
    /// Verifies a signature and requires that its key is allowed to sign as <paramref name="identity"/> in <paramref name="ns"/> at
    /// <paramref name="time"/> (like <c>ssh-keygen -Y verify</c>).
    /// </summary>
    /// <param name="signature">The signature.</param>
    /// <param name="data">The message.</param>
    /// <param name="identity">The identity the signer claims, matched against the entry's principal patterns.</param>
    /// <param name="ns">The expected namespace.</param>
    /// <param name="time">The instant to check the entries' validity period against; always explicit.</param>
    public SshSigVerification Verify(SshSignature signature, Stream data, string identity, string ns, DateTimeOffset time)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(identity);
        SshSigVerification crypto = SshSigVerifier.VerifyCryptography(signature, data, ns);
        if (!crypto.IsValid)
        {
            return crypto;
        }

        var matching = _entries.Where(e => Allows(e, signature.PublicKey, ns, time) && MatchesList(e.Principals, identity)).ToList();
        return matching.Count == 0
            ? new SshSigVerification(SshSigStatus.SignerNotAllowed, signature.PublicKey, [], "no allowed-signers entry allows this key for the identity, namespace and time")
            : new SshSigVerification(SshSigStatus.Valid, signature.PublicKey, [.. matching.SelectMany(e => e.Principals).Distinct()], "the signature verifies and an allowed-signers entry covers it");
    }

    /// <summary>Verifies a signature over a buffer against the allowed signers.</summary>
    public SshSigVerification Verify(SshSignature signature, ReadOnlySpan<byte> data, string identity, string ns, DateTimeOffset time)
    {
        using var ms = new MemoryStream(data.ToArray());
        return Verify(signature, ms, identity, ns, time);
    }
}
