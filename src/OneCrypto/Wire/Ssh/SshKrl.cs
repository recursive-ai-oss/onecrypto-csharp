using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Unicode;

namespace RecursiveAI.OneCrypto.Wire.Ssh;

/// <summary>Bounds on reading a key revocation list, which may come from an untrusted place.</summary>
public sealed record SshKrlLimits
{
    /// <summary>The defaults.</summary>
    public static SshKrlLimits Default { get; } = new();

    /// <summary>The largest list read, in bytes. Default 32 MiB.</summary>
    public int MaxBytes { get; init; } = 32 * 1024 * 1024;

    /// <summary>The most records held: keys, fingerprints, key ids, serial numbers or runs of them, sections. Default 4,000,000.</summary>
    public int MaxEntries { get; init; } = 4_000_000;
}

/// <summary>Why a key or certificate is revoked, or that it is not.</summary>
public enum SshRevocation
{
    /// <summary>The list does not revoke it.</summary>
    NotRevoked,

    /// <summary>The key is listed in full.</summary>
    Key,

    /// <summary>The key's SHA-1 fingerprint is listed.</summary>
    Sha1Fingerprint,

    /// <summary>The key's SHA-256 fingerprint is listed.</summary>
    Sha256Fingerprint,

    /// <summary>The certificate's serial number is listed for its CA.</summary>
    Serial,

    /// <summary>The certificate's key id is listed for its CA.</summary>
    KeyId,

    /// <summary>The key of the CA that signed the certificate is revoked.</summary>
    CaKey,
}

/// <summary>An inclusive run of certificate serial numbers.</summary>
public readonly record struct SshSerialRange(ulong First, ulong Last);

/// <summary>An extension of a revocation list: a name, whether a reader must understand it, and its contents.</summary>
public sealed record SshKrlExtension(string Name, bool IsCritical, ReadOnlyMemory<byte> Contents);

/// <summary>The certificates revoked for one CA key, or for any CA.</summary>
public sealed class SshKrlCertificateSection
{
    private readonly SshSerialRange[] _serials;
    private readonly HashSet<string> _keyIds;
    private readonly byte[] _caKey;

    internal SshKrlCertificateSection(byte[] caKey, SshSerialRange[] serials, HashSet<string> keyIds, IReadOnlyList<SshKrlExtension> extensions)
    {
        _caKey = caKey;
        _serials = serials;
        _keyIds = keyIds;
        Extensions = extensions;
    }

    /// <summary>The CA's public key blob; empty when the section applies to every CA.</summary>
    public ReadOnlyMemory<byte> CaKey => _caKey;

    /// <summary>The revoked serial numbers, as sorted runs that do not touch.</summary>
    public IReadOnlyList<SshSerialRange> Serials => _serials;

    /// <summary>The revoked key ids. A byte that is not UTF-8 shows as a replacement character; checks compare the bytes.</summary>
    public IEnumerable<string> KeyIds => _keyIds.Select(k => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(k))).Order(StringComparer.Ordinal);

    internal IEnumerable<byte[]> KeyIdBytes => _keyIds.Order(StringComparer.Ordinal).Select(Encoding.Latin1.GetBytes);

    /// <summary>Extensions of this section. Only non-critical ones can be present.</summary>
    public IReadOnlyList<SshKrlExtension> Extensions { get; }

    internal bool AppliesTo(ReadOnlySpan<byte> ca) => _caKey.Length == 0 || ca.SequenceEqual(_caKey);

    internal bool HasKeyId(string keyId) => _keyIds.Contains(Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(keyId)));

    internal bool HasSerial(ulong serial)
    {
        int lo = 0, hi = _serials.Length - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >>> 1;
            if (serial < _serials[mid].First)
            {
                hi = mid - 1;
            }
            else if (serial > _serials[mid].Last)
            {
                lo = mid + 1;
            }
            else
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// An OpenSSH key revocation list (PROTOCOL.krl), as <c>ssh-keygen -k</c> writes and <c>sshd</c>'s <c>RevokedKeys</c> reads.
/// </summary>
/// <remarks>
/// <para>A list that cannot be read in full is never half used: an unknown section, an unknown certificate subsection or an unknown
/// <i>critical</i> extension fails the parse, so it cannot read as "not revoked". Treat a failed parse as "everything may be revoked".</para>
/// <para>A list is not authenticated by its format. Signature sections, which OpenSSH no longer writes, are skipped unverified
/// (<see cref="HasUnverifiedSignature"/>); get the list over a channel you trust, or sign the file (<c>ssh-keygen -Y sign</c>).</para>
/// </remarks>
public sealed class SshKrl
{
    private const ulong Magic = 0x5353484b524c0a00; // "SSHKRL\n\0"
    private const string What = "OpenSSH KRL";

    // OpenSSH 10.6 refuses a serial bitmap of more than 16384 bits (observed).
    internal const int MaxBitmapBytes = 2048;

    private readonly byte[] _encoded;
    private readonly HashSet<string> _keys;
    private readonly HashSet<string> _sha1;
    private readonly HashSet<string> _sha256;

    private SshKrl(byte[] encoded, ulong version, ulong generated, string comment, bool signed, SshKrlCertificateSection[] certificates, HashSet<string> keys, HashSet<string> sha1, HashSet<string> sha256, IReadOnlyList<SshKrlExtension> extensions)
    {
        _encoded = encoded;
        Version = version;
        GeneratedDateSeconds = generated;
        Comment = comment;
        HasUnverifiedSignature = signed;
        CertificateSections = certificates;
        _keys = keys;
        _sha1 = sha1;
        _sha256 = sha256;
        Extensions = extensions;
    }

    /// <summary>The list as bytes, as read or built.</summary>
    public ReadOnlyMemory<byte> Encoded => _encoded;

    /// <summary>The list's version number, which its issuer raises with each change.</summary>
    public ulong Version { get; }

    /// <summary>When the list was generated, in seconds since the Unix epoch.</summary>
    public ulong GeneratedDateSeconds { get; }

    /// <summary>The issuer's comment.</summary>
    public string Comment { get; }

    /// <summary>The list carries a signature section, which was not checked.</summary>
    public bool HasUnverifiedSignature { get; }

    /// <summary>The certificate revocations, one entry per CA key.</summary>
    public IReadOnlyList<SshKrlCertificateSection> CertificateSections { get; }

    /// <summary>The public key blobs revoked in full.</summary>
    public IEnumerable<ReadOnlyMemory<byte>> ExplicitKeys => Decode(_keys);

    /// <summary>The revoked SHA-1 key fingerprints.</summary>
    public IEnumerable<ReadOnlyMemory<byte>> Sha1Fingerprints => Decode(_sha1);

    /// <summary>The revoked SHA-256 key fingerprints.</summary>
    public IEnumerable<ReadOnlyMemory<byte>> Sha256Fingerprints => Decode(_sha256);

    /// <summary>Extensions of the list. Only non-critical ones can be present.</summary>
    public IReadOnlyList<SshKrlExtension> Extensions { get; }

    private static IEnumerable<ReadOnlyMemory<byte>> Decode(HashSet<string> set) =>
        set.Order(StringComparer.Ordinal).Select(s => (ReadOnlyMemory<byte>)Encoding.Latin1.GetBytes(s));

    // ---- check ----

    /// <summary>Whether a plain public key is revoked.</summary>
    public SshRevocation Check(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return CheckBlob(key.Blob.Span);
    }

    /// <summary>
    /// Whether a certificate is revoked: its certified key, its CA's key, or its serial number or key id under that CA. A serial of 0 is
    /// never revoked by number. This does not check the certificate's signature or validity.
    /// </summary>
    public SshRevocation Check(SshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        SshRevocation own = CheckBlob(certificate.PublicKey.Blob.Span);
        if (own != SshRevocation.NotRevoked)
        {
            return own;
        }

        ReadOnlySpan<byte> ca = certificate.SignatureKey.Blob.Span;
        if (CheckBlob(ca) != SshRevocation.NotRevoked)
        {
            return SshRevocation.CaKey;
        }

        foreach (SshKrlCertificateSection section in CertificateSections)
        {
            if (section.AppliesTo(ca))
            {
                if (certificate.Serial != 0 && section.HasSerial(certificate.Serial))
                {
                    return SshRevocation.Serial;
                }

                if (section.HasKeyId(certificate.KeyId))
                {
                    return SshRevocation.KeyId;
                }
            }
        }

        return SshRevocation.NotRevoked;
    }

    private SshRevocation CheckBlob(ReadOnlySpan<byte> blob)
    {
        if (_keys.Contains(Encoding.Latin1.GetString(blob)))
        {
            return SshRevocation.Key;
        }

#pragma warning disable CA5350 // PROTOCOL.krl defines a list of SHA-1 key fingerprints; a match only ever revokes.
        if (_sha1.Count > 0 && _sha1.Contains(Encoding.Latin1.GetString(SHA1.HashData(blob))))
#pragma warning restore CA5350
        {
            return SshRevocation.Sha1Fingerprint;
        }

        return _sha256.Contains(Encoding.Latin1.GetString(SHA256.HashData(blob))) ? SshRevocation.Sha256Fingerprint : SshRevocation.NotRevoked;
    }

    // ---- parse ----

    private sealed class Ca(byte[] key)
    {
        public byte[] Key { get; } = key;

        public List<SshSerialRange> Serials { get; } = [];

        public HashSet<string> KeyIds { get; } = new(StringComparer.Ordinal);

        public List<SshKrlExtension> Extensions { get; } = [];
    }

    private sealed class State(int max)
    {
        private int _count;

        public Dictionary<string, Ca> Cas { get; } = new(StringComparer.Ordinal);

        public void Count()
        {
            if (++_count > max)
            {
                throw new SshParseException(What, SshError.LimitExceeded, "the list has too many records");
            }
        }

        public void Add(Ca ca, ulong first, ulong last)
        {
            Count();
            if (first == 0 || last < first)
            {
                throw new SshParseException(What, SshError.InvalidValue, "a serial range is empty or holds serial 0");
            }

            ca.Serials.Add(new SshSerialRange(first, last));
        }
    }

    /// <summary>Reads a revocation list.</summary>
    /// <param name="data">The file's bytes.</param>
    /// <param name="limits">Bounds; null for <see cref="SshKrlLimits.Default"/>.</param>
    /// <exception cref="SshParseException">
    /// The list is malformed, over a limit, or holds something that must be understood and is not. That includes an entry that could
    /// wrongly match nothing: a CA key or listed key that is malformed or under another name for its type (<c>rsa-sha2-256</c>, a
    /// certificate type name), or a key id that holds a NUL or is not UTF-8. A list is refused whole rather than loaded with fewer
    /// revocations. A key of a type that is not read here at all is kept: nothing signed with it is accepted here either.
    /// </exception>
    public static SshKrl Parse(ReadOnlySpan<byte> data, SshKrlLimits? limits = null)
    {
        limits ??= SshKrlLimits.Default;
        if (data.Length > limits.MaxBytes)
        {
            throw new SshParseException(What, SshError.LimitExceeded, "the list is larger than the limit");
        }

        var r = new SshReader(data, What);
        if (r.ReadUInt64() != Magic)
        {
            throw new SshParseException(What, SshError.InvalidValue, "missing the KRL magic");
        }

        if (r.ReadUInt32() != 1)
        {
            throw new SshParseException(What, SshError.Unsupported, "only KRL format version 1 is read");
        }

        ulong version = r.ReadUInt64();
        ulong generated = r.ReadUInt64();
        r.ReadUInt64(); // flags: none are defined
        r.ReadString(); // reserved
        string comment = CommentText(r.ReadString());

        var state = new State(limits.MaxEntries);
        HashSet<string> keys = new(StringComparer.Ordinal), sha1 = new(StringComparer.Ordinal), sha256 = new(StringComparer.Ordinal);
        var extensions = new List<SshKrlExtension>();
        bool signed = false;
        while (r.HasData)
        {
            byte type = r.ReadByte();
            if (type == 4)
            {
                // Its layout differs: two strings directly. Not verified; OpenSSH 10.6 reads past it too.
                r.ReadString();
                r.ReadString();
                signed = true;
                continue;
            }

            state.Count();
            var s = new SshReader(r.ReadString(), What);
            switch (type)
            {
                case 1:
                    ReadCertificates(ref s, state);
                    break;
                case 2:
                    ReadBlobs(ref s, keys, 0, state);
                    break;
                case 3:
                    ReadBlobs(ref s, sha1, 20, state);
                    break;
                case 5:
                    ReadBlobs(ref s, sha256, 32, state);
                    break;
                case 255:
                    extensions.Add(ReadExtension(ref s));
                    break;
                default:
                    throw new SshParseException(What, SshError.Unsupported, $"unknown section type {type}");
            }
        }

        SshKrlCertificateSection[] certificates =
            [.. state.Cas.Values.Select(c => new SshKrlCertificateSection(c.Key, Merge(c.Serials), c.KeyIds, c.Extensions))];
        return new SshKrl(data.ToArray(), version, generated, comment, signed, certificates, keys, sha1, sha256, extensions);
    }

    /// <summary>Reads a revocation list, returning false instead of throwing. False must be treated as "may be revoked".</summary>
    public static bool TryParse(ReadOnlySpan<byte> data, out SshKrl? krl, SshKrlLimits? limits = null)
    {
        try
        {
            krl = Parse(data, limits);
            return true;
        }
        catch (SshParseException)
        {
            krl = null;
            return false;
        }
    }

    private static void ReadBlobs(ref SshReader r, HashSet<string> set, int length, State state)
    {
        while (r.HasData)
        {
            ReadOnlySpan<byte> blob = r.ReadString();
            if (length == 0)
            {
                CheckListedKey(blob);
            }
            else if (blob.Length != length)
            {
                throw new SshParseException(What, SshError.InvalidValue, "a fingerprint has the wrong length");
            }

            state.Count();
            set.Add(Encoding.Latin1.GetString(blob));
        }
    }

    // Keys are matched by their bytes. A key of a type that is not read here can be left to stand: no login and no certificate with
    // such a key is accepted either. A type that is read must be well formed and go by its own name, or the entry would revoke nothing
    // here while OpenSSH may read it and revoke (it takes rsa-sha2-256 and rsa-sha2-512 for ssh-rsa in a CA key, observed against
    // 10.6).
    private static void CheckListedKey(ReadOnlySpan<byte> blob)
    {
        var r = new SshReader(blob, What);
        string name = r.ReadAscii();
        if (name.Length == 0 || name.AsSpan().ContainsAnyExceptInRange('!', '~'))
        {
            throw new SshParseException(What, SshError.InvalidValue, "a key has a malformed type name");
        }

        // A certificate type name is the type's name, without its domain, followed by -cert-.
        int cert = name.IndexOf("-cert-", StringComparison.Ordinal);
        string type = cert < 0 ? name : name[..cert];
        if (cert >= 0 && (type.StartsWith("sk-", StringComparison.Ordinal) || type.StartsWith("webauthn-", StringComparison.Ordinal)))
        {
            type += "@openssh.com";
        }

        bool read = type is "ssh-ed25519" or "ssh-rsa" or "ssh-dss" or "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384" or "ecdsa-sha2-nistp521"
            or "sk-ssh-ed25519@openssh.com" or "sk-ecdsa-sha2-nistp256@openssh.com";
        bool alias = type is "rsa-sha2-256" or "rsa-sha2-512" or "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
        if (alias || (read && cert >= 0))
        {
            throw new SshParseException(What, SshError.Unsupported, $"a key is listed under {name}, another name for a type that is read");
        }

        if (read)
        {
            SshPublicKey.Parse(blob);
        }
    }

    // Certificates are read only with a UTF-8 key id free of NULs, so any other could never match. OpenSSH drops one trailing NUL
    // and matches the rest (observed against 10.6).
    private static ReadOnlySpan<byte> KeyIdText(ReadOnlySpan<byte> id) =>
        !id.Contains((byte)0) && Utf8.IsValid(id) ? id : throw new SshParseException(What, SshError.InvalidValue, "a key id holds a NUL or is not UTF-8");

    // OpenSSH 10.6 takes a comment with one trailing NUL and refuses any other (observed).
    private static string CommentText(ReadOnlySpan<byte> comment)
    {
        if (comment is [.. var text, 0])
        {
            comment = text;
        }

        return !comment.Contains((byte)0) ? Encoding.UTF8.GetString(comment) : throw new SshParseException(What, SshError.InvalidValue, "the comment holds a NUL");
    }

    private static SshKrlExtension ReadExtension(ref SshReader r)
    {
        string name = r.ReadAscii();
        if (name.Contains('\0', StringComparison.Ordinal))
        {
            throw new SshParseException(What, SshError.InvalidValue, "an extension name holds a NUL");
        }

        bool critical = r.ReadByte() != 0;
        byte[] contents = r.ReadString().ToArray();
        r.ThrowIfNotEmpty();

        // No extension is defined, so none is understood.
        return critical
            ? throw new SshParseException(What, SshError.Unsupported, $"the critical extension {name} is not understood")
            : new SshKrlExtension(name, false, contents);
    }

    private static void ReadCertificates(ref SshReader r, State state)
    {
        ReadOnlySpan<byte> caKey = r.ReadString();
        r.ReadString(); // reserved
        if (!caKey.IsEmpty)
        {
            CheckListedKey(caKey);
        }

        string id = Encoding.Latin1.GetString(caKey);
        if (!state.Cas.TryGetValue(id, out Ca? ca))
        {
            state.Cas.Add(id, ca = new Ca(caKey.ToArray()));
        }

        while (r.HasData)
        {
            byte type = r.ReadByte();
            var s = new SshReader(r.ReadString(), What);
            state.Count();
            switch (type)
            {
                case 0x20:
                    while (s.HasData)
                    {
                        ulong serial = s.ReadUInt64();
                        state.Add(ca, serial, serial);
                    }

                    break;
                case 0x21:
                    ulong first = s.ReadUInt64();
                    state.Add(ca, first, s.ReadUInt64());
                    s.ThrowIfNotEmpty();
                    break;
                case 0x22:
                    ReadBitmap(ref s, ca, state);
                    break;
                case 0x23:
                    while (s.HasData)
                    {
                        state.Count();
                        ca.KeyIds.Add(Encoding.Latin1.GetString(KeyIdText(s.ReadString())));
                    }

                    break;
                case 0x39:
                    ca.Extensions.Add(ReadExtension(ref s));
                    break;
                default:
                    throw new SshParseException(What, SshError.Unsupported, $"unknown certificate subsection type {type}");
            }
        }
    }

    private static void ReadBitmap(ref SshReader r, Ca ca, State state)
    {
        ulong offset = r.ReadUInt64();
        ReadOnlySpan<byte> bits = r.ReadString();
        r.ThrowIfNotEmpty();
        if (!bits.IsEmpty && (bits[0] & 0x80) != 0)
        {
            throw new SshParseException(What, SshError.InvalidValue, "a negative serial bitmap");
        }

        bits = bits.TrimStart((byte)0);
        if (bits.Length > MaxBitmapBytes)
        {
            throw new SshParseException(What, SshError.LimitExceeded, "a serial bitmap has more than 16384 bits");
        }

        // Bit n (from the least significant end of the number) is serial offset + n. Collect runs of set bits.
        int total = bits.Length * 8, start = -1;
        for (int n = 0; n <= total; n++)
        {
            bool set = n < total && (bits[bits.Length - 1 - (n / 8)] & (1 << (n % 8))) != 0;
            if (set && start < 0)
            {
                start = n;
            }
            else if (!set && start >= 0)
            {
                if (offset > ulong.MaxValue - (ulong)(n - 1))
                {
                    throw new SshParseException(What, SshError.InvalidValue, "a serial bitmap runs past the largest serial");
                }

                state.Add(ca, offset + (ulong)start, offset + (ulong)(n - 1));
                start = -1;
            }
        }
    }

    internal static SshSerialRange[] Merge(List<SshSerialRange> ranges)
    {
        ranges.Sort((a, b) => a.First.CompareTo(b.First));
        var merged = new List<SshSerialRange>(ranges.Count);
        foreach (SshSerialRange next in ranges)
        {
            if (merged.Count > 0 && (next.First <= merged[^1].Last || next.First - 1 == merged[^1].Last))
            {
                merged[^1] = merged[^1] with { Last = Math.Max(merged[^1].Last, next.Last) };
            }
            else
            {
                merged.Add(next);
            }
        }

        return [.. merged];
    }
}
