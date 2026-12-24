using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace RecursiveAI.OneCrypto.Wire.Ssh;

/// <summary>
/// Builds and updates an OpenSSH key revocation list. Serial numbers are written as lists, ranges or bitmaps, whichever is smallest. Where a
/// method takes a CA key, null means every CA.
/// </summary>
public sealed class SshKrlBuilder
{
    private const int BitmapSpan = SshKrl.MaxBitmapBytes * 8;

    private sealed class Ca(byte[] key)
    {
        public byte[] Key { get; } = key;

        public List<SshSerialRange> Serials { get; } = [];

        public SortedSet<string> KeyIds { get; } = new(StringComparer.Ordinal);

        public List<SshKrlExtension> Extensions { get; } = [];
    }

    // Keys are the blobs as Latin-1 text, one character per byte, so ordinal order is byte order.
    private readonly SortedDictionary<string, Ca> _cas = new(StringComparer.Ordinal);
    private readonly SortedSet<string> _keys = new(StringComparer.Ordinal);
    private readonly SortedSet<string> _sha1 = new(StringComparer.Ordinal);
    private readonly SortedSet<string> _sha256 = new(StringComparer.Ordinal);
    private readonly List<SshKrlExtension> _extensions = [];

    /// <summary>The version number of the list being built. Raise it with every change.</summary>
    public ulong Version { get; set; }

    /// <summary>When the list says it was generated; null, the default, is the time <see cref="Build"/> is called.</summary>
    public DateTimeOffset? GeneratedAt { get; set; }

    /// <summary>A comment stored in the list.</summary>
    /// <exception cref="ArgumentException">The text holds a NUL, which OpenSSH cannot load, or is not valid UTF-16.</exception>
    public string Comment
    {
        get;
        set
        {
            Loadable(value, nameof(value));
            field = value;
        }
    } = string.Empty;

    // OpenSSH refuses a whole list over a NUL in one of its texts, and a replaced surrogate would name something else.
    private static byte[] Loadable(string text, string parameter)
    {
        ArgumentNullException.ThrowIfNull(text, parameter);
        return !text.Contains('\0', StringComparison.Ordinal)
            ? new UTF8Encoding(false, throwOnInvalidBytes: true).GetBytes(text)
            : throw new ArgumentException("The text holds a NUL.", parameter);
    }

    /// <summary>A builder holding everything <paramref name="krl"/> revokes, with its comment and the next version number. A signature section is dropped.</summary>
    /// <exception cref="OverflowException">The list's version is <see cref="ulong.MaxValue"/>, so there is no next one.</exception>
    public static SshKrlBuilder From(SshKrl krl)
    {
        ArgumentNullException.ThrowIfNull(krl);
        var b = new SshKrlBuilder { Version = checked(krl.Version + 1), Comment = krl.Comment };
        foreach (SshKrlCertificateSection s in krl.CertificateSections)
        {
            Ca ca = b.Section(s.CaKey.Span);
            ca.Serials.AddRange(s.Serials);
            foreach (byte[] id in s.KeyIdBytes)
            {
                ca.KeyIds.Add(Encoding.Latin1.GetString(id));
            }

            ca.Extensions.AddRange(s.Extensions);
        }

        Copy(krl.ExplicitKeys, b._keys);
        Copy(krl.Sha1Fingerprints, b._sha1);
        Copy(krl.Sha256Fingerprints, b._sha256);
        b._extensions.AddRange(krl.Extensions);
        return b;

        static void Copy(IEnumerable<ReadOnlyMemory<byte>> from, SortedSet<string> to)
        {
            foreach (ReadOnlyMemory<byte> v in from)
            {
                to.Add(Encoding.Latin1.GetString(v.Span));
            }
        }
    }

    private Ca Section(ReadOnlySpan<byte> caKey)
    {
        string id = Encoding.Latin1.GetString(caKey);
        if (!_cas.TryGetValue(id, out Ca? ca))
        {
            _cas.Add(id, ca = new Ca(caKey.ToArray()));
        }

        return ca;
    }

    private Ca Section(SshPublicKey? ca) => Section(ca is null ? default : ca.Blob.Span);

    /// <summary>Revokes a certificate serial number. Serial 0 marks an unnumbered certificate and cannot be revoked.</summary>
    public SshKrlBuilder RevokeSerial(SshPublicKey? ca, ulong serial) => RevokeSerialRange(ca, serial, serial);

    /// <summary>Revokes the serial numbers from <paramref name="first"/> to <paramref name="last"/>, both included.</summary>
    public SshKrlBuilder RevokeSerialRange(SshPublicKey? ca, ulong first, ulong last)
    {
        if (first == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(first), "Serial 0 cannot be revoked.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(last, first);
        Section(ca).Serials.Add(new SshSerialRange(first, last));
        return this;
    }

    /// <summary>Revokes every certificate with this key id. A <see cref="SshCertificate.KeyId"/> that was not UTF-8 is taken as it
    /// was read, and the list holds its original bytes.</summary>
    /// <exception cref="ArgumentException">The key id holds a NUL, or is neither valid UTF-16 nor a key id as read from a certificate.</exception>
    public SshKrlBuilder RevokeKeyId(SshPublicKey? ca, string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        byte[] id = (keyId.Contains('\0', StringComparison.Ordinal) ? null : SshKeyId.Encode(keyId))
            ?? throw new ArgumentException("The key id holds a NUL or is not text.", nameof(keyId));
        Section(ca).KeyIds.Add(Encoding.Latin1.GetString(id));
        return this;
    }

    /// <summary>Revokes a certificate as <c>ssh-keygen -k</c> does: by serial number under its CA, or by key id when it has no serial.</summary>
    public SshKrlBuilder RevokeCertificate(SshCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return certificate.Serial != 0
            ? RevokeSerial(certificate.SignatureKey, certificate.Serial)
            : RevokeKeyId(certificate.SignatureKey, certificate.KeyId);
    }

    /// <summary>Revokes a key by listing it in full. Revoking a CA key revokes its certificates.</summary>
    public SshKrlBuilder RevokeKey(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _keys.Add(Encoding.Latin1.GetString(key.Blob.Span));
        return this;
    }

    /// <summary>Revokes a key by its SHA-1 fingerprint, for readers older than OpenSSH 7.9.</summary>
    public SshKrlBuilder RevokeKeySha1(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
#pragma warning disable CA5350 // PROTOCOL.krl defines a list of SHA-1 key fingerprints; it names a key.
        _sha1.Add(Encoding.Latin1.GetString(SHA1.HashData(key.Blob.Span)));
#pragma warning restore CA5350
        return this;
    }

    /// <summary>Revokes a key by its SHA-256 fingerprint.</summary>
    public SshKrlBuilder RevokeKeySha256(SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return RevokeSha256Fingerprint(SHA256.HashData(key.Blob.Span));
    }

    /// <summary>Revokes whatever key has this 32-byte SHA-256 fingerprint, as found in a server's log.</summary>
    public SshKrlBuilder RevokeSha256Fingerprint(ReadOnlySpan<byte> fingerprint)
    {
        if (fingerprint.Length != 32)
        {
            throw new ArgumentException("A SHA-256 fingerprint is 32 bytes.", nameof(fingerprint));
        }

        _sha256.Add(Encoding.Latin1.GetString(fingerprint));
        return this;
    }

    /// <summary>Adds a non-critical extension to the list; readers that do not know it ignore it.</summary>
    /// <exception cref="ArgumentException">The name is empty or holds a NUL.</exception>
    public SshKrlBuilder AddExtension(string name, ReadOnlyMemory<byte> contents)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        Loadable(name, nameof(name));
        _extensions.Add(new SshKrlExtension(name, false, contents));
        return this;
    }

    /// <summary>Adds a non-critical extension to the certificate section of a CA.</summary>
    /// <exception cref="ArgumentException">The name is empty or holds a NUL.</exception>
    public SshKrlBuilder AddCertificateExtension(SshPublicKey? ca, string name, ReadOnlyMemory<byte> contents)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        Loadable(name, nameof(name));
        Section(ca).Extensions.Add(new SshKrlExtension(name, false, contents));
        return this;
    }

    /// <summary>Writes the list.</summary>
    /// <exception cref="SshParseException">It is over the default limits of <see cref="SshKrlLimits"/>.</exception>
    public SshKrl Build()
    {
        using var w = new SshWriter();
        w.WriteUInt64(0x5353484b524c0a00);
        w.WriteUInt32(1);
        w.WriteUInt64(Version);
        w.WriteUInt64((ulong)Math.Max(0, (GeneratedAt ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds()));
        w.WriteUInt64(0); // flags
        w.WriteString(ReadOnlySpan<byte>.Empty); // reserved
        w.WriteString(Encoding.UTF8.GetBytes(Comment));

        foreach (Ca ca in _cas.Values)
        {
            using var s = new SshWriter();
            s.WriteString(ca.Key);
            s.WriteString(ReadOnlySpan<byte>.Empty);
            WriteSerials(s, SshKrl.Merge([.. ca.Serials]));
            if (ca.KeyIds.Count > 0)
            {
                Subsection(s, 0x23, ca.KeyIds);
            }

            foreach (SshKrlExtension e in ca.Extensions)
            {
                WriteExtension(s, 0x39, e);
            }

            w.WriteByte(1);
            w.WriteString(s.Written);
        }

        if (_keys.Count > 0)
        {
            Subsection(w, 2, _keys);
        }

        if (_sha1.Count > 0)
        {
            Subsection(w, 3, _sha1);
        }

        if (_sha256.Count > 0)
        {
            Subsection(w, 5, _sha256);
        }

        foreach (SshKrlExtension e in _extensions)
        {
            WriteExtension(w, 255, e);
        }

        return SshKrl.Parse(w.Written);
    }

    private static void Subsection(SshWriter w, byte type, SortedSet<string> strings)
    {
        using var s = new SshWriter();
        foreach (string v in strings)
        {
            s.WriteString(Encoding.Latin1.GetBytes(v));
        }

        w.WriteByte(type);
        w.WriteString(s.Written);
    }

    private static void WriteExtension(SshWriter w, byte type, SshKrlExtension e)
    {
        using var s = new SshWriter();
        s.WriteString(e.Name);
        s.WriteByte(0);
        s.WriteString(e.Contents.Span);
        w.WriteByte(type);
        w.WriteString(s.Written);
    }

    // Takes the runs that fit one bitmap window together and writes them as a bitmap where that is shorter than listing them.
    private static void WriteSerials(SshWriter w, SshSerialRange[] runs)
    {
        using var list = new SshWriter();
        int i = 0;
        while (i < runs.Length)
        {
            ulong offset = runs[i].First;
            int j = i;
            long plain = 0;
            while (j < runs.Length && runs[j].Last - offset < BitmapSpan)
            {
                plain += runs[j].First == runs[j].Last ? 8 : 21;
                j++;
            }

            if (j > i && plain > 18 + (long)((runs[j - 1].Last - offset) / 8))
            {
                var bitmap = BigInteger.Zero;
                for (; i < j; i++)
                {
                    int length = (int)(runs[i].Last - runs[i].First) + 1;
                    bitmap |= ((BigInteger.One << length) - 1) << (int)(runs[i].First - offset);
                }

                using var s = new SshWriter();
                s.WriteUInt64(offset);
                s.WriteMpint(bitmap.ToByteArray(isUnsigned: true, isBigEndian: true));
                w.WriteByte(0x22);
                w.WriteString(s.Written);
                continue;
            }

            SshSerialRange run = runs[i++];
            if (run.First == run.Last)
            {
                list.WriteUInt64(run.First);
            }
            else
            {
                using var s = new SshWriter();
                s.WriteUInt64(run.First);
                s.WriteUInt64(run.Last);
                w.WriteByte(0x21);
                w.WriteString(s.Written);
            }
        }

        if (!list.Written.IsEmpty)
        {
            w.WriteByte(0x20);
            w.WriteString(list.Written);
        }
    }
}
