using RecursiveAI.OneArchive;
using RecursiveAI.OneCompress;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Cli.Scan;

/// <summary>
/// Descends into archives (zip, tar, gz, bz2, xz, zstd, 7z, cpio, ar, cab, rar, iso and the other formats OneArchive reads), reports archive encryption
/// (ZipCrypto, WinZip AES, 7z AES, RAR) and scans each member with the same detectors. Depth, member size, member count and total expanded size are limited by <see cref="ScanOptions"/>.
/// </summary>
internal sealed class OneArchiveDetector : IAssetDetector
{
    public string Name => "archive";

    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        ArchiveFormat format = ArchiveDetector.DetectFormat(item.Head.Span);
        ArchiveCompression compression = ArchiveDetector.DetectCompression(item.Head.Span);
        if (format == ArchiveFormat.Unknown && compression == ArchiveCompression.None)
        {
            return DetectResult.NotMine;
        }

        // Compound files are Outlook .msg messages and Office documents: the mail detector comes first, and what it declines is not an archive for our purposes.
        if (format == ArchiveFormat.CompoundFile)
        {
            return DetectResult.NotMine;
        }

        ScanLocation where = item.Location;
        try
        {
            using Stream s = item.Open();
            using Archive archive = Archive.Open(s, new ArchiveOpenOptions { FileName = item.Name, LeaveOpen = true });
            if (format == ArchiveFormat.Zip)
            {
                ZipEncryption.Report(context, item, where);
            }

            int members = 0;
            bool reportedEncrypted = false;
            foreach (ArchiveEntry entry in archive.Entries)
            {
                context.CancellationToken.ThrowIfCancellationRequested();
                if (entry.Kind != ArchiveEntryKind.File)
                {
                    continue;
                }

                if (++members > context.Options.MaxMembersPerContainer)
                {
                    context.Issue(where, ScanIssueKind.LimitExceeded, $"More than {context.Options.MaxMembersPerContainer} members; the rest were not examined.");
                    break;
                }

                ScanLocation at = where.Child(entry.Name);
                if (!Interesting(entry.Name) && entry.Size > context.Options.MaxMemberBytes)
                {
                    // Large members are not opened (an expansion bomb looks exactly like this), and the report says so.
                    context.Issue(at, ScanIssueKind.LimitExceeded, $"The member expands to {entry.Size} bytes, over the {context.Options.MaxMemberBytes} byte member limit; not examined.");
                    continue;
                }

                if (!context.CanExpand(at, entry.Size, item.Depth))
                {
                    continue;
                }

                try
                {
                    byte[] data = ReadMember(archive, entry, context.Options.MaxMemberBytes);
                    if (!context.Expand(at, data.Length, item.Depth))
                    {
                        continue;
                    }

                    context.ScanChild(at, data, item.Depth);
                }
                catch (ArchivePasswordException)
                {
                    if (!reportedEncrypted && format != ArchiveFormat.Zip)
                    {
                        // Zip entries are classified from the central directory above.
                        reportedEncrypted = true;
                        EncryptedArchive(context, format, where);
                    }

                    context.Issue(at, ScanIssueKind.Encrypted, "The member is encrypted; its contents were not scanned.");
                }
                catch (ArchiveSafetyException e)
                {
                    context.Issue(at, ScanIssueKind.LimitExceeded, "Stopped by an archive safety limit: " + e.Message);
                }
                catch (CompressionException e)
                {
                    context.Issue(at, ScanIssueKind.Malformed, "The member cannot be read: " + e.Message);
                }
            }
        }
        catch (ArchivePasswordException)
        {
            // An encrypted header (7z with encrypted file names): nothing inside can be listed.
            EncryptedArchive(context, format, where);
            context.Issue(where, ScanIssueKind.Encrypted, "The archive's header is encrypted; its members cannot be listed without the password.");
        }
        catch (ArchiveSafetyException e)
        {
            context.Issue(where, ScanIssueKind.LimitExceeded, "Stopped by an archive safety limit: " + e.Message);
        }
        catch (CompressionException e)
        {
            context.Issue(where, ScanIssueKind.Malformed, "Archive that cannot be read: " + e.Message);
        }

        return DetectResult.Handled;
    }

    private static byte[] ReadMember(Archive archive, ArchiveEntry entry, long limit)
    {
        using Stream es = archive.OpenEntry(entry);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[81920];
        int n;
        while ((n = es.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (ms.Length + n > limit)
            {
                throw new ArchiveSafetyException("scan", "member size", entry.Name, "the member expands past the " + limit + "-byte member limit");
            }

            ms.Write(buffer, 0, n);
        }

        return ms.ToArray();
    }

    private static void EncryptedArchive(ScanContext ctx, ArchiveFormat format, ScanLocation where)
    {
        (string name, string note) = format switch
        {
            ArchiveFormat.SevenZip => ("AES-256-CBC", "7z encrypts with AES-256 in CBC mode; the key is derived with SHA-256 over 2^19 rounds."),
            ArchiveFormat.Rar => ("AES-256-CBC", "RAR 5 encrypts with AES-256 in CBC mode, key derived with PBKDF2-HMAC-SHA-256."),
            ArchiveFormat.Zip => ("ZipCrypto", "Traditional PKWARE encryption is broken (known-plaintext attack)."),
            _ => ("encryption", "The archive is password-protected."),
        };
        var a = new CryptoAsset(string.Empty, AssetKind.EncryptedData, "archive-encryption", format + " archive", where) { Context = UseContext.Encryption };
        a.Algorithms.Add(ctx.Algorithm(name, AlgorithmRole.SymmetricEncryption) with { Note = note });
        ctx.Add(a);
    }

    private static readonly string[] s_interesting =
    [
        ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".p7b", ".p7c", ".p7m", ".p7s", ".csr", ".crl", ".gpg", ".pgp", ".asc", ".sig", ".kbx", ".eml", ".mbox", ".msg", ".pst", ".ost",
        ".pdf", ".zip", ".tar", ".gz", ".tgz", ".7z", ".bz2", ".xz", ".zst", ".cab", ".rar", ".jar",
    ];

    private static bool Interesting(string name) => Array.IndexOf(s_interesting, Path.GetExtension(name).ToLowerInvariant()) >= 0 || name.Contains("authorized_keys", StringComparison.OrdinalIgnoreCase) || name.Contains("known_hosts", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Reads a zip file's central directory for the encryption flags OneArchive only reports as a password failure (APPNOTE 4.4.4, 4.5.1 and the WinZip AES extra field 0x9901).</summary>
internal static class ZipEncryption
{
    public static void Report(ScanContext ctx, ScanItem item, ScanLocation where)
    {
        // The end-of-central-directory record is in the last 64 KiB + 22 bytes.
        using Stream s = item.Open();
        if (!s.CanSeek || s.Length < 22)
        {
            return;
        }

        int tail = (int)Math.Min(s.Length, 65557);
        byte[] buf = new byte[tail];
        s.Seek(-tail, SeekOrigin.End);
        s.ReadExactly(buf);
        int eocd = buf.AsSpan().LastIndexOf("PK\x05\x06"u8);
        if (eocd < 0 || eocd + 22 > buf.Length)
        {
            return;
        }

        int count = BitConverter.ToUInt16(buf, eocd + 10);
        uint cdSize = BitConverter.ToUInt32(buf, eocd + 12);
        uint cdOffset = BitConverter.ToUInt32(buf, eocd + 16);
        if (cdSize > 16 << 20 || cdOffset >= s.Length || cdOffset + (long)cdSize > s.Length)
        {
            return;
        }

        byte[] cd = new byte[cdSize];
        s.Seek(cdOffset, SeekOrigin.Begin);
        s.ReadExactly(cd);
        bool zipCrypto = false;
        int aesStrength = 0;
        int p = 0;
        for (int i = 0; i < count && p + 46 <= cd.Length; i++)
        {
            if (BitConverter.ToUInt32(cd, p) != 0x02014B50)
            {
                break;
            }

            ushort flags = BitConverter.ToUInt16(cd, p + 8);
            ushort method = BitConverter.ToUInt16(cd, p + 10);
            int nameLen = BitConverter.ToUInt16(cd, p + 28);
            int extraLen = BitConverter.ToUInt16(cd, p + 30);
            int commentLen = BitConverter.ToUInt16(cd, p + 32);
            if ((flags & 1) != 0)
            {
                if (method == 99)
                {
                    // WinZip AES: extra field 0x9901 holds vendor version, "AE", strength (1=128, 2=192, 3=256 bit), real method.
                    int e = p + 46 + nameLen;
                    int end = Math.Min(e + extraLen, cd.Length);
                    while (e + 4 <= end)
                    {
                        ushort id = BitConverter.ToUInt16(cd, e);
                        int len = BitConverter.ToUInt16(cd, e + 2);
                        if (id == 0x9901 && len >= 7 && e + 4 + 7 <= cd.Length)
                        {
                            aesStrength = Math.Max(aesStrength, cd[e + 4 + 4]);
                        }

                        e += 4 + len;
                    }
                }
                else
                {
                    zipCrypto = true;
                }
            }

            p += 46 + nameLen + extraLen + commentLen;
        }

        if (zipCrypto)
        {
            var a = new CryptoAsset(string.Empty, AssetKind.EncryptedData, "zip-encryption", "ZipCrypto entries", where) { Context = UseContext.Encryption };
            a.Algorithms.Add(ctx.Algorithm("ZipCrypto", AlgorithmRole.SymmetricEncryption) with { Note = "Traditional PKWARE encryption is broken by a known-plaintext attack." });
            ctx.Add(a);
        }

        if (aesStrength > 0)
        {
            var a = new CryptoAsset(string.Empty, AssetKind.EncryptedData, "zip-encryption", "WinZip AES entries", where) { Context = UseContext.Encryption };
            string name = aesStrength switch { 1 => "AES-128-CTR", 2 => "AES-192-CTR", _ => "AES-256-CTR" };
            a.Algorithms.Add(ctx.Algorithm(name, AlgorithmRole.SymmetricEncryption));
            a.Algorithms.Add(ctx.Algorithm("PBKDF2", AlgorithmRole.KeyDerivation) with { Note = "WinZip AES derives keys with PBKDF2-HMAC-SHA-1, 1000 iterations." });
            a.Algorithms.Add(ctx.Algorithm("HMAC-SHA-1", AlgorithmRole.Mac));
            ctx.Add(a);
        }
    }
}
