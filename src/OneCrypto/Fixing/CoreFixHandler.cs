using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pem;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>The fixes for the formats in the core package: X.509 certificates, requests and keys, CMS messages and OpenSSH keys.</summary>
internal sealed class CoreFixHandler : IFixHandler
{
    private const int MaxSmallFile = 64 << 20;

    public bool TryFix(FixRequest r, out FixResult? result)
    {
        result = r.Verb switch
        {
            FixVerb.Reissue => Reissue(r),
            FixVerb.ReSign => ReSign(r),
            FixVerb.ReEncrypt => ReEncrypt(r),
            FixVerb.Rotate => RotateSsh(r),
            _ => null,
        };
        return result is not null;
    }

    // ---- reissue ----

    private static FixResult? Reissue(FixRequest r)
    {
        byte[] bytes = ReadSmall(r.Path);
        if (!Crypto.TryLoad(bytes, out LoadedItems? items, out _, r.Password) || items is null)
        {
            return null;
        }

        using (items)
        {
            DateTimeOffset now = r.Now;
            if (items.Certificates.Count > 0)
            {
                Certificate old = items.Certificates[0];
                FixTarget target = r.Target is { Kind: not FixTargetKind.Same } t ? t : DefaultFor(old, r.Policy ?? CryptoPolicy.Standard);
                using FixInputs.AuthorityScope? scope = FixInputs.LoadAuthority(r);
                FixResult res = CertificateFix.Reissue(old, target, new ReissueOptions { Authority = scope?.Authority, Now = now, Policy = r.Policy });
                if (items.Certificates.Count > 1)
                {
                    res.Add(FixAction.Skipped, "chain", $"The file holds {items.Certificates.Count} certificates; only the first ('{old.Subject}') was reissued.");
                }

                return res;
            }

            if (items.CertificateRequests.Count > 0)
            {
                CertificateSigningRequest old = items.CertificateRequests[0];
                FixTarget target = r.Target is { IsSignature: true } t ? t : FixTarget.DefaultSignature(r.Policy ?? CryptoPolicy.Standard);
                using FixKey key = FixKeys.Generate(target);
                var res = new FixResult("reissue");
                res.AddFile("private-key", Encoding.ASCII.GetBytes(key.ToPem()), $"A new {target.Name} private key (unencrypted PKCS #8).");
                X509Signer signer = X509Signer.FromKey(key.Signing!);
                CertificateSigningRequest fresh = CertificateSigningRequestBuilder.Create(
                    new CertificateSigningRequestOptions { Subject = old.Subject, Extensions = [.. old.RequestedExtensions], Attributes = old.Attributes }, signer, r.Policy);
                res.AddFile("request", Encoding.ASCII.GetBytes(fresh.ToPem()), $"A new request for the same subject and extensions, signed with the new {target.Name} key.");
                res.Add(FixAction.Kept, "old-request", "The old request is unchanged.");
                return res;
            }

            if (items.PrivateKeys.Count > 0 && items.SshPublicKeys.Count == 0 && items.PrivateKeys[0].SshPublicKey is null)
            {
                FixTarget target = r.Target is { Kind: not FixTargetKind.Same } t ? t : FixTarget.DefaultSignature(r.Policy ?? CryptoPolicy.Standard);
                using FixKey key = FixKeys.Generate(target);
                var res = new FixResult("reissue") { Style = NameStyle.Key };
                res.AddFile("private-key", Encoding.ASCII.GetBytes(key.ToPem()), $"A new {target.Name} private key (unencrypted PKCS #8) to replace the {items.PrivateKeys[0].Algorithm} key.");
                res.Add(FixAction.Kept, "old-key", "The old key is unchanged. Certificates issued for it still name the old key; reissue them to move to the new one.");
                return res;
            }

            return null;
        }
    }

    private static FixTarget DefaultFor(Certificate old, CryptoPolicy policy)
    {
        if (!old.TryGetExtension(out KeyUsageExtension? kuExt))
        {
            throw new FixException(FixFailure.UnsupportedInput, "The certificate's keyUsage extension cannot be read, so its purpose is unknown; name the target algorithm.");
        }

        KeyUsages ku = kuExt?.Usages ?? KeyUsages.None;
        bool encryption = ku != KeyUsages.None && (ku & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation | KeyUsages.KeyCertSign | KeyUsages.CrlSign)) == 0;
        return encryption ? FixTarget.DefaultEncryption(policy) : FixTarget.DefaultSignature(policy);
    }

    // ---- CMS ----

    private static bool IsPem(ReadOnlySpan<byte> head)
    {
        int i = 0;
        while (i < head.Length && head[i] is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t')
        {
            i++;
        }

        return head[i..].StartsWith("-----BEGIN "u8);
    }

    private static bool TryCmsBytes(string path, out byte[] der, out string? pemLabel)
    {
        pemLabel = null;
        byte[] raw = ReadSmall(path);
        if (!IsPem(raw))
        {
            der = raw;
            return raw.Length > 4 && raw[0] == 0x30;
        }

        if (PemCodec.TryParse(raw, PemMode.Lax, out PemBlock? block, out _) && block is { Label: "CMS" or "PKCS7" })
        {
            der = block.Data;
            pemLabel = block.Label;
            return true;
        }

        der = [];
        return false;
    }

    private static BlockLayout CmsBlock(string path, byte[] file) =>
        (BlockLayout.Find(file, "-----BEGIN ", indented: true) ?? throw new FixException(FixFailure.UnsupportedInput, $"'{path}' holds no whole PEM block."))
            .Require(path, static other => other is "CMS" or "PKCS7" || other.Contains("PRIVATE KEY", StringComparison.Ordinal));

    private static FixResult? ReSign(FixRequest r)
    {
        if (!TryCmsBytes(r.Path, out byte[] der, out string? label) || !SignedData.TryParse(der, out SignedData? old, null) || old is null)
        {
            return null;
        }

        FixTarget target = r.Target is { IsSignature: true } t ? t : FixTarget.DefaultSignature(r.Policy ?? CryptoPolicy.Standard);
        // Content that is given is read whatever the message holds: CmsFix.ReSign refuses a message that carries other content.
        ReadOnlyMemory<byte> detached = default;
        if (r.DetachedContent is not null)
        {
            detached = File.ReadAllBytes(r.DetachedContent);
        }
        else if (!old.HasEncapsulatedContent)
        {
            throw new FixException(FixFailure.MissingInput, "The signature is detached; give the signed content with --content.");
        }

        // A PEM file is written back with its one CMS block replaced and everything else as it was.
        byte[] file = label is null ? [] : ReadSmall(r.Path);
        BlockLayout? layout = label is null ? null : CmsBlock(r.Path, file);

        IReadOnlyList<Certificate> vouchers = SignerVouching.Load(r);
        Certificate? prior;
        if (SignerVouching.CaIssuesSigner(r))
        {
            ReadOnlyMemory<byte> content = old.HasEncapsulatedContent ? old.EncapsulatedContent : detached;
            prior = CmsFix.SignerToCertify(old, content, r.Now, vouchers, r.Policy ?? CryptoPolicy.Standard, out string signedBy)
                ?? throw SignerVouching.NoNamesToCertify(r.Path, signedBy);
        }
        else
        {
            prior = old.Certificates.FirstOrDefault(static c => !(c.TryGetExtension(out BasicConstraints? bc) && bc?.IsCA == true));
        }

        using FixSignerIdentity identity = FixSignerIdentity.Resolve(r, target, prior);
        var options = new ReSignOptions
        {
            VerifyCertificates = vouchers,
            Now = r.Now,
            DetachedContent = detached,
            Replace = r.Replace,
            Force = r.Force,
            ForceReason = r.ForceReason,
            Policy = r.Policy,
            SignatureTimestamp = r.SignatureTimestamp,
        };
        FixResult res;
        try
        {
            res = CmsFix.ReSign(der, identity.Certificate, identity.Key, options);
        }
        catch (FixException e) when (e.Failure == FixFailure.InvalidOriginal)
        {
            throw new FixException(e.Failure, $"'{r.Path}': {e.Message}", e);
        }

        identity.AddTo(res);
        if (label is not null)
        {
            res.ReplaceFile("message", layout!.Value.Replace(file, Encoding.ASCII.GetBytes(PemCodec.Write(label, res.Files["message"]))));
        }

        return res;
    }

    private static FixResult? ReEncrypt(FixRequest r)
    {
        if (!TryCmsBytesHead(r.Path, out string? label))
        {
            return null;
        }

        if (r.DecryptionKey is null)
        {
            throw new FixException(FixFailure.MissingInput, "Re-encrypting needs the key that opens the message: --key.");
        }

        if (r.Recipients.Count == 0)
        {
            throw new FixException(FixFailure.MissingInput, "Re-encrypting needs the new recipients' certificates: --recipient (once for each).");
        }

        var recipients = r.Recipients.Select(p => FixInputs.LoadCertificate(p, r)).ToList();
        Certificate? decCert = r.DecryptionCertificate is null ? null : FixInputs.LoadCertificate(r.DecryptionCertificate, r);
        using LoadedItems keyItems = Crypto.Load(r.DecryptionKey, r.Password);
        IKey? ik = keyItems.PrivateKeys.Select(static p => (IKey?)p.Decryption ?? p.Agreement).FirstOrDefault(static k => k is not null);
        if (ik is null)
        {
            throw new FixException(FixFailure.MissingInput, $"'{r.DecryptionKey}' holds no key that can decrypt.");
        }

        using CmsDecryptionKey key = CmsDecryptionKey.FromKey(ik, decCert);
        var options = new ReEncryptOptions { Policy = r.Policy, ReferenceTime = r.Now };
        string outPath = FixWriter.PathFor(r, "message", NameStyle.Default);
        byte[] file = label is null ? [] : ReadSmall(r.Path);
        BlockLayout? layout = label is null ? null : CmsBlock(r.Path, file);
        if (!r.Apply)
        {
            // Dry run: nothing is decrypted. The recipients and the message kind are checked and the plan reported.
            CmsFix.Check(r.Path, recipients);
            return new FixResult("re-encrypt").Add(FixAction.Written, "message", $"Would re-encrypt to {recipients.Count} recipient(s) as '{outPath}'. Nothing was decrypted.");
        }

        if (File.Exists(outPath))
        {
            throw new FixException(FixFailure.MissingInput, $"'{outPath}' already exists and is not overwritten.");
        }

        string tmp = outPath + ".partial";
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(outPath))!);
        FixResult res;
        try
        {
            if (label is null)
            {
                using FileStream input = File.OpenRead(r.Path);
                using (FileStream output = new(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
                {
                    res = CmsFix.ReEncrypt(input, output, key, recipients, options);
                }
            }
            else
            {
                TryCmsBytes(r.Path, out byte[] der, out _);
                using var input = new MemoryStream(der);
                using var output = new MemoryStream();
                res = CmsFix.ReEncrypt(input, output, key, recipients, options);
                File.WriteAllBytes(tmp, layout!.Value.Replace(file, Encoding.ASCII.GetBytes(PemCodec.Write(label, output.ToArray()))));
            }

            File.Move(tmp, outPath);
        }
        catch
        {
            // Fail closed: a partial message is never left behind.
            if (File.Exists(tmp))
            {
                File.Delete(tmp);
            }

            throw;
        }

        res.StreamedPaths.Add(outPath);
        return res;
    }

    private static bool TryCmsBytesHead(string path, out string? label)
    {
        label = null;
        using FileStream f = File.OpenRead(path);
        Span<byte> head = stackalloc byte[64];
        int n = f.Read(head);
        if (n < 4)
        {
            return false;
        }

        if (head[0] == 0x30)
        {
            return true;
        }

        if (IsPem(head[..n]))
        {
            return TryCmsBytes(path, out _, out label) && label is not null;
        }

        return false;
    }

    // ---- SSH ----

    private static FixResult? RotateSsh(FixRequest r)
    {
        byte[] bytes = ReadSmall(r.Path);
        if (SignerVouching.IsBinaryAsn1(bytes))
        {
            return null;
        }

        const string KeyBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
        string text = Encoding.UTF8.GetString(bytes);
        SshPublicKey? old = null;
        string? comment = null;
        bool privateFile = text.Contains(KeyBegin, StringComparison.Ordinal);
        (bool Protected, string? Passphrase) oldKey = default;
        if (privateFile)
        {
            try
            {
                SshPrivateKey file = SshPrivateKey.FromPem(text);
                old = file.PublicKey;
                oldKey.Protected = file.IsEncrypted;

                // The comment lives in the private section: readable when the key is unprotected or the passphrase is known.
                string passphrase = r.Password?.Invoke(r.Path) ?? string.Empty;
                if (file.TryOpen(passphrase, out SshPrivateKeyContents? contents, null) == PkcsStatus.Ok && contents is not null)
                {
                    oldKey.Passphrase = file.IsEncrypted ? passphrase : null;
                    using (contents)
                    {
                        comment = contents.Comment;
                    }
                }
            }
            catch (FormatException)
            {
                return null;
            }
        }
        else if (!SshPublicKey.TryParseAuthorizedKey(text.Split('\n')[0].Trim(), out old))
        {
            return null;
        }

        FixTarget target = r.Target is { Kind: not FixTargetKind.Same } t ? t : FixTarget.Ed25519;
        // A key is written only when this is a move to Ed25519; only then is there anything to protect.
        bool writes = old!.Type != SshKeyType.Ed25519 && target.Kind == FixTargetKind.Ed25519;
        string? newPassphrase = writes ? FixKeyProtection.Choose(r, oldKey) : null;
        FixResult res = SshFix.Rotate(old, target, newPassphrase ?? string.Empty, comment);
        res.Style = NameStyle.Ssh;
        if (res.Files.Count == 0)
        {
            return res;
        }

        if (newPassphrase is null && !oldKey.Protected)
        {
            FixKeyProtection.NoteClear(res);
        }

        // What the file holds beside the key being replaced is carried into the new file byte for byte.
        bool other;
        if (privateFile)
        {
            BlockLayout block = BlockLayout.Find(bytes, KeyBegin, indented: true)
                ?? throw new FixException(FixFailure.UnsupportedInput, $"'{r.Path}' holds no whole private key block.");
            other = bytes.AsSpan(0, (int)block.Start).ContainsAnyExcept(" \t\r\n"u8) || bytes.AsSpan((int)block.End).ContainsAnyExcept(" \t\r\n"u8);
            // OpenSSH does not read a key file that starts with blank lines, so white space alone is not carried over in front of the new key.
            if (other || block.Start == 0)
            {
                res.ReplaceFile("private-key", block.Replace(bytes, res.Files["private-key"]));
            }
        }
        else
        {
            res.ReplaceFile("public-key", ReplaceKeyInLine(r.Path, bytes, old!, res.Files["public-key"]));
            int end = bytes.AsSpan().IndexOf((byte)'\n');
            other = end >= 0 && bytes.AsSpan(end).ContainsAnyExcept(" \t\r\n"u8);
        }

        if (other)
        {
            res.Add(FixAction.Kept, "other-text", "Everything else in the file is carried into the new one unchanged; only the one key is replaced.");
        }

        return res;
    }

    // The key is the type name and the base64 blob after it on the first line; the options before them and the comment after them stay as they are.
    private static byte[] ReplaceKeyInLine(string path, byte[] file, SshPublicKey old, byte[] replacement)
    {
        ReadOnlySpan<byte> data = file;
        int end = data.IndexOf((byte)'\n');
        ReadOnlySpan<byte> line = end < 0 ? data : data[..end];
        string[] fresh = Encoding.ASCII.GetString(replacement).TrimEnd('\n').Split(' ', 3);
        byte[] type = Encoding.ASCII.GetBytes(old.TypeName);
        // Read again one character to a byte, so that options holding bytes that are not UTF-8 are found as they stand and kept.
        int bom = line.StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
        byte[] options = SshPublicKey.TryParseAuthorizedKey(Encoding.Latin1.GetString(line[bom..]).Trim(' ', '\t', '\r'), out SshPublicKey? asWritten)
            ? Encoding.Latin1.GetBytes(asWritten!.Options ?? string.Empty)
            : Encoding.UTF8.GetBytes(old.Options ?? string.Empty);
        for (int at = options.Length == 0 ? 0 : Math.Max(0, line.IndexOf(options)) + options.Length; at < line.Length; at++)
        {
            if (!line[at..].StartsWith(type))
            {
                continue;
            }

            int from = at + type.Length;
            while (from < line.Length && line[from] is (byte)' ' or (byte)'\t')
            {
                from++;
            }

            int to = from;
            while (to < line.Length && line[to] is not ((byte)' ' or (byte)'\t' or (byte)'\r'))
            {
                to++;
            }

            var blob = new byte[to - from];
            if (from > at + type.Length && Convert.TryFromBase64String(Encoding.ASCII.GetString(line[from..to]), blob, out int n) && blob.AsSpan(0, n).SequenceEqual(old.Blob.Span))
            {
                return [.. data[..at], .. Encoding.ASCII.GetBytes(fresh[0] + " " + fresh[1]), .. data[to..]];
            }
        }

        throw new FixException(FixFailure.UnsupportedInput, $"'{path}': the key cannot be replaced where it stands without changing the rest of the line.");
    }

    private static byte[] ReadSmall(string path)
    {
        var info = new FileInfo(path);
        return info.Length > MaxSmallFile
            ? throw new FixException(FixFailure.UnsupportedInput, $"'{path}' is larger than {MaxSmallFile >> 20} MiB, more than this fix reads into memory.")
            : File.ReadAllBytes(path);
    }
}
