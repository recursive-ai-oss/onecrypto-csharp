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
                FixTarget target = r.Target is { Kind: not FixTargetKind.Same } t ? t : DefaultFor(old, r.Preset);
                using AuthorityScope? scope = LoadAuthority(r);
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
                FixTarget target = r.Target is { IsSignature: true } t ? t : SignatureDefault(r);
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
                FixTarget target = r.Target is { Kind: not FixTargetKind.Same } t ? t : SignatureDefault(r);
                using FixKey key = FixKeys.Generate(target);
                var res = new FixResult("reissue") { Style = NameStyle.Key };
                res.AddFile("private-key", Encoding.ASCII.GetBytes(key.ToPem()), $"A new {target.Name} private key (unencrypted PKCS #8) to replace the {items.PrivateKeys[0].Algorithm} key.");
                res.Add(FixAction.Kept, "old-key", "The old key is unchanged. Certificates issued for it still name the old key; reissue them to move to the new one.");
                return res;
            }

            return null;
        }
    }

    private static FixTarget SignatureDefault(FixRequest r) => r.Preset == FixPreset.Cnsa2 ? FixTarget.MlDsa87 : FixTarget.MlDsa65;

    private static FixTarget DefaultFor(Certificate old, FixPreset preset)
    {
        KeyUsages ku = old.KeyUsage?.Usages ?? KeyUsages.None;
        bool encryption = ku != KeyUsages.None && (ku & (KeyUsages.DigitalSignature | KeyUsages.NonRepudiation | KeyUsages.KeyCertSign | KeyUsages.CrlSign)) == 0;
        return preset == FixPreset.Cnsa2 ? (encryption ? FixTarget.MlKem1024 : FixTarget.MlDsa87) : encryption ? FixTarget.X25519MlKem768 : FixTarget.MlDsa65;
    }

    private sealed class AuthorityScope(CertificateAuthority authority, LoadedItems keys) : IDisposable
    {
        public CertificateAuthority Authority { get; } = authority;

        public void Dispose() => keys.Dispose();
    }

    // The CA's signer uses the loaded key, so the key stays alive until the scope is disposed.
    private static AuthorityScope? LoadAuthority(FixRequest r)
    {
        if (r.CaCertificate is null && r.CaKey is null)
        {
            return null;
        }

        if (r.CaCertificate is null || r.CaKey is null)
        {
            throw new FixException(FixFailure.MissingInput, "Issuing needs both --ca (the CA certificate) and --ca-key (its private key).");
        }

        Certificate cert = LoadCertificate(r.CaCertificate, r);
        LoadedItems keyItems = Crypto.Load(r.CaKey, r.Password);
        ISigningKey? signing = keyItems.PrivateKeys.FirstOrDefault(static p => p.Signing is not null)?.Signing;
        if (signing is null)
        {
            keyItems.Dispose();
            throw new FixException(FixFailure.MissingInput, $"'{r.CaKey}' holds no signing key.");
        }

        return new AuthorityScope(new CertificateAuthority(cert, X509Signer.FromKey(signing), new CertificateAuthorityOptions { Policy = r.Policy ?? CryptoPolicy.Standard }), keyItems);
    }

    private static Certificate LoadCertificate(string path, FixRequest r)
    {
        using LoadedItems items = Crypto.Load(path, r.Password);
        return items.Certificates.Count > 0 ? items.Certificates[0] : throw new FixException(FixFailure.MissingInput, $"'{path}' holds no certificate.");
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

    private static FixResult? ReSign(FixRequest r)
    {
        if (!TryCmsBytes(r.Path, out byte[] der, out string? label) || !SignedData.TryParse(der, out SignedData? old, null) || old is null)
        {
            return null;
        }

        FixTarget target = r.Target is { IsSignature: true } t ? t : SignatureDefault(r);
        var notes = new FixResult("re-sign");
        Certificate? signerCert;
        FixKey? generated = null;
        ISigningKey? key;
        LoadedItems? keyItems = null;
        try
        {
            if (r.SignerCertificate is not null && r.SignerKey is not null)
            {
                signerCert = LoadCertificate(r.SignerCertificate, r);
                keyItems = Crypto.Load(r.SignerKey, r.Password);
                key = keyItems.PrivateKeys.FirstOrDefault(static p => p.Signing is not null)?.Signing
                    ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' holds no signing key.");
            }
            else if (r.SignerCertificate is null && r.SignerKey is null)
            {
                // No signer given: make a new key and certificate for the old signer's subject (issued by the CA when one is supplied), so the signature can move in one command.
                Certificate prior = old.Certificates.FirstOrDefault(static c => c.BasicConstraints?.IsCA != true)
                    ?? throw new FixException(FixFailure.MissingInput, "The message carries no signer certificate to take the subject from; give --signer-cert and --signer-key.");
                generated = FixKeys.Generate(target);
                using AuthorityScope? scope = LoadAuthority(r);
                CertificateAuthority? ca = scope?.Authority;
                FixResult issued = CertificateFix.Reissue(prior, target, new ReissueOptions { Authority = ca, Now = r.Now, Policy = r.Policy, Key = generated });
                signerCert = Certificate.FromPem(Encoding.ASCII.GetString(issued.Files["certificate"]));
                key = generated.Signing!;
                notes.AddFile("signer-private-key", issued.Files["private-key"], $"The new {target.Name} signing key.");
                notes.AddFile("signer-certificate", issued.Files["certificate"], ca is null
                    ? "Its certificate, self-signed: whoever verifies the new signature has to trust it directly or be given a CA-issued one."
                    : $"Its certificate, issued by '{ca.Certificate.Subject}'.");
            }
            else
            {
                throw new FixException(FixFailure.MissingInput, "Give both --signer-cert and --signer-key, or neither.");
            }

            ReadOnlyMemory<byte> detached = default;
            if (!old.HasEncapsulatedContent)
            {
                detached = r.DetachedContent is null
                    ? throw new FixException(FixFailure.MissingInput, "The signature is detached; give the signed content with --content.")
                    : File.ReadAllBytes(r.DetachedContent);
            }

            FixResult res = CmsFix.ReSign(der, signerCert, key, new ReSignOptions
            {
                Now = r.Now,
                DetachedContent = detached,
                Replace = r.Replace,
                Force = r.Force,
                ForceReason = r.ForceReason,
                Policy = r.Policy,
                SignatureTimestamp = r.SignatureTimestamp,
            });
            foreach (FixItem i in notes.Items)
            {
                res.Add(i.Action, i.Artefact, i.Description);
            }

            foreach ((string role, byte[] file) in notes.Files)
            {
                res.AddFile2(role, file);
            }

            if (label is not null)
            {
                res.ReplaceFile("message", Encoding.ASCII.GetBytes(PemCodec.Write(label, res.Files["message"])));
            }

            return res;
        }
        finally
        {
            generated?.Dispose();
            keyItems?.Dispose();
        }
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

        var recipients = r.Recipients.Select(p => LoadCertificate(p, r)).ToList();
        Certificate? decCert = r.DecryptionCertificate is null ? null : LoadCertificate(r.DecryptionCertificate, r);
        using LoadedItems keyItems = Crypto.Load(r.DecryptionKey, r.Password);
        IKey? ik = keyItems.PrivateKeys.Select(static p => (IKey?)p.Decryption ?? p.Agreement).FirstOrDefault(static k => k is not null);
        if (ik is null)
        {
            throw new FixException(FixFailure.MissingInput, $"'{r.DecryptionKey}' holds no key that can decrypt.");
        }

        using CmsDecryptionKey key = CmsDecryptionKey.FromKey(ik, decCert);
        var options = new ReEncryptOptions { Policy = r.Policy, ReferenceTime = r.Now };
        string outPath = FixWriter.PathFor(r, "message", NameStyle.Default);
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
                File.WriteAllBytes(tmp, Encoding.ASCII.GetBytes(PemCodec.Write(label, output.ToArray())));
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
        string text = Encoding.UTF8.GetString(bytes);
        SshPublicKey? old = null;
        string? comment = null;
        if (text.Contains("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
        {
            try
            {
                SshPrivateKey file = SshPrivateKey.FromPem(text);
                old = file.PublicKey;

                // The comment lives in the private section: readable when the key is unprotected or the passphrase is known.
                if (file.TryOpen(r.Password?.Invoke(r.Path) ?? string.Empty, out SshPrivateKeyContents? contents, null) == PkcsStatus.Ok && contents is not null)
                {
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

        FixResult res = SshFix.Rotate(old!, r.Target is { Kind: not FixTargetKind.Same } t ? t : FixTarget.Ed25519, r.NewPassphrase ?? string.Empty, comment);
        res.Style = NameStyle.Ssh;
        return res;
    }

    private static byte[] ReadSmall(string path)
    {
        var info = new FileInfo(path);
        return info.Length > MaxSmallFile
            ? throw new FixException(FixFailure.UnsupportedInput, $"'{path}' is larger than {MaxSmallFile >> 20} MiB, more than this fix reads into memory.")
            : File.ReadAllBytes(path);
    }
}
