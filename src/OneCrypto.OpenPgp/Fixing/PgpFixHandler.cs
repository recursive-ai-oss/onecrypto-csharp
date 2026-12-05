using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.OpenPgp;

/// <summary>
/// The OpenPGP fixes: <c>re-encrypt</c> a message to new recipient certificates (RFC 9580 PKESK/SEIPD, RFC 9980 for post-quantum recipients), <c>re-sign</c> a detached,
/// cleartext or inline signature, and <c>rotate</c> a key.
/// </summary>
public sealed class PgpFixHandler : IFixHandler
{
    private const int MaxSmallFile = 64 << 20;

    private enum Kind
    {
        Unknown,
        Message,
        Signature,
        Cleartext,
        Key,
    }

    /// <inheritdoc/>
    public bool TryFix(FixRequest request, out FixResult? result)
    {
        ArgumentNullException.ThrowIfNull(request);
        result = null;
        if (request.Verb is not (FixVerb.ReEncrypt or FixVerb.ReSign or FixVerb.Rotate))
        {
            return false;
        }

        Kind kind = Sniff(request.Path);
        result = (request.Verb, kind) switch
        {
            (FixVerb.ReEncrypt, Kind.Message) => ReEncrypt(request),
            (FixVerb.ReSign, Kind.Signature) => ReSignDetached(request),
            (FixVerb.ReSign, Kind.Cleartext) => ReSignCleartext(request),
            (FixVerb.ReSign, Kind.Message) => ReSignInline(request),
            (FixVerb.Rotate, Kind.Key) => Rotate(request),
            _ => null,
        };
        return result is not null;
    }

    // ---- re-encrypt ----

    private static FixResult ReEncrypt(FixRequest r)
    {
        if (r.DecryptionKey is null)
        {
            throw new FixException(FixFailure.MissingInput, "Re-encrypting needs the OpenPGP secret key that opens the message: --key.");
        }

        if (r.Recipients.Count == 0)
        {
            throw new FixException(FixFailure.MissingInput, "Re-encrypting needs the new recipients' certificates: --recipient (once for each).");
        }

        List<PgpCertificate> recipients = [.. r.Recipients.SelectMany(p => PgpCertificate.ParseAll(File.ReadAllBytes(p)))];
        List<PgpCertificate> secrets = [.. PgpCertificate.ParseAll(File.ReadAllBytes(r.DecryptionKey))];
        if (!secrets.Any(static s => s.HasSecretKeyMaterial))
        {
            throw new FixException(FixFailure.MissingInput, $"'{r.DecryptionKey}' holds no secret key.");
        }

        byte[][] passwords = r.Password?.Invoke(r.DecryptionKey) is { } pw ? [Encoding.UTF8.GetBytes(pw)] : [];
        CryptoPolicy policy = r.Policy ?? CryptoPolicy.Standard;
        string outPath = FixWriter.PathFor(r, "message", NameStyle.Default);
        bool armor = IsArmored(r.Path);
        if (!r.Apply)
        {
            return new FixResult("re-encrypt").Add(FixAction.Written, "message", $"Would re-encrypt to {recipients.Count} recipient certificate(s) as '{outPath}'. Nothing was decrypted.");
        }

        if (File.Exists(outPath))
        {
            throw new FixException(FixFailure.MissingInput, $"'{outPath}' already exists and is not overwritten.");
        }

        string tmp = outPath + ".partial";
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        PgpReadResult? read = null;
        PgpWriteResult? wrote = null;
        try
        {
            using var pipe = new BoundedPipe(1 << 20);
            Exception? failure = null;
            var readOptions = new PgpReadOptions { Now = r.Now, SecretKeys = secrets, KeyPasswords = passwords, Policy = policy };
            var writeOptions = new PgpWriteOptions { Now = r.Now, Recipients = recipients, Armor = armor, Policy = policy };
            using FileStream input = File.OpenRead(r.Path);
            var producer = new Thread(() =>
            {
                try
                {
                    read = PgpMessageReader.Read(input, pipe.Writer, readOptions);
                    pipe.CompleteWriting(null);
                }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                    failure = e;
                    pipe.CompleteWriting(e);
                }
            })
            {
                IsBackground = true,
            };
            producer.Start();
            Exception? writeFailure = null;
            using (FileStream output = new(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
            {
                try
                {
                    wrote = PgpMessageWriter.Write(pipe.Reader, output, writeOptions);
                }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                    writeFailure = e;
                    pipe.Abandon();
                }
            }

            producer.Join();
            if (failure is not null)
            {
                throw Translate(failure);
            }

            if (writeFailure is not null)
            {
                throw new FixException(FixFailure.UnsupportedTarget, "The new message could not be written: " + writeFailure.Message, writeFailure);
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

        var res = new FixResult("re-encrypt");
        res.Add(FixAction.Written, "message", $"The content is encrypted again to {recipients.Count} recipient certificate(s) as {wrote!.Format}.");
        res.Add(FixAction.Kept, "old-message", "The original message is unchanged.");
        if (read!.Signatures.Count > 0)
        {
            res.Add(FixAction.Skipped, "signatures", $"The message carried {read.Signatures.Count} signature(s); they are not carried into the new message, which is not signed. Run 're-sign' on the content to sign it with a new key.");
        }

        res.StreamedPaths.Add(outPath);
        return res;
    }

    private static FixException Translate(Exception e) => e switch
    {
        PgpException p when p.Failure == PgpFailure.NoDecryptionKey => new FixException(FixFailure.WrongKey, "The key matches none of the message's recipients. Nothing was released.", e),
        PgpException p when p.Failure is PgpFailure.CannotDecrypt or PgpFailure.UnauthenticatedEncryption => new FixException(FixFailure.IntegrityFailure, "The message could not be decrypted or failed its integrity check. Nothing was released.", e),
        PgpException p when p.Failure == PgpFailure.KeyIsProtected => new FixException(FixFailure.MissingInput, "The secret key is protected: give its passphrase with --password-file.", e),
        FixException f => f,
        _ => new FixException(FixFailure.UnsupportedInput, "The original could not be opened: " + e.Message, e),
    };

    // ---- re-sign ----

    private static FixResult ReSignDetached(FixRequest r)
    {
        if (r.DetachedContent is null)
        {
            throw new FixException(FixFailure.MissingInput, "A detached signature is re-signed over its content: give it with --content.");
        }

        byte[] old = File.ReadAllBytes(r.Path);
        var res = new FixResult("re-sign");
        VerifyOriginal(r, res, read => PgpMessageReader.VerifyDetached(File.OpenRead(r.DetachedContent), new MemoryStream(old), read));
        using PgpSecretKey signer = LoadSigner(r);
        using var sig = new MemoryStream();
        using FileStream content = File.OpenRead(r.DetachedContent);
        PgpMessageWriter.SignDetached(content, sig, new PgpWriteOptions { Now = r.Now, Signers = [signer], Armor = IsArmored(r.Path), Policy = r.Policy ?? CryptoPolicy.Standard });
        byte[] fresh = sig.ToArray();
        if (r.Replace)
        {
            res.AddFile("message", fresh, "A new signature over the content, replacing the old one.");
            res.Add(FixAction.Skipped, "old-signature", "Removed: the original signature is not in the output (--replace).");
            return res;
        }

        // A signature file may hold several signatures (RFC 9580 §10.3.2.1); the old packets come first, then the new.
        byte[] oldBinary = IsArmored(r.Path) ? Packets.Armor.Decode(old).Data : old;
        byte[] newBinary = IsArmored(r.Path) ? Packets.Armor.Decode(fresh).Data : fresh;
        byte[] both = [.. oldBinary, .. newBinary];
        res.AddFile("message", IsArmored(r.Path) ? Encoding.ASCII.GetBytes(Packets.Armor.Encode(Packets.ArmorKind.Signature, both)) : both, "The old signature with a new one beside it, over the same content.");
        res.Add(FixAction.Kept, "old-signature", "The original signature is copied unchanged beside the new one.");
        return res;
    }

    private static FixResult ReSignCleartext(FixRequest r)
    {
        var res = new FixResult("re-sign");
        using var text = new MemoryStream();
        VerifyOriginal(r, res, read =>
        {
            using FileStream input = File.OpenRead(r.Path);
            return PgpMessageReader.VerifyCleartext(input, text, read);
        });
        using PgpSecretKey signer = LoadSigner(r);
        using var output = new MemoryStream();
        text.Position = 0;
        PgpMessageWriter.SignCleartext(text, output, new PgpWriteOptions { Now = r.Now, Signers = [signer], Policy = r.Policy ?? CryptoPolicy.Standard });
        res.AddFile("message", output.ToArray(), "The text signed again with the new key (a cleartext message carries one signature set; the old one is replaced).");
        res.Add(FixAction.Skipped, "old-signature", "A cleartext signed message holds one set of signatures, so the old one is not kept in the same file.");
        return res;
    }

    private static FixResult ReSignInline(FixRequest r)
    {
        var res = new FixResult("re-sign");
        using var content = new MemoryStream();
        VerifyOriginal(r, res, read =>
        {
            using FileStream input = File.OpenRead(r.Path);
            return PgpMessageReader.ReadSigned(input, content, read);
        });
        using PgpSecretKey signer = LoadSigner(r);
        using var output = new MemoryStream();
        content.Position = 0;
        PgpMessageWriter.Write(content, output, new PgpWriteOptions { Now = r.Now, Signers = [signer], Armor = IsArmored(r.Path), Policy = r.Policy ?? CryptoPolicy.Standard });
        res.AddFile("message", output.ToArray(), "The content signed again with the new key as an inline-signed message (the old signature is replaced).");
        res.Add(FixAction.Skipped, "old-signature", "An inline-signed message is rewritten with the new signature only.");
        return res;
    }

    private static void VerifyOriginal(FixRequest r, FixResult res, Func<PgpReadOptions, PgpReadResult> verify)
    {
        List<PgpCertificate> certs = [.. r.VerifyCertificates.SelectMany(p => PgpCertificate.ParseAll(File.ReadAllBytes(p)))];
        if (certs.Count == 0 && !r.Force)
        {
            throw new FixException(FixFailure.MissingInput, "The original signature is checked first: give the old signer's certificate with --verify-cert.");
        }

        PgpReadResult rr;
        try
        {
            rr = verify(new PgpReadOptions { Now = r.Now, Certificates = certs, Policy = r.Policy ?? CryptoPolicy.Standard });
        }
        catch (PgpException e)
        {
            throw new FixException(FixFailure.InvalidOriginal, "The original could not be read as a signed message: " + e.Message, e);
        }

        if (rr.HasValidSignature)
        {
            return;
        }

        string why = rr.Signatures.Count == 0 ? "it carries no signature" : string.Join("; ", rr.Signatures.Select(static s => s.Status + (s.Reasons.Count > 0 ? ": " + s.Reasons[0] : string.Empty)));
        if (!r.Force)
        {
            throw new FixException(FixFailure.InvalidOriginal, "The original signature does not verify, so it is not re-signed: " + why);
        }

        if (string.IsNullOrWhiteSpace(r.ForceReason))
        {
            throw new FixException(FixFailure.MissingInput, "Re-signing an original that does not verify needs a stated reason.");
        }

        res.Add(FixAction.Skipped, "original-check", $"Forced. The original did not verify ({why}). Reason given: {r.ForceReason}");
    }

    private static PgpSecretKey LoadSigner(FixRequest r)
    {
        if (r.SignerKey is null)
        {
            throw new FixException(FixFailure.MissingInput, "Give the OpenPGP secret key that signs now: --signer-key. To make a new key first, run 'onecrypto fix rotate' on the old one.");
        }

        PgpCertificate cert = PgpCertificate.ParseAll(File.ReadAllBytes(r.SignerKey)).FirstOrDefault(static c => c.HasSecretKeyMaterial)
            ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' holds no secret key.");
        PgpKey key = cert.FindSigningKey(r.Now) ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' has no key that can sign at {r.Now:u}.");
        byte[][] passwords = r.Password?.Invoke(r.SignerKey) is { } pw ? [Encoding.UTF8.GetBytes(pw)] : [];
        return PgpSecretKey.TryUnlock(key, passwords, out PgpSecretKey? unlocked) && unlocked is not null
            ? unlocked
            : throw new FixException(FixFailure.MissingInput, $"The key in '{r.SignerKey}' is protected; give its passphrase with --password-file.");
    }

    // ---- rotate ----

    private static FixResult Rotate(FixRequest r) =>
        throw new FixException(FixFailure.UnsupportedInput, $"Rotating the OpenPGP key '{r.Path}' is not available in this build.");

    // ---- sniffing ----

    private static bool IsArmored(string path)
    {
        using FileStream f = File.OpenRead(path);
        int b = f.ReadByte();
        return b >= 0 && Packets.Armor.LooksArmored((byte)b);
    }

    private static Kind Sniff(string path)
    {
        long length = new FileInfo(path).Length;
        if (length is 0 || length > MaxSmallFile && !LooksBinaryMessage(path))
        {
            return Kind.Unknown;
        }

        using FileStream f = File.OpenRead(path);
        Span<byte> head = stackalloc byte[128];
        int n = f.Read(head);
        head = head[..n];
        if (head.IsEmpty)
        {
            return Kind.Unknown;
        }

        if ((head[0] & 0x80) == 0)
        {
            string text = Encoding.ASCII.GetString(head).TrimStart();
            return text.StartsWith("-----BEGIN PGP MESSAGE", StringComparison.Ordinal) ? Kind.Message
                : text.StartsWith("-----BEGIN PGP SIGNATURE", StringComparison.Ordinal) ? Kind.Signature
                : text.StartsWith("-----BEGIN PGP SIGNED MESSAGE", StringComparison.Ordinal) ? Kind.Cleartext
                : text.StartsWith("-----BEGIN PGP PRIVATE KEY", StringComparison.Ordinal) || text.StartsWith("-----BEGIN PGP PUBLIC KEY", StringComparison.Ordinal) ? Kind.Key
                : Kind.Unknown;
        }

        int tag = (head[0] & 0x40) != 0 ? head[0] & 0x3F : (head[0] >> 2) & 0x0F;
        return tag switch
        {
            1 or 3 or 9 or 18 or 20 => Kind.Message,
            4 or 8 or 11 => Kind.Message,
            2 => Kind.Signature,
            5 or 6 or 7 or 14 => Kind.Key,
            _ => Kind.Unknown,
        };
    }

    private static bool LooksBinaryMessage(string path)
    {
        using FileStream f = File.OpenRead(path);
        int b = f.ReadByte();
        return b >= 0 && (b & 0x80) != 0;
    }
}
