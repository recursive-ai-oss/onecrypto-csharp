using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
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
        if (request.Verb == FixVerb.ReSign && kind is Kind.Cleartext or Kind.Message && request.DetachedContent is not null)
        {
            // Both forms are signed over what they carry, which is not what the caller named.
            throw new FixException(FixFailure.InvalidOriginal, $"'{request.Path}': The message carries content of its own, so the content you gave would not be what is signed. Nothing is signed. Give the detached signature of your content, or, to sign what the message carries, look at it and leave the content out (--content).");
        }

        try
        {
            result = (request.Verb, kind) switch
            {
                (FixVerb.ReEncrypt, Kind.Message) => ReEncrypt(request),
                (FixVerb.ReSign, Kind.Signature) => ReSignDetached(request),
                (FixVerb.ReSign, Kind.Cleartext) => ReSignCleartext(request),
                (FixVerb.ReSign, Kind.Message) => ReSignInline(request),
                (FixVerb.Rotate, Kind.Key) => Rotate(request),
                _ => null,
            };
        }
        catch (PgpException e)
        {
            throw Refused(request, e);
        }

        return result is not null;
    }

    // What the OpenPGP layer refuses is a refusal of the fix, with its own words; a policy refusal of a rotation says which target the policy takes.
    private static FixException Refused(FixRequest r, PgpException e)
    {
        bool policy = e.Failure == PgpFailure.PolicyViolation;
        string advice = policy && r.Verb == FixVerb.Rotate && r.Policy is { FipsMode: false }
            ? " To make a new key this policy accepts, rotate with --to ml-dsa-87."
            : string.Empty;
        return new FixException(policy ? FixFailure.UnsupportedTarget : FixFailure.UnsupportedInput, $"'{r.Path}': {e.Message} Nothing is written.{advice}", e);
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

        List<PgpCertificate> recipients = [.. r.Recipients.SelectMany(static p => Keys(p))];
        List<PgpCertificate> secrets = [.. Keys(r.DecryptionKey)];
        if (!secrets.Any(static s => s.HasSecretKeyMaterial))
        {
            throw new FixException(FixFailure.MissingInput, $"'{r.DecryptionKey}' holds no secret key.");
        }

        byte[][] passwords = r.Password?.Invoke(r.DecryptionKey) is { } pw ? [Encoding.UTF8.GetBytes(pw)] : [];
        CryptoPolicy policy = r.Policy ?? CryptoPolicy.Standard;
        string outPath = FixWriter.PathFor(r, "message", NameStyle.Default);
        bool armor = IsArmored(r.Path);
        BlockLayout? layout = armor ? Block(r.Path, "-----BEGIN PGP ") : null;
        if (!r.Apply)
        {
            return new FixResult("re-encrypt").Add(FixAction.Written, "message", $"Would re-encrypt to {recipients.Count} recipient certificate(s) as '{outPath}'. Nothing was decrypted.")
                .Add(FixAction.Skipped, "signatures", "Not looked at: a signature inside that names intended recipients (RFC 9580 §5.2.3.36) will show as made for someone else to new recipients it does not name. Verify the message before re-encrypting it, and keep the original.");
        }

        if (File.Exists(outPath))
        {
            throw new FixException(FixFailure.MissingInput, $"'{outPath}' already exists and is not overwritten.");
        }

        // Looked at before anything is written, so that the report can say what the new encryption does to the signatures inside.
        int? unnamed = UnnamedRecipients(r.Path, new PgpReadOptions { Now = r.Now, SecretKeys = secrets, KeyPasswords = passwords, Policy = policy }, recipients);
        string tmp = outPath + ".partial";
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        PgpReadResult? read = null;
        PgpWriteResult? wrote = null;
        try
        {
            using var pipe = new BoundedPipe(1 << 20);
            Exception? failure = null;
            var readOptions = new PgpReadOptions { Now = r.Now, SecretKeys = secrets, KeyPasswords = passwords, Policy = policy, RawInnerPackets = true };
            var writeOptions = new PgpWriteOptions { Now = r.Now, Recipients = recipients, Armor = armor, Policy = policy, InnerIsPacketStream = true };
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
                    // An armored file is written back with its one block replaced and everything else as it was.
                    if (layout is { } before)
                    {
                        CopyRange(r.Path, 0, before.Start, output);
                    }

                    wrote = PgpMessageWriter.Write(pipe.Reader, output, writeOptions);
                    if (layout is { } after)
                    {
                        CopyRange(r.Path, after.End, long.MaxValue, output);
                    }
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
        // The packets inside the encryption layer are carried over as they were: signed-and-encrypted messages stay signed. A signature that names intended
        // recipients (RFC 9580 §5.2.3.36) holds only for those it names, whatever the message is now encrypted to.
        res.Add(FixAction.Kept, "inner-message", "Everything inside the encryption layer (one-pass signatures, literal data, signatures, compression) is carried over unchanged; only the encryption packets are new.");
        if (unnamed is null)
        {
            res.Add(FixAction.Skipped, "signatures", "The signatures inside could not be looked at. One that names intended recipients (RFC 9580 §5.2.3.36) shows as made for someone else to a recipient it does not name.");
        }
        else if (unnamed > 0)
        {
            res.Add(FixAction.Skipped, "signatures", $"A signature inside names intended recipients, and {unnamed} of the {recipients.Count} new recipient certificate(s) are not among them: to those it shows as made for someone else (RFC 9580 §5.2.3.36). Keep the original, which is where it verifies.");
        }

        res.StreamedPaths.Add(outPath);
        return res;
    }

    // How many of the new recipients some signature in the message does not name; null when the message could not be read here (the copy then says why, if it
    // cannot be read either). No certificate is given, so nothing is verified: only the signed statement of whom it is for is looked at.
    private static int? UnnamedRecipients(string path, PgpReadOptions options, IReadOnlyList<PgpCertificate> recipients)
    {
        try
        {
            using FileStream input = File.OpenRead(path);
            PgpReadResult read = PgpMessageReader.Read(input, null, options);
            return recipients.Count(c => read.Signatures.Any(s => !SignatureChecker.MeantFor(s.Signature, [c.Fingerprint])));
        }
        catch (PgpException)
        {
            return null;
        }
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
        BlockLayout? layout = IsArmored(r.Path) ? Block(r.Path, "-----BEGIN PGP ") : null;
        var res = new FixResult("re-sign");
        VerifyOriginal(r, res, read =>
        {
            // Closed before the original is replaced or the content is touched: Windows refuses to rewrite an open file.
            using FileStream original = File.OpenRead(r.DetachedContent);
            return PgpMessageReader.VerifyDetached(original, new MemoryStream(old), read);
        });
        using PgpSecretKey signer = LoadSigner(r);
        using var sig = new MemoryStream();
        using FileStream content = File.OpenRead(r.DetachedContent);
        PgpMessageWriter.SignDetached(content, sig, new PgpWriteOptions { Now = r.Now, Signers = [signer], Armor = IsArmored(r.Path), Policy = r.Policy ?? CryptoPolicy.Standard });
        byte[] fresh = sig.ToArray();
        if (r.Replace)
        {
            res.AddFile("message", layout?.Replace(old, fresh) ?? fresh, "A new signature over the content, replacing the old one.");
            res.Add(FixAction.Skipped, "old-signature", "Removed: the original signature is not in the output (--replace).");
            return res;
        }

        // A signature file may hold several signatures (RFC 9580 §10.3.2.1); the old packets come first, then the new.
        byte[] oldBinary = IsArmored(r.Path) ? Packets.Armor.Decode(old).Data : old;
        byte[] newBinary = IsArmored(r.Path) ? Packets.Armor.Decode(fresh).Data : fresh;
        byte[] both = [.. oldBinary, .. newBinary];
        res.AddFile("message", layout?.Replace(old, Encoding.ASCII.GetBytes(Packets.Armor.Encode(Packets.ArmorKind.Signature, both))) ?? both, "The old signature with a new one beside it, over the same content.");
        res.Add(FixAction.Kept, "old-signature", "The original signature is copied unchanged beside the new one.");
        return res;
    }

    private const string CleartextBegin = "-----BEGIN PGP SIGNED MESSAGE-----";
    private const string SignatureBegin = "-----BEGIN PGP SIGNATURE-----";

    private static FixResult ReSignCleartext(FixRequest r)
    {
        byte[] file = File.ReadAllBytes(r.Path);
        var res = new FixResult("re-sign");
        using var text = new MemoryStream();
        CleartextLayout old = CleartextLayout.Of(r.Path, file);
        VerifyOriginal(r, res, read => PgpMessageReader.VerifyCleartext(new MemoryStream(file, false), text, read));
        using PgpSecretKey signer = LoadSigner(r);
        var options = new PgpWriteOptions { Now = r.Now, Signers = [signer], Policy = r.Policy ?? CryptoPolicy.Standard };

        // The verified text has no final line ending, and the writer takes the last one it is given as the separator before the signature (RFC 9580 §7.1):
        // without one of its own, a text that ends in an empty line would lose it.
        text.Seek(0, SeekOrigin.End);
        text.WriteByte((byte)'\n');
        text.Position = 0;
        using var output = new MemoryStream();
        PgpMessageWriter.SignCleartext(text, output, options);
        byte[] fresh = output.ToArray();
        CleartextLayout signed = CleartextLayout.Of(r.Path, fresh);

        // Only the Hash header and the signature block are new; the text and everything after the signature stay as they were.
        byte[] result =
        [
            .. file.AsSpan(0, old.HeadersStart),
            .. fresh.AsSpan(signed.HeadersStart, signed.HeadersEnd - signed.HeadersStart),
            .. file.AsSpan(old.HeadersEnd, old.SignatureStart - old.HeadersEnd),
            .. fresh.AsSpan(signed.SignatureStart, signed.SignatureEnd - signed.SignatureStart),
            .. file.AsSpan(old.SignatureEnd),
        ];

        // Fail closed: what is handed back verifies under the new key.
        PgpCertificate own = Keys(r.SignerKey!).First(static c => c.HasSecretKeyMaterial);
        PgpReadResult after = PgpMessageReader.VerifyCleartext(new MemoryStream(result, false), null, new PgpReadOptions { Now = r.Now, Certificates = [own], Policy = options.Policy });
        if (after.Signatures.Count == 0 || !after.Signatures.All(static s => s.IsValid))
        {
            throw new FixException(FixFailure.InvalidOriginal, $"'{r.Path}': the new signature does not verify over the text as the file holds it, so nothing is written.");
        }

        res.AddFile("message", result, "The text signed again with the new key (a cleartext message carries one signature set; the old one is replaced).");
        res.Add(FixAction.Skipped, "old-signature", "A cleartext signed message holds one set of signatures, so the old one is not kept in the same file.");
        return res;
    }

    // Where the parts of a cleartext signed message stand (RFC 9580 §7): the armor headers, the text and the signature block.
    private readonly record struct CleartextLayout(int HeadersStart, int HeadersEnd, int SignatureStart, int SignatureEnd)
    {
        public static CleartextLayout Of(string path, byte[] file)
        {
            BlockLayout signature = BlockLayout.Find(file, SignatureBegin)
                ?? throw new FixException(FixFailure.InvalidOriginal, $"'{path}': The original could not be read as a signed message: it has no whole signature block.");
            signature.Require(path, static other => other != "PGP SIGNED MESSAGE" && (other.StartsWith("PGP ", StringComparison.Ordinal) || other.Contains("PRIVATE KEY", StringComparison.Ordinal)));
            if (signature.OtherBlocks.Count(static o => o == "PGP SIGNED MESSAGE") != 1)
            {
                throw new FixException(FixFailure.UnsupportedInput, $"'{path}' does not hold exactly one cleartext signed message. Nothing is written: put the message to fix in a file of its own.");
            }

            int at = 0, headers = -1;
            while (at < signature.Start)
            {
                int length = file.AsSpan(at).IndexOf((byte)'\n');
                int next = length < 0 ? file.Length : at + length + 1;
                ReadOnlySpan<byte> line = file.AsSpan(at, next - at).TrimEnd(" \t\r\n"u8);
                if (headers < 0 && line.SequenceEqual("-----BEGIN PGP SIGNED MESSAGE-----"u8))
                {
                    headers = next;
                }
                else if (headers >= 0 && line.IsEmpty)
                {
                    return new CleartextLayout(headers, at, (int)signature.Start, (int)signature.End);
                }

                at = next;
            }

            throw new FixException(FixFailure.InvalidOriginal, $"'{path}': The original could not be read as a signed message: its header is not closed.");
        }
    }

    private static FixResult ReSignInline(FixRequest r)
    {
        byte[] file = File.ReadAllBytes(r.Path);
        bool armor = IsArmored(r.Path);
        BlockLayout? layout = armor ? Block(r.Path, "-----BEGIN PGP ") : null;
        var res = new FixResult("re-sign");
        using var content = new MemoryStream();
        PgpReadResult original = VerifyOriginal(r, res, read => PgpMessageReader.ReadSigned(new MemoryStream(file, false), content, read));
        using PgpSecretKey signer = LoadSigner(r);
        using var output = new MemoryStream();
        content.Position = 0;
        var options = new PgpWriteOptions
        {
            Now = r.Now,
            Signers = [signer],
            Armor = armor,
            Policy = r.Policy ?? CryptoPolicy.Standard,
            FileName = original.LiteralFileName,
            LiteralDate = original.LiteralDate,
        };
        PgpMessageWriter.Write(content, output, options);
        byte[] fresh = output.ToArray();
        res.AddFile("message", layout?.Replace(file, fresh) ?? fresh, "The content signed again with the new key as an inline-signed message (the old signature is replaced).");
        res.Add(FixAction.Skipped, "old-signature", "An inline-signed message is rewritten with the new signature only.");
        return res;
    }

    // The one armor block of a file that is written back; a second one would have to be carried over unread, or lost.
    private static BlockLayout Block(string path, string begin)
    {
        using FileStream file = File.OpenRead(path);
        BlockLayout layout = BlockLayout.Find(file, begin)
            ?? throw new FixException(FixFailure.UnsupportedInput, $"'{path}' holds no whole armored block.");
        return layout.Require(path, static other => other.StartsWith("PGP ", StringComparison.Ordinal) || other.Contains("PRIVATE KEY", StringComparison.Ordinal));
    }

    private static void CopyRange(string path, long from, long to, Stream output)
    {
        using FileStream input = File.OpenRead(path);
        input.Position = from;
        var buffer = new byte[64 * 1024];
        long left = to - from;
        int n;
        while (left > 0 && (n = input.Read(buffer, 0, (int)Math.Min(buffer.Length, left))) > 0)
        {
            output.Write(buffer, 0, n);
            left -= n;
        }
    }

    private static IReadOnlyList<PgpCertificate> Keys(string path) => PgpCertificate.ParseAll(File.ReadAllBytes(path));

    // Every signature must be good under a certificate the caller supplied: those of --verify-cert, and the signing key's own. A signature that verifies under a key read
    // from anywhere else says nothing about whose content this is.
    private static PgpReadResult VerifyOriginal(FixRequest r, FixResult res, Func<PgpReadOptions, PgpReadResult> verify)
    {
        List<PgpCertificate> certs = [.. r.VerifyCertificates.SelectMany(p => VerifyCertificates(p, r))];
        bool named = certs.Count > 0;
        if (r.SignerKey is not null && Keys(r.SignerKey).FirstOrDefault(static c => c.HasSecretKeyMaterial) is { } own)
        {
            certs.Add(own);
        }

        PgpReadResult rr;
        try
        {
            rr = verify(new PgpReadOptions { Now = r.Now, Certificates = certs, Policy = r.Policy ?? CryptoPolicy.Standard });
        }
        catch (PgpException e)
        {
            throw new FixException(FixFailure.InvalidOriginal, $"'{r.Path}': The original could not be read as a signed message: {e.Message}", e);
        }

        // A signature that cannot be read is one nobody can vouch for, and writing the file again would replace it with the others.
        int unread = rr.SignaturePackets - rr.Signatures.Count;
        if (unread <= 0 && rr.Signatures.Count > 0 && rr.Signatures.All(static s => s.IsValid))
        {
            return rr;
        }

        List<string> problems = [.. rr.Signatures.Where(static s => !s.IsValid).Select(static s => $"{SignerName(s)}: {s.Status}" + (s.Reasons.Count > 0 ? ", " + s.Reasons[0] : string.Empty))];
        if (unread > 0)
        {
            problems.Add($"{unread} signature(s) of a version this library does not read");
        }

        string why = problems.Count == 0 ? "it carries no signature" : string.Join("; ", problems);
        if (!r.Force)
        {
            const string How = "Give the certificate of each signer you vouch for with --verify-cert (VerifyCertificates), or force with a reason (--force).";
            throw new FixException(
                named ? FixFailure.InvalidOriginal : FixFailure.MissingInput,
                $"'{r.Path}': The original has a signature that does not verify against your certificates, so it is not re-signed: {why}. {How}");
        }

        if (string.IsNullOrWhiteSpace(r.ForceReason))
        {
            throw new FixException(FixFailure.MissingInput, "Re-signing an original that does not verify needs a stated reason.");
        }

        res.Add(FixAction.Skipped, "original-check", $"Forced. The original did not verify ({why}). Reason given: {r.ForceReason}");
        return rr;
    }

    // One --verify-cert list serves a batch of both kinds: an X.509 file is left to the CMS and PDF fixes, anything else must hold OpenPGP certificates.
    private static IReadOnlyList<PgpCertificate> VerifyCertificates(string path, FixRequest r)
    {
        byte[] data = File.ReadAllBytes(path);
        string problem = "it holds none";
        try
        {
            IReadOnlyList<PgpCertificate> found = PgpCertificate.ParseAll(data);
            if (found.Count > 0)
            {
                return found;
            }
        }
        catch (OpenPgpParseException e)
        {
            problem = e.Message;
        }

        if (Crypto.TryLoad(data, out LoadedItems? items, out CryptoLoadException? error, r.Password) && items is not null)
        {
            using (items)
            {
                if (items.Certificates.Count > 0)
                {
                    return [];
                }
            }
        }
        else if (error?.Error is CryptoLoadError.WrongPasswordOrCorrupt or CryptoLoadError.PasswordRequired)
        {
            // A protected PKCS #12 file, which is the other kind; its password is not this fix's.
            return [];
        }

        throw new FixException(FixFailure.MissingInput, $"'{path}' (--verify-cert) holds no certificate that can be read: {problem}");
    }

    private static string SignerName(PgpSignatureResult s) =>
        s.Signer is { } k ? $"\"{k.Certificate.UserIds.FirstOrDefault()}\", fingerprint {Convert.ToHexString(k.Certificate.Fingerprint)}"
        : s.Signature.IssuerFingerprint is { } f ? $"unknown signer, fingerprint {Convert.ToHexString(f.Span[1..])}"
        : s.Signature.IssuerKeyId is { } id ? $"unknown signer, key ID {Convert.ToHexString(id.Span)}"
        : "unknown signer";

    private static PgpSecretKey LoadSigner(FixRequest r)
    {
        if (r.SignerKey is null)
        {
            throw new FixException(FixFailure.MissingInput, "Give the OpenPGP secret key that signs now: --signer-key. To make a new key first, run 'onecrypto fix rotate' on the old one.");
        }

        IReadOnlyList<PgpCertificate> held = Keys(r.SignerKey);
        PgpCertificate cert = held.FirstOrDefault(static c => c.HasSecretKeyMaterial)
            ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' holds no secret key.");
        PgpKey key = cert.FindSigningKey(r.Now, new PgpCertificateSet(held)) ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' has no key that can sign at {r.Now:u}.");
        byte[][] passwords = r.Password?.Invoke(r.SignerKey) is { } pw ? [Encoding.UTF8.GetBytes(pw)] : [];
        return PgpSecretKey.TryUnlock(key, passwords, out PgpSecretKey? unlocked) && unlocked is not null
            ? unlocked
            : throw new FixException(FixFailure.MissingInput, $"The key in '{r.SignerKey}' is protected; give its passphrase with --password-file.");
    }

    // ---- rotate ----

    // A post-quantum encryption subkey is added to the existing key (RFC 9980 appendix A.2), so the identity, its certifications and its signing key stay. A signature
    // target (ml-dsa-*) cannot be added to a key that people have certified: it makes a new key, certified by the old one, and writes the old key's revocation certificate
    // without applying it, because revoking is the owner's decision (RFC 9580 §5.2.3.31, §10.1.2).
    private static FixResult Rotate(FixRequest r)
    {
        FixTarget target = r.Target is { Kind: not FixTargetKind.Same } t ? t : FixTarget.DefaultEncryption(r.Policy ?? CryptoPolicy.Standard) is { Kind: FixTargetKind.MlKem1024 } ? FixTarget.X448MlKem1024 : FixTarget.X25519MlKem768;
        IReadOnlyList<PgpCertificate> held = Keys(r.Path);
        PgpCertificate cert = held.FirstOrDefault(static c => c.HasSecretKeyMaterial)
            ?? throw new FixException(FixFailure.MissingInput, $"'{r.Path}' holds no secret key; rotating needs it to sign the change.");
        byte[][] passwords = r.Password?.Invoke(r.Path) is { } pw ? [Encoding.UTF8.GetBytes(pw)] : [];
        bool armor = IsArmored(r.Path);
        CryptoPolicy policy = r.Policy ?? CryptoPolicy.Standard;
        if (!PgpSecretKey.TryUnlock(cert.Primary, passwords, out PgpSecretKey? primary) || primary is null)
        {
            throw new FixException(FixFailure.MissingInput, "The secret key is protected; give its passphrase with --password-file.");
        }

        // Protected when a secret part is encrypted (RFC 9580 §5.5.3); GnuPG's private-use string-to-key types mark stubs and unencrypted composite keys.
        bool locked = cert.Keys.Any(static k => k.Packet is SecretKeyPacket { Protection: { IsProtected: true } p } && p.S2k is not { TypeId: (byte)S2kType.GnuExtension });
        (bool Protected, string? Passphrase) oldKey = (locked, locked && passwords.Length > 0 ? r.Password!.Invoke(r.Path) : null);
        using (primary)
        {
            var res = new FixResult("rotate") { Style = NameStyle.Key };
            if (target.Kind is FixTargetKind.X25519MlKem768 or FixTargetKind.X448MlKem1024 or FixTargetKind.MlKem768 or FixTargetKind.MlKem1024)
            {
                if (cert.Keys.Any(static k => k.Algorithm is PublicKeyAlgorithm.MlKem768X25519 or PublicKeyAlgorithm.MlKem1024X448))
                {
                    res.Add(FixAction.Skipped, "subkey", "The key already has a post-quantum encryption subkey.");
                    return res;
                }

                // The key file is written back: it has to hold this one key, and the rewrite has to keep every packet of it.
                if (held.Count > 1)
                {
                    throw new FixException(FixFailure.UnsupportedInput, $"'{r.Path}' holds {held.Count} keys, and only one would be carried into the new file. Nothing is written: put the key to rotate in a file of its own.");
                }

                string? passphrase = FixKeyProtection.Choose(r, oldKey);
                BlockLayout? layout = armor ? Block(r.Path, "-----BEGIN PGP ") : null;
                byte[] file = File.ReadAllBytes(r.Path);
                PgpCertificate updated = PgpKeyEditor.AddSubkey(cert, primary, PgpSubkeyKind.PostQuantumEncryption, r.Now, null, // An unprotected key given a password anyway protects the new subkey with it.
                    oldKey.Passphrase is not null || (!locked && passphrase is null && passwords.Length > 0) ? passwords[0] : null, policy);
                PgpKey added = updated.Keys[^1];
                RequireKept(r.Path, armor ? Packets.Armor.Decode(file).Data : file, updated.Export());
                // A new passphrase covers the whole file, the old secret parts included.
                if (passphrase is not null && passphrase != oldKey.Passphrase)
                {
                    updated = Protect(updated, passwords, passphrase, policy);
                }

                res.AddFile("private-key", layout?.Replace(file, updated.Export(true)) ?? updated.Export(), $"The same key with a post-quantum encryption subkey added ({(added.Algorithm == PublicKeyAlgorithm.MlKem1024X448 ? "ML-KEM-1024 + X448" : "ML-KEM-768 + X25519")}, RFC 9980). Identity, certifications and the signing key are unchanged.");
                if (passphrase is null && !locked && passwords.Length == 0)
                {
                    FixKeyProtection.NoteClear(res);
                }

                res.AddFile("public-key", updated.ExportPublic(armor), "Its public certificate: publish this one (keyserver, WKD, mail) so senders can encrypt to the new subkey.");
                res.Add(FixAction.Kept, "old-key", "The old key file is unchanged, and the old encryption subkey stays usable for messages already sent to it.");
                res.Add(FixAction.Skipped, "signatures", "The signing key is not changed: OpenPGP signatures on the key itself stay classical here. Use a signature target (ml-dsa-65) to make a new key with a post-quantum signing key.");
                return res;
            }

            if (target.Kind is FixTargetKind.MlDsa65 or FixTargetKind.MlDsa87)
            {
                string? passphrase = FixKeyProtection.Choose(r, oldKey);
                string[] ids = [.. cert.UserIds];
                PgpCertificate fresh = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions
                {
                    Now = r.Now,
                    UserIds = ids,
                    Profile = target.Kind == FixTargetKind.MlDsa87 ? PgpKeyProfile.Rfc9980PqcHigh : PgpKeyProfile.Rfc9980Pqc,
                    Policy = policy,
                });
                PgpCertificate certified = fresh;
                foreach (string id in ids)
                {
                    certified = PgpKeyEditor.Certify(certified, id, primary, r.Now, null, true, policy);
                }

                if (passphrase is not null)
                {
                    certified = Protect(certified, [], passphrase, policy);
                }

                PgpCertificate revocation = PgpKeyEditor.CreateRevocationCertificate(cert, primary, PgpRevocationReason.Superseded, "Replaced by a post-quantum key", r.Now, policy);
                res.AddFile("private-key", certified.Export(armor), $"A new post-quantum key ({(target.Kind == FixTargetKind.MlDsa87 ? "ML-DSA-87 + Ed448, ML-KEM-1024 + X448" : "ML-DSA-65 + Ed25519, ML-KEM-768 + X25519")}, RFC 9980) with the same User IDs, certified by the old key so the old key's signers can trust it.");
                if (passphrase is null && !locked)
                {
                    FixKeyProtection.NoteClear(res);
                }

                res.AddFile("public-key", certified.ExportPublic(armor), "Its public certificate.");
                res.AddFile("revocation", revocation.ExportPublic(armor), "A revocation certificate for the old key, made but NOT applied: import it when everyone has the new key.");
                res.Add(FixAction.Kept, "old-key", "The old key file is unchanged and still valid.");
                return res;
            }

            throw new FixException(FixFailure.UnsupportedTarget, $"{target.Name} is not an OpenPGP key target. Use x25519-ml-kem-768 (add an encryption subkey), ml-dsa-65 or ml-dsa-87 (a new key).");
        }
    }

    private static PgpCertificate Protect(PgpCertificate key, IReadOnlyList<byte[]> oldPasswords, string passphrase, CryptoPolicy policy)
    {
        try
        {
            return PgpKeyEditor.SetPassword(key, oldPasswords, Encoding.UTF8.GetBytes(passphrase), policy);
        }
        catch (PgpException e)
        {
            throw new FixException(FixFailure.MissingInput, $"The new passphrase could not be set on the whole key: {e.Message}", e);
        }
    }

    // Every packet of the old file is in the new one, byte for byte and in order. A Marker packet says nothing (RFC 9580 §5.8).
    private static void RequireKept(string path, byte[] old, byte[] fresh)
    {
        using IEnumerator<Packet> next = PacketParser.ParseAll(fresh).GetEnumerator();
        foreach (Packet p in PacketParser.ParseAll(old).Where(static p => p is not MarkerPacket))
        {
            byte[] wanted = p.ToArray();
            bool found = false;
            while (!found && next.MoveNext())
            {
                found = next.Current.ToArray().AsSpan().SequenceEqual(wanted);
            }

            if (!found)
            {
                throw new FixException(FixFailure.UnsupportedInput, $"'{path}' holds data that rewriting the key would lose. Nothing is written.");
            }
        }
    }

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
