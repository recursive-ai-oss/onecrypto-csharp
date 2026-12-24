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
        // The packets inside the encryption layer are carried over as they were: signed-and-encrypted messages stay signed, and the signatures still verify against the same keys.
        res.Add(FixAction.Kept, "inner-message", "Everything inside the encryption layer (one-pass signatures, literal data, signatures, compression) is carried over unchanged; only the encryption packets are new.");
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

    // Every signature must be good under a certificate the caller supplied: those of --verify-cert, and the signing key's own. A signature that verifies under a key read
    // from anywhere else says nothing about whose content this is.
    private static void VerifyOriginal(FixRequest r, FixResult res, Func<PgpReadOptions, PgpReadResult> verify)
    {
        List<PgpCertificate> certs = [.. r.VerifyCertificates.SelectMany(p => VerifyCertificates(p, r))];
        bool named = certs.Count > 0;
        if (r.SignerKey is not null && PgpCertificate.ParseAll(File.ReadAllBytes(r.SignerKey)).FirstOrDefault(static c => c.HasSecretKeyMaterial) is { } own)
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

        if (rr.Signatures.Count > 0 && rr.Signatures.All(static s => s.IsValid))
        {
            return;
        }

        string why = rr.Signatures.Count == 0 ? "it carries no signature" : string.Join("; ", rr.Signatures.Where(static s => !s.IsValid).Select(static s => $"{SignerName(s)}: {s.Status}" + (s.Reasons.Count > 0 ? ", " + s.Reasons[0] : string.Empty)));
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

        PgpCertificate cert = PgpCertificate.ParseAll(File.ReadAllBytes(r.SignerKey)).FirstOrDefault(static c => c.HasSecretKeyMaterial)
            ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' holds no secret key.");
        PgpKey key = cert.FindSigningKey(r.Now) ?? throw new FixException(FixFailure.MissingInput, $"'{r.SignerKey}' has no key that can sign at {r.Now:u}.");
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
        PgpCertificate cert = PgpCertificate.ParseAll(File.ReadAllBytes(r.Path)).FirstOrDefault(static c => c.HasSecretKeyMaterial)
            ?? throw new FixException(FixFailure.MissingInput, $"'{r.Path}' holds no secret key; rotating needs it to sign the change.");
        byte[][] passwords = r.Password?.Invoke(r.Path) is { } pw ? [Encoding.UTF8.GetBytes(pw)] : [];
        bool armor = IsArmored(r.Path);
        CryptoPolicy policy = r.Policy ?? CryptoPolicy.Standard;
        if (!PgpSecretKey.TryUnlock(cert.Primary, passwords, out PgpSecretKey? primary) || primary is null)
        {
            throw new FixException(FixFailure.MissingInput, "The secret key is protected; give its passphrase with --password-file.");
        }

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

                PgpCertificate updated = PgpKeyEditor.AddSubkey(cert, primary, PgpSubkeyKind.PostQuantumEncryption, r.Now, null, passwords.Length > 0 ? passwords[0] : null, policy);
                PgpKey added = updated.Keys[^1];
                res.AddFile("private-key", updated.Export(armor), $"The same key with a post-quantum encryption subkey added ({(added.Algorithm == PublicKeyAlgorithm.MlKem1024X448 ? "ML-KEM-1024 + X448" : "ML-KEM-768 + X25519")}, RFC 9980). Identity, certifications and the signing key are unchanged.");
                res.AddFile("public-key", updated.ExportPublic(armor), "Its public certificate: publish this one (keyserver, WKD, mail) so senders can encrypt to the new subkey.");
                res.Add(FixAction.Kept, "old-key", "The old key file is unchanged, and the old encryption subkey stays usable for messages already sent to it.");
                res.Add(FixAction.Skipped, "signatures", "The signing key is not changed: OpenPGP signatures on the key itself stay classical here. Use a signature target (ml-dsa-65) to make a new key with a post-quantum signing key.");
                return res;
            }

            if (target.Kind is FixTargetKind.MlDsa65 or FixTargetKind.MlDsa87)
            {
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

                PgpCertificate revocation = PgpKeyEditor.CreateRevocationCertificate(cert, primary, PgpRevocationReason.Superseded, "Replaced by a post-quantum key", r.Now, policy);
                res.AddFile("private-key", certified.Export(armor), $"A new post-quantum key ({(target.Kind == FixTargetKind.MlDsa87 ? "ML-DSA-87 + Ed448, ML-KEM-1024 + X448" : "ML-DSA-65 + Ed25519, ML-KEM-768 + X25519")}, RFC 9980) with the same User IDs, certified by the old key so the old key's signers can trust it.");
                res.AddFile("public-key", certified.ExportPublic(armor), "Its public certificate.");
                res.AddFile("revocation", revocation.ExportPublic(armor), "A revocation certificate for the old key, made but NOT applied: import it when everyone has the new key.");
                res.Add(FixAction.Kept, "old-key", "The old key file is unchanged and still valid.");
                return res;
            }

            throw new FixException(FixFailure.UnsupportedTarget, $"{target.Name} is not an OpenPGP key target. Use x25519-ml-kem-768 (add an encryption subkey), ml-dsa-65 or ml-dsa-87 (a new key).");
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
