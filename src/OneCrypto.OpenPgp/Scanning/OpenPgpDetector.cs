using System.Linq;
using RecursiveAI.OneCrypto.OpenPgp.GnuPG;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.OpenPgp;

/// <summary>
/// Inventories OpenPGP data without decrypting or verifying anything: keys and key rings (with the hash algorithms of their self-signatures),
/// signatures, and the recipient algorithms of encrypted messages read from their public-key session-key packets. It also reads GnuPG's
/// <c>pubring.kbx</c> and <c>private-keys-v1.d</c> key files. Add it to <see cref="ScanOptions.Detectors"/> in front of the core detectors.
/// </summary>
public sealed class OpenPgpDetector : IAssetDetector
{
    /// <inheritdoc/>
    public string Name => "openpgp";

    /// <inheritdoc/>
    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        ReadOnlySpan<byte> head = item.Head.Span;
        string name = item.Name;
        if (name.EndsWith(".kbx", StringComparison.OrdinalIgnoreCase) && item.TryRead(context.Options.MaxReadBytes, out byte[] kbx))
        {
            return Keyboxes(item, context, kbx);
        }

        if (name.Equals("trustdb.gpg", StringComparison.OrdinalIgnoreCase) && head.StartsWith("\x01gpg"u8))
        {
            // GnuPG's trust database holds owner-trust values and no key material: nothing to inventory.
            return DetectResult.Handled;
        }

        if (name.EndsWith(".key", StringComparison.OrdinalIgnoreCase) && (head.StartsWith("("u8) || head.StartsWith("Created:"u8) || head.StartsWith("Key:"u8) || head.StartsWith("Token:"u8) || head.StartsWith("Description:"u8)) &&
            item.TryRead(context.Options.MaxReadBytes, out byte[] gk))
        {
            return GnuPGKey(item, context, gk);
        }

        byte[] data;
        string armorLabel = string.Empty;
        if (!Fixing.SignerVouching.IsBinaryAsn1(head) && head.IndexOf("-----BEGIN PGP "u8) is int at and >= 0 && at < 2048)
        {
            if (!item.TryRead(context.Options.MaxReadBytes, out byte[] text))
            {
                return DetectResult.NotMine;
            }

            // A cleartext-signed message carries its signature in a second armor block.
            int sig = text.AsSpan().IndexOf("-----BEGIN PGP SIGNATURE-----"u8);
            ReadOnlySpan<byte> armored = sig >= 0 ? text.AsSpan(sig) : text;
            if (!Armor.TryDecode(armored, out ArmorBlock? block, out OpenPgpFailure failure, ArmorReadOptions.Lenient) || block is null)
            {
                context.Issue(item.Location, ScanIssueKind.Malformed, "OpenPGP armor that cannot be decoded: " + (failure.Detail ?? failure.Error.ToString()));
                return DetectResult.Handled;
            }

            data = block.Data;
            armorLabel = block.Label;
        }
        else if (head.Length > 1 && (head[0] & 0x80) != 0 && LooksLikePacketStream(head) && item.TryRead(context.Options.MaxReadBytes, out byte[] bin))
        {
            data = bin;
        }
        else
        {
            return DetectResult.NotMine;
        }

        bool found = Packets(context, data, item.Location);
        return found ? DetectResult.Handled : armorLabel.Length > 0 ? DetectResult.Handled : DetectResult.NotMine;
    }

    // A binary packet stream starts with a packet header whose tag is one a transferable key, signature or message begins with (RFC 9580 §4.2).
    private static bool LooksLikePacketStream(ReadOnlySpan<byte> head)
    {
        byte b = head[0];
        int tag = (b & 0x40) != 0 ? b & 0x3F : (b >> 2) & 0x0F;
        return tag is 1 or 2 or 3 or 4 or 5 or 6 or 8 or 9 or 11 or 14 or 18 or 20 or 21 && (b & 0x40) != 0 || (b & 0x40) == 0 && tag is 1 or 2 or 3 or 4 or 5 or 6 or 8 or 9 or 11 or 14 or 18;
    }

    private static bool Packets(ScanContext ctx, byte[] data, ScanLocation where)
    {
        bool found = false;
        var reader = new PacketReader(data, OpenPgpLimits.Default);
        CryptoAsset? current = null;
        var messageRecipients = new List<AlgorithmUse>();
        CryptoAsset? message = null;
        try
        {
            for (Packet? p = reader.ReadPacket(); p is not null; p = reader.ReadPacket())
            {
                switch (p)
                {
                    case KeyPacket k:
                        Flush(ctx, ref current, ref found);
                        current = KeyAsset(ctx, k, where);
                        break;
                    case SignaturePacket s when current is not null:
                        // A signature inside a key block is a self-signature or binding: it adds its hash to the key and may set the key's expiry.
                        AddHash(ctx, current, s.Hash);
                        ApplyKeyExpiry(current, s);
                        break;
                    case SignaturePacket s:
                        AddSignature(ctx, s, where);
                        found = true;
                        break;
                    case OnePassSignaturePacket ops:
                        {
                            var a = new CryptoAsset(string.Empty, AssetKind.Signature, "openpgp-signature", "one-pass signature", where) { Context = UseContext.Signing };
                            a.Algorithms.Add(Algorithm(ctx, ops.Algorithm, null, AlgorithmRole.Signature));
                            a.Algorithms.Add(ctx.Algorithm(HashName(ops.Hash), AlgorithmRole.Hash));
                            ctx.Add(a);
                            found = true;
                        }

                        break;
                    case PublicKeyEncryptedSessionKeyPacket pk:
                        messageRecipients.Add(Algorithm(ctx, pk.Algorithm, null, RoleOfEncryption(pk.Algorithm)));
                        message ??= new CryptoAsset(string.Empty, AssetKind.EncryptedData, "openpgp-message", "encrypted message", where) { Context = UseContext.Encryption };
                        message.With("pkeskVersion", pk.Version.ToString(System.Globalization.CultureInfo.InvariantCulture));
                        break;
                    case SymmetricKeyEncryptedSessionKeyPacket sk:
                        message ??= new CryptoAsset(string.Empty, AssetKind.EncryptedData, "openpgp-message", "encrypted message", where) { Context = UseContext.Encryption };
                        messageRecipients.Add(S2k(ctx, sk.S2k));
                        messageRecipients.Add(ctx.Algorithm(CipherName(sk.Cipher), AlgorithmRole.SymmetricEncryption));
                        break;
                    case SymmetricallyEncryptedIntegrityProtectedDataPacket seipd:
                        message ??= new CryptoAsset(string.Empty, AssetKind.EncryptedData, "openpgp-message", "encrypted message", where) { Context = UseContext.Encryption };
                        if (seipd.Fields.Version == 2)
                        {
                            messageRecipients.Add(ctx.Algorithm(CipherName(seipd.Fields.Cipher) + (seipd.Fields.Aead is AeadAlgorithm ad ? "-" + ad.ToString().ToUpperInvariant() : string.Empty), AlgorithmRole.SymmetricEncryption));
                        }

                        message.With("seipdVersion", seipd.Fields.Version.ToString(System.Globalization.CultureInfo.InvariantCulture));
                        break;
                    case OcbEncryptedDataPacket ocb:
                        message ??= new CryptoAsset(string.Empty, AssetKind.EncryptedData, "openpgp-message", "encrypted message", where) { Context = UseContext.Encryption };
                        messageRecipients.Add(ctx.Algorithm(CipherName(ocb.Cipher) + "-" + ocb.Aead.ToString().ToUpperInvariant(), AlgorithmRole.SymmetricEncryption));
                        message.With("librepgp", "OCB encrypted data");
                        break;
                    case SymmetricallyEncryptedDataPacket:
                        message ??= new CryptoAsset(string.Empty, AssetKind.EncryptedData, "openpgp-message", "encrypted message", where) { Context = UseContext.Encryption };
                        messageRecipients.Add(ctx.Algorithm("Unauthenticated CFB (no MDC)", AlgorithmRole.SymmetricEncryption, null, null, null) with { Verdict = PqVerdict.Weak, Note = "Symmetrically encrypted data without integrity protection (RFC 9580 §5.7)." });
                        break;
                }
            }
        }
        catch (OpenPgpParseException e)
        {
            Flush(ctx, ref current, ref found);
            ctx.Issue(where, ScanIssueKind.Malformed, "OpenPGP packets that cannot be read past this point: " + e.Message);
            found = true;
        }
        finally
        {
            reader.Dispose();
        }

        Flush(ctx, ref current, ref found);
        if (message is not null)
        {
            foreach (AlgorithmUse u in messageRecipients)
            {
                message.Algorithms.Add(u);
            }

            ctx.Add(message);
            found = true;
        }

        return found;
    }

    private static void Flush(ScanContext ctx, ref CryptoAsset? current, ref bool found)
    {
        if (current is not null)
        {
            ctx.Add(current);
            current = null;
            found = true;
        }
    }

    private static CryptoAsset KeyAsset(ScanContext ctx, KeyPacket k, ScanLocation where)
    {
        bool secret = k.IsSecret;
        bool subkey = k.IsSubkey;
        string fpr = k is PublicKeyPacket pub ? pub.FingerprintHex : k is SecretKeyPacket sec ? sec.ToPublic().FingerprintHex : string.Empty;
        AlgorithmRole role = subkey ? RoleOfEncryption(k.Algorithm) : AlgorithmRole.Signature;
        var asset = new CryptoAsset(string.Empty, secret ? AssetKind.PrivateKey : AssetKind.PublicKey, secret ? "openpgp-secret-key" : "openpgp-key", fpr, where)
        {
            NotBefore = DateTimeOffset.FromUnixTimeSeconds(k.CreationTime),
            Context = subkey || IsEncryptionAlgorithm(k.Algorithm) ? UseContext.Encryption : UseContext.Signing,
        };
        if (k.ExpirationDays > 0)
        {
            asset.NotAfter = asset.NotBefore.Value.AddDays(k.ExpirationDays);
        }

        asset.Algorithms.Add(Algorithm(ctx, k.Algorithm, k.Material, role));
        asset.With("version", "v" + k.Version).With("role", subkey ? "subkey" : "primary");
        if (k is SecretKeyPacket sk)
        {
            SecretKeyProtection prot = sk.Protection;
            if (prot.IsProtected)
            {
                if (prot.S2k is S2kSpecifier s2k)
                {
                    asset.Algorithms.Add(S2k(ctx, s2k));
                }

                asset.Algorithms.Add(ctx.Algorithm(CipherName(prot.Cipher), AlgorithmRole.SymmetricEncryption));
                asset.With("protection", "passphrase");
            }
            else
            {
                asset.With("protection", "none");
            }
        }

        return asset;
    }

    private static void ApplyKeyExpiry(CryptoAsset key, SignaturePacket s)
    {
        SignatureSubpacket? exp = s.HashedSubpackets.Find(SubpacketType.KeyExpirationTime);
        if (exp is not null && exp.Data.Length == 4 && key.NotBefore is DateTimeOffset created)
        {
            uint seconds = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(exp.Data.Span);
            if (seconds > 0)
            {
                key.NotAfter = created.AddSeconds(seconds);
            }
        }
    }

    private static void AddHash(ScanContext ctx, CryptoAsset key, PgpHashAlgorithm hash)
    {
        AlgorithmUse u = ctx.Algorithm(HashName(hash), AlgorithmRole.Hash);
        if (!key.Algorithms.Any(x => x.Key == u.Key && x.Role == AlgorithmRole.Hash))
        {
            key.Algorithms.Add(u with { Note = (u.Note is null ? string.Empty : u.Note + " ") + "Used in a signature on this key." });
        }
    }

    private static void AddSignature(ScanContext ctx, SignaturePacket s, ScanLocation where)
    {
        var a = new CryptoAsset(string.Empty, AssetKind.Signature, "openpgp-signature", "signature v" + s.Version, where) { Context = UseContext.Signing };
        a.Algorithms.Add(Algorithm(ctx, s.Algorithm, null, AlgorithmRole.Signature));
        a.Algorithms.Add(ctx.Algorithm(HashName(s.Hash), AlgorithmRole.Hash));
        a.With("type", s.Type.ToString());
        ctx.Add(a);
    }

    private static AlgorithmUse S2k(ScanContext ctx, S2kSpecifier s2k) => s2k.Type switch
    {
        S2kType.Argon2 => ctx.Algorithm("Argon2", AlgorithmRole.KeyDerivation),
        S2kType.IteratedSalted => ctx.Algorithm("Iterated-Salted S2K", AlgorithmRole.KeyDerivation),
        S2kType.Salted => ctx.Algorithm("Salted S2K", AlgorithmRole.KeyDerivation),
        _ => ctx.Algorithm("Simple S2K", AlgorithmRole.KeyDerivation),
    };

    private static bool IsEncryptionAlgorithm(PublicKeyAlgorithm a) => a is PublicKeyAlgorithm.Ecdh or PublicKeyAlgorithm.ElGamal or PublicKeyAlgorithm.X25519 or PublicKeyAlgorithm.X448 or PublicKeyAlgorithm.RsaEncryptOnly or PublicKeyAlgorithm.MlKem768X25519 or PublicKeyAlgorithm.MlKem1024X448 or PublicKeyAlgorithm.LibrePgpKyber;

    private static AlgorithmRole RoleOfEncryption(PublicKeyAlgorithm a) => a switch
    {
        PublicKeyAlgorithm.Ecdh or PublicKeyAlgorithm.X25519 or PublicKeyAlgorithm.X448 or PublicKeyAlgorithm.MlKem768X25519 or PublicKeyAlgorithm.MlKem1024X448 or PublicKeyAlgorithm.LibrePgpKyber => AlgorithmRole.KeyEstablishment,
        PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaEncryptOnly or PublicKeyAlgorithm.ElGamal => AlgorithmRole.PublicKeyEncryption,
        _ => AlgorithmRole.KeyPair,
    };

    /// <summary>Names and classifies an OpenPGP public-key algorithm identifier (RFC 9580 §9.1, RFC 9980 §4 for the post-quantum ones).</summary>
    public static AlgorithmUse Algorithm(ScanContext ctx, PublicKeyAlgorithm a, PublicKeyMaterial? material, AlgorithmRole role)
    {
        string? curve = material is { CurveOid.Length: > 0 } ? CurveName(material.CurveOid.Span) : null;
        int? bits = null;
        if (material is { IsKnown: true } && a is PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaEncryptOnly or PublicKeyAlgorithm.RsaSignOnly or PublicKeyAlgorithm.Dsa or PublicKeyAlgorithm.ElGamal)
        {
            bits = material.Values.Count > 0 ? MpiBits(material.Values[0].Span) : null;
            if (a == PublicKeyAlgorithm.Dsa)
            {
                bits = material.Values.Count > 0 ? MpiBits(material.Values[0].Span) : null;
            }
        }

        string oid = ((byte)a).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return a switch
        {
            PublicKeyAlgorithm.Rsa or PublicKeyAlgorithm.RsaEncryptOnly or PublicKeyAlgorithm.RsaSignOnly => ctx.Algorithm("RSA", role, "openpgp:" + oid, bits),
            PublicKeyAlgorithm.Dsa => ctx.Algorithm("DSA", AlgorithmRole.Signature, "openpgp:" + oid, bits),
            PublicKeyAlgorithm.ElGamal => ctx.Algorithm("ElGamal", AlgorithmRole.PublicKeyEncryption, "openpgp:" + oid, bits),
            PublicKeyAlgorithm.Ecdh => ctx.Algorithm("ECDH", AlgorithmRole.KeyEstablishment, "openpgp:" + oid, CurveBits(curve), curve),
            PublicKeyAlgorithm.Ecdsa => ctx.Algorithm("ECDSA", AlgorithmRole.Signature, "openpgp:" + oid, CurveBits(curve), curve),
            PublicKeyAlgorithm.EdDsaLegacy or PublicKeyAlgorithm.Ed25519 => ctx.Algorithm("Ed25519", AlgorithmRole.Signature, "openpgp:" + oid, 256),
            PublicKeyAlgorithm.Ed448 => ctx.Algorithm("Ed448", AlgorithmRole.Signature, "openpgp:" + oid, 456),
            PublicKeyAlgorithm.X25519 => ctx.Algorithm("X25519", AlgorithmRole.KeyEstablishment, "openpgp:" + oid, 256),
            PublicKeyAlgorithm.X448 => ctx.Algorithm("X448", AlgorithmRole.KeyEstablishment, "openpgp:" + oid, 448),
            PublicKeyAlgorithm.MlDsa65Ed25519 => ctx.Algorithm("ML-DSA-65+Ed25519", AlgorithmRole.Signature, "openpgp:" + oid),
            PublicKeyAlgorithm.MlDsa87Ed448 => ctx.Algorithm("ML-DSA-87+Ed448", AlgorithmRole.Signature, "openpgp:" + oid),
            PublicKeyAlgorithm.MlKem768X25519 => ctx.Algorithm("ML-KEM-768+X25519", AlgorithmRole.KeyEstablishment, "openpgp:" + oid),
            PublicKeyAlgorithm.MlKem1024X448 => ctx.Algorithm("ML-KEM-1024+X448", AlgorithmRole.KeyEstablishment, "openpgp:" + oid),
            PublicKeyAlgorithm.LibrePgpKyber => ctx.Algorithm("Kyber+" + (curve ?? "ECC") + " (LibrePGP)", AlgorithmRole.KeyEstablishment, "openpgp:" + oid),
            _ when (byte)a is 32 or 33 or 34 => ctx.Algorithm(a.ToString().Replace("SlhDsaShake", "SLH-DSA-SHAKE-", StringComparison.Ordinal).ToUpperInvariant(), AlgorithmRole.Signature, "openpgp:" + oid),
            _ => ctx.Algorithm("OpenPGP algorithm " + (byte)a, role, "openpgp:" + oid),
        };
    }

    private static int? MpiBits(ReadOnlySpan<byte> value)
    {
        while (value.Length > 0 && value[0] == 0)
        {
            value = value[1..];
        }

        return value.Length == 0 ? null : ((value.Length - 1) * 8) + (32 - System.Numerics.BitOperations.LeadingZeroCount((uint)value[0]));
    }

    private static int? CurveBits(string? curve) => curve switch
    {
        "P-256" or "brainpoolP256r1" => 256,
        "P-384" or "brainpoolP384r1" => 384,
        "P-521" => 521,
        "brainpoolP512r1" => 512,
        "Ed25519" or "Curve25519" => 256,
        _ => null,
    };

    // Curve OIDs by their DER content octets (RFC 9580 §9.2).
    private static string? CurveName(ReadOnlySpan<byte> oid) => Convert.ToHexString(oid) switch
    {
        "2A8648CE3D030107" => "P-256",
        "2B81040022" => "P-384",
        "2B81040023" => "P-521",
        "2B2403030208010107" => "brainpoolP256r1",
        "2B240303020801010B" => "brainpoolP384r1",
        "2B240303020801010D" => "brainpoolP512r1",
        "2B06010401DA470F01" => "Ed25519",
        "2B060104019755010501" => "Curve25519",
        _ => null,
    };

    private static string HashName(PgpHashAlgorithm h) => h switch
    {
        PgpHashAlgorithm.Md5 => "MD5",
        PgpHashAlgorithm.Sha1 => "SHA-1",
        PgpHashAlgorithm.Sha256 => "SHA-256",
        PgpHashAlgorithm.Sha384 => "SHA-384",
        PgpHashAlgorithm.Sha512 => "SHA-512",
        PgpHashAlgorithm.Sha224 => "SHA-224",
        _ => h.ToString().ToUpperInvariant().Replace("SHA3", "SHA3-", StringComparison.Ordinal).Replace("--", "-", StringComparison.Ordinal),
    };

    private static string CipherName(SymmetricAlgorithm c) => c switch
    {
        SymmetricAlgorithm.Aes128 => "AES-128",
        SymmetricAlgorithm.Aes192 => "AES-192",
        SymmetricAlgorithm.Aes256 => "AES-256",
        SymmetricAlgorithm.TripleDes => "3DES",
        SymmetricAlgorithm.Camellia128 => "Camellia-128",
        SymmetricAlgorithm.Camellia192 => "Camellia-192",
        SymmetricAlgorithm.Camellia256 => "Camellia-256",
        _ => c.ToString().ToUpperInvariant(),
    };

    private static DetectResult Keyboxes(ScanItem item, ScanContext ctx, byte[] data)
    {
        if (!Keybox.TryParse(data, out Keybox? kbx, out GnuPGFailure failure, null) || kbx is null)
        {
            ctx.Issue(item.Location, ScanIssueKind.Malformed, "GnuPG keybox that cannot be read: " + (failure.Detail ?? failure.Error.ToString()));
            return DetectResult.Handled;
        }

        int i = 0;
        foreach (KeyboxBlob blob in kbx.Blobs)
        {
            ScanLocation at = item.Location.Child("blob[" + i++ + "]");
            if (blob is KeyboxOpenPgpBlob pgp)
            {
                try
                {
                    Packets(ctx, pgp.Data.ToArray(), at);
                }
                catch (OpenPgpParseException e)
                {
                    ctx.Issue(at, ScanIssueKind.Malformed, "A keybox OpenPGP blob that cannot be read: " + e.Message);
                }
            }
            else if (blob is KeyboxX509Blob x509)
            {
                if (Certificate.TryParse(x509.Data, out Certificate? c) && c is not null)
                {
                    ctx.Add(AssetBuilder.Certificate(ctx, c, at));
                }
                else
                {
                    ctx.Issue(at, ScanIssueKind.Malformed, "A keybox X.509 blob that is not a certificate.");
                }
            }
        }

        return DetectResult.Handled;
    }

    private static DetectResult GnuPGKey(ScanItem item, ScanContext ctx, byte[] data)
    {
        if (!GnuPGKeyFile.TryParse(data, out GnuPGKeyFile? file, out GnuPGFailure failure, null) || file is null)
        {
            ctx.Issue(item.Location, ScanIssueKind.Malformed, "GnuPG private key file that cannot be read: " + (failure.Detail ?? failure.Error.ToString()));
            return DetectResult.Handled;
        }

        var a = new CryptoAsset(string.Empty, AssetKind.PrivateKey, "gnupg-private-key", item.Name, item.Location) { Context = UseContext.General };
        string alg = file.Algorithm.ToLowerInvariant();
        int? bits = alg == "rsa" ? MpiBits(file.GetPublicParameter("n").Span) : null;
        string? curve = file.Curve;
        a.Algorithms.Add(alg switch
        {
            "rsa" => ctx.Algorithm("RSA", AlgorithmRole.KeyPair, null, bits),
            "dsa" => ctx.Algorithm("DSA", AlgorithmRole.Signature, null, MpiBits(file.GetPublicParameter("p").Span)),
            "elg" => ctx.Algorithm("ElGamal", AlgorithmRole.PublicKeyEncryption, null, MpiBits(file.GetPublicParameter("p").Span)),
            _ => ctx.Algorithm(curve is not null && curve.Contains("25519", StringComparison.Ordinal) ? (curve.Contains("Ed", StringComparison.Ordinal) ? "Ed25519" : "X25519") : curve?.Contains("448", StringComparison.Ordinal) == true ? (curve.Contains("Ed", StringComparison.Ordinal) ? "Ed448" : "X448") : "ECDSA", AlgorithmRole.KeyPair, null, null, curve is not null && curve.StartsWith("NIST", StringComparison.OrdinalIgnoreCase) ? curve : null),
        });
        a.With("protection", file.IsProtected ? file.Protection.ToString() : "none");
        if (file.IsProtected)
        {
            a.Algorithms.Add(ctx.Algorithm("AES-128-CBC", AlgorithmRole.SymmetricEncryption));
        }

        ctx.Add(a);
        return DetectResult.Handled;
    }
}
