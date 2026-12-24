using System.Buffers.Binary;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Inventories OpenSSH material: public keys and certificates, private key files, <c>authorized_keys</c>, <c>known_hosts</c> (hashed host names included), <c>allowed_signers</c> and SSHSIG signatures.</summary>
public static partial class SshInventory
{
    [GeneratedRegex(@"^(?:sk-)?(?:ssh-[A-Za-z0-9@.\-]+|ecdsa-sha2-[A-Za-z0-9\-]+(?:@openssh\.com)?)$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyTypePattern();

    // One option of a comma-separated list; a quoted value, in which \" is a quote, is consumed whole (sshd(8)).
    [GeneratedRegex("""(?<name>[A-Za-z0-9\-]+)(?:="(?<value>(?:\\"|\\(?!")|[^"\\])*)")?""", RegexOptions.CultureInvariant)]
    private static partial Regex OptionPattern();

    // The key type and blob are two whole fields, so text inside a quoted option or principal is never taken for them. Every blob starts with the
    // four-octet length of its type name (RFC 4253 §6.6), so its base64 starts "AAAA".
    private static List<string>? Fields(string line, out bool unterminated)
    {
        var fields = new List<string>();
        int pos = 0;
        unterminated = false;
        try
        {
            while (SshPublicKey.Token(line, ref pos) is { Length: > 0 } field)
            {
                if (fields.Count > 0 && field.StartsWith("AAAA", StringComparison.Ordinal) && KeyTypePattern().IsMatch(fields[^1]))
                {
                    fields.Add(field);
                    fields.Add(line[pos..].Trim());
                    return fields;
                }

                fields.Add(field);
            }
        }
        catch (SshParseException)
        {
            unterminated = true;
        }

        return null;
    }

    /// <summary>The classified key algorithm of an OpenSSH public key (PROTOCOL §3 and RFC 5656 for the curves).</summary>
    public static AlgorithmUse KeyAlgorithm(ScanContext ctx, SshPublicKey key)
    {
        switch (key.Type)
        {
            case SshKeyType.Rsa:
                return ctx.Algorithm("RSA", AlgorithmRole.Signature, "ssh-rsa", RsaBits(key.RsaModulus.Span));
            case SshKeyType.EcdsaP256 or SshKeyType.SkEcdsaP256:
                return ctx.Algorithm("ECDSA", AlgorithmRole.Signature, key.TypeName, 256, "P-256");
            case SshKeyType.EcdsaP384:
                return ctx.Algorithm("ECDSA", AlgorithmRole.Signature, key.TypeName, 384, "P-384");
            case SshKeyType.EcdsaP521:
                return ctx.Algorithm("ECDSA", AlgorithmRole.Signature, key.TypeName, 521, "P-521");
            case SshKeyType.Dsa:
                return ctx.Algorithm("DSA", AlgorithmRole.Signature, key.TypeName, 1024);
            case SshKeyType.Ed25519 or SshKeyType.SkEd25519:
                return ctx.Algorithm("Ed25519", AlgorithmRole.Signature, key.TypeName, 256);
            default:
                return ctx.Algorithm(key.TypeName, AlgorithmRole.Signature, key.TypeName);
        }
    }

    private static int RsaBits(ReadOnlySpan<byte> modulus)
    {
        while (modulus.Length > 1 && modulus[0] == 0)
        {
            modulus = modulus[1..];
        }

        return modulus.Length == 0 ? 0 : ((modulus.Length - 1) * 8) + (32 - System.Numerics.BitOperations.LeadingZeroCount((uint)modulus[0]));
    }

    /// <summary>Adds an OpenSSH public key as an asset.</summary>
    public static string AddPublicKey(ScanContext ctx, SshPublicKey key, ScanLocation where, string format, string? name = null, UseContext context = UseContext.Network) =>
        ctx.Add(BuildPublicKey(ctx, key, where, format, name, context));

    private static CryptoAsset BuildPublicKey(ScanContext ctx, SshPublicKey key, ScanLocation where, string format, string? name, UseContext context)
    {
        var asset = new CryptoAsset(string.Empty, AssetKind.PublicKey, format, name ?? key.Fingerprint, where) { Context = context };
        asset.Algorithms.Add(KeyAlgorithm(ctx, key));
        asset.With("fingerprint", key.Fingerprint).With("comment", key.Comment).With("type", key.TypeName);
        if (key.Application is not null)
        {
            asset.With("securityKey", "true");
        }

        return asset;
    }

    /// <summary>Adds an OpenSSH user or host certificate: the certified key, the signing CA key, and the validity.</summary>
    public static string AddCertificate(ScanContext ctx, SshCertificate cert, ScanLocation where)
    {
        var asset = new CryptoAsset(string.Empty, AssetKind.Certificate, "ssh-certificate", string.IsNullOrEmpty(cert.KeyId) ? cert.Fingerprint : cert.KeyId, where)
        {
            Context = UseContext.Network,
        };
        try
        {
            asset.NotBefore = cert.ValidAfter;
            asset.NotAfter = cert.ValidAfterSeconds == 0 && cert.ValidBeforeSeconds == ulong.MaxValue ? null : cert.ValidBefore;
        }
        catch (ArgumentOutOfRangeException)
        {
            // Validity beyond the range of DateTimeOffset means "forever".
        }

        asset.Algorithms.Add(KeyAlgorithm(ctx, cert.PublicKey));
        asset.Algorithms.Add(KeyAlgorithm(ctx, cert.SignatureKey) with { Note = "The certificate authority's signing key." });
        asset.With("fingerprint", cert.Fingerprint).With("principals", string.Join(",", cert.Principals))
            .With("certificateType", cert.CertificateType.ToString()).With("caFingerprint", cert.SignatureKey.Fingerprint);
        return ctx.Add(asset);
    }

    /// <summary>Adds an OpenSSH private key file (<c>openssh-key-v1</c>). Only the public half and the protection are read; the secret is never decrypted.</summary>
    public static string AddPrivateKey(ScanContext ctx, SshPrivateKey key, ScanLocation where)
    {
        var asset = new CryptoAsset(string.Empty, AssetKind.PrivateKey, "ssh-private-key", key.PublicKey.Fingerprint, where) { Context = UseContext.Network };
        asset.Algorithms.Add(KeyAlgorithm(ctx, key.PublicKey));
        asset.With("fingerprint", key.PublicKey.Fingerprint)
            .With("protection", key.IsEncrypted ? key.CipherName + " with " + key.KdfName : "none")
            .With("comment", key.PublicKey.Comment);
        if (key.IsEncrypted)
        {
            asset.Algorithms.Add(ctx.Algorithm(key.KdfName, AlgorithmRole.KeyDerivation));
            asset.Algorithms.Add(ctx.Algorithm(key.CipherName.ToUpperInvariant().Replace("AES256-CTR", "AES-256-CTR", StringComparison.Ordinal).Replace("AES128-CTR", "AES-128-CTR", StringComparison.Ordinal), AlgorithmRole.SymmetricEncryption));
        }

        return ctx.Add(asset);
    }

    /// <summary>
    /// Reads a line-oriented OpenSSH file: <c>authorized_keys</c>, <c>known_hosts</c>, <c>allowed_signers</c> or a <c>.pub</c> file.
    /// The key type and blob are found on each line wherever the options, host patterns or principals put them; hashed host names (<c>|1|salt|hash</c>) are noted but not reversed.
    /// </summary>
    /// <returns>True when at least one key was read.</returns>
    public static bool InspectLines(ScanContext ctx, string text, ScanLocation where, string fileName)
    {
        string kind = fileName.Contains("known_hosts", StringComparison.OrdinalIgnoreCase) ? "ssh-known-host"
            : fileName.Contains("allowed_signers", StringComparison.OrdinalIgnoreCase) ? "ssh-allowed-signer"
            : fileName.Contains("authorized_keys", StringComparison.OrdinalIgnoreCase) ? "ssh-authorized-key"
            : "ssh-public-key";
        bool any = false;
        int lineNo = 0;
        foreach (string raw in text.Split('\n'))
        {
            lineNo++;
            string line = raw.Trim('\r', ' ', '\t');
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            if (Fields(line, out bool unterminated) is not { } fields)
            {
                if (unterminated)
                {
                    ctx.Issue(where.AtLine(lineNo), ScanIssueKind.Malformed, "A line with an unterminated quote.");
                }

                continue;
            }

            // [marker or principals] [options] type blob [comment]
            string type = fields[^3];
            string b64 = fields[^2];
            string comment = fields[^1];
            List<string> before = fields[..^3];
            ScanLocation at = where.AtLine(lineNo);
            byte[] blob;
            try
            {
                blob = Convert.FromBase64String(b64);
            }
            catch (FormatException)
            {
                ctx.Issue(at, ScanIssueKind.Malformed, "The key's base64 is damaged.");
                continue;
            }

            string? host = kind == "ssh-known-host" ? before.FirstOrDefault(static f => !f.StartsWith('@')) : null;

            if (type.Contains("-cert-v01@openssh.com", StringComparison.Ordinal))
            {
                if (SshCertificate.TryParse(blob, out SshCertificate? cert) && cert is not null)
                {
                    AddCertificate(ctx, cert, at);
                    any = true;
                }
                else
                {
                    ctx.Issue(at, ScanIssueKind.Malformed, "An OpenSSH certificate that cannot be read.");
                }

                continue;
            }

            if (SshPublicKey.TryParse(blob, out SshPublicKey? key) && key is not null)
            {
                CryptoAsset added = BuildPublicKey(ctx, key, at, kind, host is not null && !host.StartsWith('|') ? key.Fingerprint + " @ " + host : null, UseContext.Network);
                if (host is not null)
                {
                    added.With("host", host.StartsWith('|') ? "(hashed)" : host).With("hostnameHashed", host.StartsWith('|') ? "true" : "false");
                }

                if (kind == "ssh-allowed-signer")
                {
                    added.With("principals", before.Count > 0 ? before[0].Trim('"') : null);
                    Match? namespaces = before.Skip(1).SelectMany(static f => OptionPattern().Matches(f))
                        .FirstOrDefault(static o => o.Groups["name"].Value.Equals("namespaces", StringComparison.OrdinalIgnoreCase));
                    if (namespaces is not null)
                    {
                        added.With("namespaces", namespaces.Groups["value"].Value.Replace("\\\"", "\"", StringComparison.Ordinal));
                    }
                }

                added.With("comment", comment);
                ctx.Add(added);
                any = true;
            }
            else if (type == "ssh-dss")
            {
                // Not modelled by the key reader: DSA host and user keys are 1024-bit by definition (RFC 4253 §6.6).
                var asset = new CryptoAsset(string.Empty, AssetKind.PublicKey, kind, "ssh-dss key", at) { Context = UseContext.Network };
                asset.Algorithms.Add(ctx.Algorithm("DSA", AlgorithmRole.Signature, "ssh-dss", 1024));
                ctx.Add(asset);
                any = true;
            }
            else
            {
                ctx.Issue(at, ScanIssueKind.Unrecognised, "OpenSSH key type " + type + " is not read.");
            }
        }

        return any;
    }

    /// <summary>Reads an SSHSIG signature (PROTOCOL.sshsig) from its decoded blob: the signing public key, the namespace and the hash.</summary>
    public static bool InspectSignatureBlob(ScanContext ctx, byte[] data, ScanLocation where)
    {
        // magic "SSHSIG", uint32 version, string publickey, string namespace, string reserved, string hash_algorithm, string signature
        if (data.Length < 10 || !data.AsSpan(0, 6).SequenceEqual("SSHSIG"u8))
        {
            return false;
        }

        try
        {
            var r = new SshReader(data.AsSpan(6), "SSHSIG");
            uint version = r.ReadUInt32();
            byte[] pk = r.ReadString().ToArray();
            string ns = Encoding.ASCII.GetString(r.ReadString());
            _ = r.ReadString();
            string hash = Encoding.ASCII.GetString(r.ReadString());
            if (!SshPublicKey.TryParse(pk, out SshPublicKey? key) || key is null)
            {
                ctx.Issue(where, ScanIssueKind.Unrecognised, "An SSHSIG signature made with a key type that is not read.");
                return true;
            }

            var asset = new CryptoAsset(string.Empty, AssetKind.Signature, "sshsig", key.Fingerprint, where) { Context = UseContext.Signing };
            asset.Algorithms.Add(KeyAlgorithm(ctx, key));
            asset.Algorithms.Add(ctx.Algorithm(hash.ToUpperInvariant().Replace("SHA256", "SHA-256", StringComparison.Ordinal).Replace("SHA512", "SHA-512", StringComparison.Ordinal), AlgorithmRole.Hash));
            asset.With("namespace", ns).With("fingerprint", key.Fingerprint).With("version", version.ToString(System.Globalization.CultureInfo.InvariantCulture));
            ctx.Add(asset);
            return true;
        }
        catch (SshParseException)
        {
            ctx.Issue(where, ScanIssueKind.Malformed, "An SSHSIG signature that cannot be read.");
            return true;
        }
    }
}

/// <summary>Reads the OpenSSH line files and key files by name and content.</summary>
public sealed class SshFileDetector : IAssetDetector
{
    /// <inheritdoc/>
    public string Name => "ssh";

    /// <inheritdoc/>
    public DetectResult Detect(ScanItem item, ScanContext context)
    {
        ReadOnlySpan<byte> head = item.Head.Span;
        if (head.StartsWith("openssh-key-v1\0"u8))
        {
            if (!item.TryRead(context.Options.MaxReadBytes, out byte[] data))
            {
                return DetectResult.NotMine;
            }

            try
            {
                SshInventory.AddPrivateKey(context, SshPrivateKey.Parse(data), item.Location);
            }
            catch (SshParseException e)
            {
                context.Issue(item.Location, ScanIssueKind.Malformed, "OpenSSH private key: " + e.Message);
            }

            return DetectResult.Handled;
        }

        if (head.StartsWith("SSHSIG"u8) && item.TryRead(context.Options.MaxReadBytes, out byte[] sig))
        {
            return SshInventory.InspectSignatureBlob(context, sig, item.Location) ? DetectResult.Handled : DetectResult.NotMine;
        }

        // Text files: only names and first bytes that say "OpenSSH key list", so a 10,000-file tree is not decoded as text.
        string name = item.Name;
        bool byName = name.Contains("authorized_keys", StringComparison.OrdinalIgnoreCase) || name.Contains("known_hosts", StringComparison.OrdinalIgnoreCase) ||
                      name.Contains("allowed_signers", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".pub", StringComparison.OrdinalIgnoreCase);
        bool byContent = StartsWithKeyType(head);
        if (!(byName || byContent) || item.Length > 4 << 20 || !item.TryRead(context.Options.MaxReadBytes, out byte[] bytes))
        {
            return DetectResult.NotMine;
        }

        string text = Encoding.UTF8.GetString(bytes);
        if (text.Contains("---- BEGIN SSH2 PUBLIC KEY ----", StringComparison.Ordinal))
        {
            try
            {
                SshPublicKey k = SshPublicKey.ParseRfc4716(text);
                SshInventory.AddPublicKey(context, k, item.Location, "ssh-public-key");
                return DetectResult.Handled;
            }
            catch (SshParseException)
            {
                context.Issue(item.Location, ScanIssueKind.Malformed, "An RFC 4716 public key that cannot be read.");
                return DetectResult.Handled;
            }
        }

        return SshInventory.InspectLines(context, text, item.Location, name) ? DetectResult.Handled : DetectResult.NotMine;
    }

    private static bool StartsWithKeyType(ReadOnlySpan<byte> head)
    {
        // Public key files and authorized_keys lines start with the key type; the first non-comment line decides.
        return head.StartsWith("ssh-"u8) || head.StartsWith("ecdsa-sha2-"u8) || head.StartsWith("sk-"u8);
    }
}
