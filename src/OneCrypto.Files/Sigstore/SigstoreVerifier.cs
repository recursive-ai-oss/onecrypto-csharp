using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>The outcome of one Sigstore verification rule.</summary>
public enum SigstoreCheckStatus
{
    /// <summary>The rule holds.</summary>
    Passed,

    /// <summary>The rule is broken.</summary>
    Failed,

    /// <summary>The rule does not apply to this bundle.</summary>
    NotApplicable,
}

/// <summary>One rule of Sigstore bundle verification, with the reason and the spec section it comes from.</summary>
/// <param name="Rule">A short stable rule name.</param>
/// <param name="Status">The outcome.</param>
/// <param name="Reason">What was found.</param>
/// <param name="Reference">The specification section behind the rule.</param>
public sealed record SigstoreCheck(string Rule, SigstoreCheckStatus Status, string Reason, string Reference);

/// <summary>What the verifier requires of the signer: a certificate identity and issuer, or a public key.</summary>
public sealed class SigstorePolicy
{
    private SigstorePolicy(string? identity, string? issuer, PublicKeyInfo? key)
    {
        Identity = identity;
        Issuer = issuer;
        Key = key;
    }

    /// <summary>The certificate identity (the subject alternative name), compared exactly.</summary>
    public string? Identity { get; }

    /// <summary>The OIDC issuer recorded in the certificate, compared exactly.</summary>
    public string? Issuer { get; }

    /// <summary>For a key-based policy: the public key the bundle must verify with.</summary>
    public PublicKeyInfo? Key { get; }

    /// <summary>Trust the signer whose certificate carries this identity and issuer.</summary>
    public static SigstorePolicy ForIdentity(string identity, string issuer)
    {
        ArgumentException.ThrowIfNullOrEmpty(identity);
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        return new SigstorePolicy(identity, issuer, null);
    }

    /// <summary>Trust the signer who holds this public key (no certificate).</summary>
    public static SigstorePolicy ForKey(PublicKeyInfo key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new SigstorePolicy(null, null, key);
    }
}

/// <summary>The artifact a bundle signs: the bytes or, when only the digest is at hand, a SHA-256 digest.</summary>
public sealed class SigstoreArtifact
{
    private SigstoreArtifact(byte[]? bytes, byte[] sha256)
    {
        Bytes = bytes;
        Sha256 = sha256;
    }

    internal byte[]? Bytes { get; }

    internal byte[] Sha256 { get; }

    /// <summary>An artifact given as bytes; its digests are computed as needed.</summary>
    public static SigstoreArtifact FromBytes(ReadOnlySpan<byte> bytes) => new(bytes.ToArray(), SHA256.HashData(bytes));

    /// <summary>An artifact given as a stream, hashed once.</summary>
    public static SigstoreArtifact FromStream(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return FromBytes(ms.ToArray());
    }

    /// <summary>An artifact given only by its SHA-256 digest (as <c>sha256:&lt;hex&gt;</c> or a 32-byte value). Bundles that sign with Ed25519 need the bytes.</summary>
    public static SigstoreArtifact FromSha256(ReadOnlySpan<byte> digest)
    {
        if (digest.Length != 32)
        {
            throw new ArgumentException("A SHA-256 digest is 32 bytes.", nameof(digest));
        }

        return new SigstoreArtifact(null, digest.ToArray());
    }
}

/// <summary>The structured result of Sigstore bundle verification: every rule, the signer and the times relied on.</summary>
public sealed class SigstoreVerification
{
    internal SigstoreVerification(IReadOnlyList<SigstoreCheck> checks, string? identity, string? issuer, DateTimeOffset? time)
    {
        Checks = checks;
        SignerIdentity = identity;
        SignerIssuer = issuer;
        VerifiedTime = time;
    }

    /// <summary>Every rule that ran.</summary>
    public IReadOnlyList<SigstoreCheck> Checks { get; }

    /// <summary>The certificate identity of the signer, when the bundle has a certificate.</summary>
    public string? SignerIdentity { get; }

    /// <summary>The OIDC issuer of the signer's certificate.</summary>
    public string? SignerIssuer { get; }

    /// <summary>The earliest authenticated time at which the signature existed (time-stamp or signed log entry), or null.</summary>
    public DateTimeOffset? VerifiedTime { get; }

    /// <summary>True when no rule failed.</summary>
    public bool IsValid => Checks.All(c => c.Status != SigstoreCheckStatus.Failed);

    /// <summary>The first failed rule, or null.</summary>
    public SigstoreCheck? FirstFailure => Checks.FirstOrDefault(c => c.Status == SigstoreCheckStatus.Failed);
}

/// <summary>Offline verification of Sigstore bundles against a trusted root (Sigstore client specification §4). Nothing is fetched.</summary>
public static class SigstoreVerifier
{
    private const string Spec = "Sigstore client spec";
    private const string OidIssuerV1 = "1.3.6.1.4.1.57264.1.1";
    private const string OidIssuerV2 = "1.3.6.1.4.1.57264.1.8";
    private const string OidSct = "1.3.6.1.4.1.11129.2.4.2";
    private const string OidCodeSigning = "1.3.6.1.5.5.7.3.3";

    /// <summary>Verifies a bundle against an artifact, a policy and a trusted root.</summary>
    /// <param name="bundle">The bundle.</param>
    /// <param name="artifact">The signed artifact.</param>
    /// <param name="policy">Who the signer must be.</param>
    /// <param name="root">The trusted root.</param>
    /// <param name="requireTransparencyLog">Require at least one verified transparency log entry (true by default).</param>
    /// <returns>A report; a failed rule is reported, not thrown.</returns>
    public static SigstoreVerification Verify(SigstoreBundle bundle, SigstoreArtifact artifact, SigstorePolicy policy, SigstoreTrustedRoot root, bool requireTransparencyLog = true)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(artifact);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(root);
        var checks = new List<SigstoreCheck>();
        void Add(string rule, bool ok, string pass, string fail, string reference) =>
            checks.Add(new SigstoreCheck(rule, ok ? SigstoreCheckStatus.Passed : SigstoreCheckStatus.Failed, ok ? pass : fail, reference));

        // The signature and what it covers (client spec §4.5).
        byte[] signature;
        byte[] signedBytes;
        bool dsse = bundle.IsDsse;
        if (dsse)
        {
            if (bundle.DsseSignatures.Count != 1)
            {
                Add("signature-count", false, string.Empty, "a DSSE bundle must carry exactly one signature", Spec + " §4.5");
                return new SigstoreVerification(checks, null, null, null);
            }

            signature = bundle.DsseSignatures[0].Signature;
            signedBytes = Pae(bundle.PayloadType!, bundle.Payload!.Value.Span);

            // The envelope's signature only proves who signed the payload; what the payload is about has to be tied to the artifact the
            // caller holds, or any artifact would verify against any envelope by the same signer (client spec §4.5, in-toto Statement subject).
            (bool bound, string boundWhy) = DsseCoversArtifact(bundle.PayloadType!, bundle.Payload!.Value.Span, artifact);
            Add("artifact-digest", bound, "the DSSE payload covers the artifact", boundWhy, Spec + " §4.5; in-toto Statement v1 subject");
        }
        else
        {
            signature = bundle.Signature!.Value.ToArray();
            signedBytes = artifact.Bytes ?? [];
            if (bundle.MessageDigest is { } md && bundle.DigestAlgorithm is "SHA2_256" or null)
            {
                Add("artifact-digest", CryptographicOperations.FixedTimeEquals(md.Span, artifact.Sha256), "the artifact matches the recorded digest", "the artifact does not match the digest recorded in the bundle", Spec + " §4.5");
            }
        }

        // Signer: certificate path or key.
        Certificate? leaf = null;
        PublicKeyInfo? signerKey = policy.Key;
        string? identity = null, issuer = null;
        DateTimeOffset? ca = null;
        IReadOnlyList<Certificate> path = [];
        if (policy.Key is null)
        {
            if (bundle.Certificates.Count == 0)
            {
                Add("certificate", false, string.Empty, "the bundle has no certificate but the policy asks for an identity", Spec + " §4.3");
                return new SigstoreVerification(checks, null, null, null);
            }

            if (!Certificate.TryParse(bundle.Certificates[0], out leaf) || leaf is null)
            {
                Add("certificate", false, string.Empty, "the leaf certificate cannot be parsed", Spec + " §4.3");
                return new SigstoreVerification(checks, null, null, null);
            }

            signerKey = leaf.PublicKey;
        }
        else if (bundle.Certificates.Count != 0)
        {
            Add("certificate", false, string.Empty, "the policy is key-based but the bundle carries a certificate", Spec + " §4.3");
        }

        // Authenticated times (client spec §4.2): time-stamp tokens, and log entries whose signed entry timestamp verifies.
        var times = new List<DateTimeOffset>();
        foreach (byte[] token in bundle.Rfc3161Timestamps)
        {
            DateTimeOffset? t = VerifyTimestamp(token, signature, root);
            if (t is null)
            {
                Add("timestamp", false, string.Empty, "a time-stamp token does not verify against a trusted time-stamp authority", Spec + " §4.2.1");
            }
            else
            {
                times.Add(t.Value);
                Add("timestamp", true, "a time-stamp token verifies", string.Empty, Spec + " §4.2.1");
            }
        }

        int logged = 0;
        foreach (SigstoreTlogEntry e in bundle.TlogEntries)
        {
            (bool ok, string why, bool timeTrusted) = VerifyTlogEntry(e, bundle, artifact, signature, leaf, signerKey, root, dsse);
            Add("transparency-log-entry", ok, $"entry {e.LogIndex} verifies", $"entry {e.LogIndex}: {why}", Spec + " §4.4");
            if (ok)
            {
                logged++;
                if (timeTrusted)
                {
                    times.Add(DateTimeOffset.FromUnixTimeSeconds(e.IntegratedTime));
                }
            }
        }

        if (requireTransparencyLog && logged == 0)
        {
            Add("transparency-log", false, string.Empty, "no transparency log entry verifies", Spec + " §4.4");
        }

        // Certificate chain at the authenticated time (hybrid model, §4.3).
        if (leaf is not null)
        {
            if (times.Count == 0)
            {
                Add("signing-time", false, string.Empty, "no authenticated time (signed log entry or time-stamp) is available to validate the certificate", Spec + " §4.2");
            }
            else
            {
                DateTimeOffset t = times.Min();
                ca = t;
                (bool ok, string why, IReadOnlyList<Certificate> p) = BuildPath(leaf, bundle, root, times);
                path = p;
                Add("certificate-path", ok, "the certificate chains to a trusted certificate authority at the signing time", why, Spec + " §4.3; RFC 5280 §6");
                if (ok)
                {
                    (bool sctOk, string sctWhy) = CheckSct(leaf, path, root);
                    Add("signed-certificate-timestamp", sctOk, "an embedded SCT verifies against a trusted CT log", sctWhy, Spec + " §4.3; RFC 6962 §3.2");
                }
            }

            (identity, issuer) = Identity(leaf);
            if (policy.Identity is not null)
            {
                Add("identity", identity == policy.Identity, "the certificate identity matches the policy", $"the certificate identity \"{identity}\" does not match the policy", Spec + " §4.3");
                Add("issuer", issuer == policy.Issuer, "the OIDC issuer matches the policy", $"the OIDC issuer \"{issuer}\" does not match the policy", Spec + " §4.3");
            }
        }

        // The signature itself.
        bool sigOk = signerKey is not null && VerifySig(signerKey, dsse, signedBytes, artifact, signature, bundle);
        Add("signature", sigOk, "the signature verifies under the signer's key", "the signature does not verify under the signer's key", Spec + " §4.5");
        return new SigstoreVerification(checks, identity, issuer, times.Count > 0 ? times.Min() : ca);
    }

    private const string InTotoPayloadType = "application/vnd.in-toto+json";

    /// <summary>
    /// Whether a DSSE payload is about the artifact: an in-toto statement must list the artifact's digest among its subjects; any other
    /// payload type must be the artifact itself.
    /// </summary>
    internal static (bool Ok, string Why) DsseCoversArtifact(string payloadType, ReadOnlySpan<byte> payload, SigstoreArtifact artifact)
    {
        if (payloadType != InTotoPayloadType)
        {
            bool same = artifact.Bytes is { } bytes ? payload.SequenceEqual(bytes) : CryptographicOperations.FixedTimeEquals(SHA256.HashData(payload), artifact.Sha256);
            return same ? (true, string.Empty) : (false, "the DSSE payload is not the artifact");
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(payload.ToArray(), new JsonDocumentOptions { MaxDepth = 32 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("subject", out JsonElement subjects) || subjects.ValueKind != JsonValueKind.Array)
            {
                return (false, "the in-toto statement has no subject list");
            }

            foreach (JsonElement subject in subjects.EnumerateArray())
            {
                if (subject.ValueKind != JsonValueKind.Object || !subject.TryGetProperty("digest", out JsonElement digests) || digests.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (JsonProperty d in digests.EnumerateObject())
                {
                    if (d.Value.ValueKind != JsonValueKind.String)
                    {
                        continue;
                    }

                    byte[]? mine = d.Name switch
                    {
                        "sha256" => artifact.Sha256,
                        "sha384" when artifact.Bytes is not null => SHA384.HashData(artifact.Bytes),
                        "sha512" when artifact.Bytes is not null => SHA512.HashData(artifact.Bytes),
                        _ => null,
                    };
                    if (mine is not null && string.Equals(d.Value.GetString(), Convert.ToHexStringLower(mine), StringComparison.OrdinalIgnoreCase))
                    {
                        return (true, string.Empty);
                    }
                }
            }

            return (false, "no subject of the in-toto statement has the artifact's digest");
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            return (false, "the DSSE payload is not a readable in-toto statement");
        }
    }

    /// <summary>DSSE pre-authentication encoding: <c>DSSEv1 SP len(type) SP type SP len(body) SP body</c>.</summary>
    internal static byte[] Pae(string payloadType, ReadOnlySpan<byte> payload)
    {
        byte[] type = Encoding.UTF8.GetBytes(payloadType);
        byte[] head = Encoding.ASCII.GetBytes($"DSSEv1 {type.Length} ");
        byte[] mid = Encoding.ASCII.GetBytes($" {payload.Length} ");
        return [.. head, .. type, .. mid, .. payload];
    }

    private static bool VerifySig(PublicKeyInfo key, bool dsse, byte[] signed, SigstoreArtifact artifact, byte[] sig, SigstoreBundle bundle)
    {
        try
        {
            switch (key.KeyAlgorithm)
            {
                case KeyAlgorithm.EllipticCurve:
                {
                    using ECDsa ec = key.ToECDsa();
                    HashAlgorithmName h = ec.KeySize switch { 384 => HashAlgorithmName.SHA384, 521 => HashAlgorithmName.SHA512, _ => HashAlgorithmName.SHA256 };
                    if (dsse || artifact.Bytes is not null)
                    {
                        return ec.VerifyData(signed, sig, h, DSASignatureFormat.Rfc3279DerSequence);
                    }

                    // Digest only: the signature is over the SHA-256 digest of the artifact (P-256).
                    return h == HashAlgorithmName.SHA256 && ec.VerifyHash(artifact.Sha256, sig, DSASignatureFormat.Rfc3279DerSequence);
                }

                case KeyAlgorithm.Rsa:
                {
                    if (!RecursiveAI.OneCrypto.Internal.PlatformSignatures.RsaSignatureInRange(key, sig))
                    {
                        return false; // RFC 8017 §8.2.2 step 1, on every platform
                    }

                    using RSA rsa = key.ToRsa();
                    return dsse || artifact.Bytes is not null
                        ? rsa.VerifyData(signed, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                        : rsa.VerifyHash(artifact.Sha256, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }

                case KeyAlgorithm.Ed25519:
                    return (dsse || artifact.Bytes is not null) && Ed25519.Verify(key.KeyBits.Span, signed, sig);
                default:
                    return false;
            }
        }
        // A key the platform cannot import (an unknown curve in a received certificate) is a signature that does not verify.
        catch (Exception e) when (e is CryptographicException or AlgorithmNotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    // ---- certificate ----

    private static (string? Identity, string? Issuer) Identity(Certificate leaf)
    {
        string? id = null;
        // A malformed extension in a received certificate is no identity, never an exception.
        if (leaf.TryGetExtension(out SubjectAlternativeName? san) && san is not null)
        {
            foreach (GeneralName n in san.Names)
            {
                if (n.Kind is GeneralNameKind.Rfc822Name or GeneralNameKind.Uri or GeneralNameKind.DnsName)
                {
                    id = n.Value;
                    break;
                }

                if (n.Kind == GeneralNameKind.OtherName && n.OtherNameValue is { IsEmpty: false } v && v.Span[0] == 0x0c)
                {
                    id = DerUtf8String(v.Span);
                    break;
                }
            }
        }

        string? issuer = null;
        if (leaf.Extensions.Find(OidIssuerV2) is { } e2)
        {
            issuer = DerUtf8String(e2.Value.Span);
        }
        else if (leaf.Extensions.Find(OidIssuerV1) is { } e1)
        {
            issuer = Encoding.UTF8.GetString(e1.Value.Span);
        }

        return (id, issuer);
    }

    // A DER UTF8String (tag 0x0c) whose length covers the rest of the value exactly; null for anything else.
    private static string? DerUtf8String(ReadOnlySpan<byte> der)
    {
        if (der.Length < 2 || der[0] != 0x0c)
        {
            return null;
        }

        int offset = 2;
        int length = der[1];
        if (length >= 0x80)
        {
            int n = length & 0x7f;
            if (n is 0 or > 3 || der.Length < 2 + n)
            {
                return null;
            }

            length = 0;
            for (int i = 0; i < n; i++)
            {
                length = (length << 8) | der[2 + i];
            }

            offset = 2 + n;
        }

        if (der.Length - offset != length)
        {
            return null;
        }

        try
        {
            return new UTF8Encoding(false, true).GetString(der[offset..]);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static (bool Ok, string Why, IReadOnlyList<Certificate> Path) BuildPath(Certificate leaf, SigstoreBundle bundle, SigstoreTrustedRoot root, List<DateTimeOffset> times)
    {
        // The leaf is the only bundle certificate that may be used as-is; intermediates must come from the trusted root (client spec §4.6).
        // An extension that is present but malformed fails the certificate: it is received data and must not throw out of verification.
        if (!leaf.TryGetExtension(out BasicConstraints? bc) || !leaf.TryGetExtension(out KeyUsageExtension? ku) || !leaf.TryGetExtension(out ExtendedKeyUsage? eku))
        {
            return (false, "an extension of the leaf certificate is malformed", []);
        }

        if (bc is { IsCA: true })
        {
            return (false, "the leaf certificate is a CA certificate", []);
        }

        if (ku is not null && !ku.Usages.HasFlag(KeyUsages.DigitalSignature))
        {
            return (false, "the leaf certificate's key usage does not allow digital signatures", []);
        }

        if (eku is null || !eku.Purposes.Contains(OidCodeSigning))
        {
            return (false, "the leaf certificate does not have the code-signing extended key usage", []);
        }

        string lastWhy = "no certificate authority in the trusted root issued this certificate";
        foreach (SigstoreTrustedAuthority auth in root.CertificateAuthorities)
        {
            var certs = new List<Certificate>();
            foreach (byte[] der in auth.Chain)
            {
                if (Certificate.TryParse(der, out Certificate? c) && c is not null)
                {
                    certs.Add(c);
                }
            }

            var path = new List<Certificate> { leaf };
            Certificate cur = leaf;
            bool rooted = false;
            for (int depth = 0; depth < 8; depth++)
            {
                Certificate? issuer = certs.FirstOrDefault(c => c.Subject.Matches(cur.Issuer) && cur.VerifySignature(c).IsValid);
                if (issuer is null)
                {
                    break;
                }

                if (!issuer.TryGetExtension(out BasicConstraints? ibc) || !issuer.TryGetExtension(out KeyUsageExtension? iku) || ibc is not { IsCA: true } || iku is not null && !iku.Usages.HasFlag(KeyUsages.KeyCertSign))
                {
                    lastWhy = "an issuing certificate is not a CA certificate allowed to sign certificates";
                    break;
                }

                path.Add(issuer);
                if (issuer.IsSelfIssued)
                {
                    rooted = true;
                    break;
                }

                cur = issuer;
            }

            if (!rooted)
            {
                continue;
            }

            // Hybrid model: every certificate must be valid at every authenticated time, and so must the CA's own window.
            foreach (DateTimeOffset t in times)
            {
                if (!auth.ValidAt(t) || path.Any(c => t < c.NotBefore || t > c.NotAfter))
                {
                    lastWhy = $"a certificate in the path is not valid at the signing time {t:u}";
                    rooted = false;
                    break;
                }
            }

            if (rooted)
            {
                return (true, string.Empty, path);
            }
        }

        return (false, lastWhy, []);
    }

    // ---- signed certificate timestamp (RFC 6962 §3.2) ----

    private static (bool Ok, string Why) CheckSct(Certificate leaf, IReadOnlyList<Certificate> path, SigstoreTrustedRoot root)
    {
        Extension? ext = leaf.Extensions.Find(OidSct);
        if (ext is null || path.Count < 2)
        {
            return (false, "the leaf certificate has no embedded SCT");
        }

        try
        {
            ReadOnlySpan<byte> v = ext.Value.Span;
            int off = v[1] < 0x80 ? 2 : 2 + (v[1] & 0x7f);
            ReadOnlySpan<byte> list = v[off..];
            int total = BinaryPrimitives.ReadUInt16BigEndian(list);
            list = list.Slice(2, total);
            byte[] tbs = TbsWithoutSct(leaf);
            byte[] issuerKeyHash = SHA256.HashData(path[1].PublicKey.Encoded.Span);
            while (!list.IsEmpty)
            {
                int len = BinaryPrimitives.ReadUInt16BigEndian(list);
                ReadOnlySpan<byte> sct = list.Slice(2, len);
                list = list[(2 + len)..];
                if (sct[0] != 0)
                {
                    continue;
                }

                ReadOnlySpan<byte> logId = sct.Slice(1, 32);
                ulong ts = BinaryPrimitives.ReadUInt64BigEndian(sct[33..]);
                int extLen = BinaryPrimitives.ReadUInt16BigEndian(sct[41..]);
                ReadOnlySpan<byte> sctExt = sct.Slice(43, extLen);
                int p = 43 + extLen;
                if (sct[p] != 4 || sct[p + 1] != 3)
                {
                    continue; // only ecdsa-with-SHA256 SCTs
                }

                int sigLen = BinaryPrimitives.ReadUInt16BigEndian(sct[(p + 2)..]);
                ReadOnlySpan<byte> sig = sct.Slice(p + 4, sigLen);
                var signed = new List<byte> { 0, 0 };
                Span<byte> t8 = new byte[8];
                BinaryPrimitives.WriteUInt64BigEndian(t8, ts);
                signed.AddRange(t8.ToArray());
                signed.AddRange([0, 1]);
                signed.AddRange(issuerKeyHash);
                signed.AddRange([(byte)(tbs.Length >> 16), (byte)(tbs.Length >> 8), (byte)tbs.Length]);
                signed.AddRange(tbs);
                signed.AddRange([(byte)(extLen >> 8), (byte)extLen]);
                signed.AddRange(sctExt.ToArray());
                DateTimeOffset when = DateTimeOffset.FromUnixTimeMilliseconds((long)ts);
                foreach (SigstoreTrustedKey log in root.CertificateTransparencyLogs)
                {
                    if (!log.KeyId.Span.SequenceEqual(logId) || !log.ValidAt(when))
                    {
                        continue;
                    }

                    PublicKeyInfo key = PublicKeyInfo.Parse(log.SubjectPublicKeyInfo);
                    if (key.KeyAlgorithm == KeyAlgorithm.EllipticCurve && key.ToECDsa().VerifyData([.. signed], sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                    {
                        return (true, string.Empty);
                    }
                }
            }

            return (false, "no embedded SCT verifies against a trusted certificate transparency log");
        }
        catch (Exception e) when (e is ArgumentException or IndexOutOfRangeException or CryptographicException or AlgorithmNotSupportedException or FormatException)
        {
            return (false, "the embedded SCT list is malformed");
        }
    }

    private static byte[] Wrap(byte tag, ReadOnlySpan<byte> content)
    {
        var o = new List<byte> { tag };
        if (content.Length < 0x80)
        {
            o.Add((byte)content.Length);
        }
        else if (content.Length < 0x100)
        {
            o.AddRange([0x81, (byte)content.Length]);
        }
        else if (content.Length < 0x10000)
        {
            o.AddRange([0x82, (byte)(content.Length >> 8), (byte)content.Length]);
        }
        else
        {
            o.AddRange([0x83, (byte)(content.Length >> 16), (byte)(content.Length >> 8), (byte)content.Length]);
        }

        o.AddRange(content.ToArray());
        return [.. o];
    }

    private static (int Header, int Length) Tlv(ReadOnlySpan<byte> d)
    {
        int l = d[1];
        if (l < 0x80)
        {
            return (2, l);
        }

        int n = l & 0x7f, v = 0;
        for (int i = 0; i < n; i++)
        {
            v = (v << 8) | d[2 + i];
        }

        return (2 + n, v);
    }

    /// <summary>The TBSCertificate with the SCT list extension removed, as RFC 6962 §3.2 requires for a precertificate's signed data.</summary>
    private static byte[] TbsWithoutSct(Certificate leaf)
    {
        ReadOnlySpan<byte> tbs = leaf.TbsCertificate.Span;
        (int h, int l) = Tlv(tbs);
        ReadOnlySpan<byte> body = tbs.Slice(h, l);
        var parts = new List<byte>();
        int pos = 0;
        while (pos < body.Length)
        {
            (int ch, int cl) = Tlv(body[pos..]);
            ReadOnlySpan<byte> child = body.Slice(pos, ch + cl);
            if (child[0] == 0xA3)
            {
                (int eh, int el) = Tlv(child[ch..]);
                ReadOnlySpan<byte> exts = child.Slice(ch + eh, el);
                var kept = new List<byte>();
                int ep = 0;
                while (ep < exts.Length)
                {
                    (int xh, int xl) = Tlv(exts[ep..]);
                    ReadOnlySpan<byte> x = exts.Slice(ep, xh + xl);
                    if (!IsSctExtension(x))
                    {
                        kept.AddRange(x.ToArray());
                    }

                    ep += xh + xl;
                }

                parts.AddRange(Wrap(0xA3, Wrap(0x30, kept.ToArray())));
            }
            else
            {
                parts.AddRange(child.ToArray());
            }

            pos += ch + cl;
        }

        return Wrap(0x30, parts.ToArray());
    }

    private static bool IsSctExtension(ReadOnlySpan<byte> ext)
    {
        // An Extension starts with SEQUENCE, then the OID 1.3.6.1.4.1.11129.2.4.2.
        ReadOnlySpan<byte> oid = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
        (int h, _) = Tlv(ext);
        return ext.Length >= h + oid.Length && ext.Slice(h, oid.Length).SequenceEqual(oid);
    }

    // ---- time-stamps ----

    private static DateTimeOffset? VerifyTimestamp(byte[] token, byte[] signature, SigstoreTrustedRoot root)
    {
        try
        {
            foreach (SigstoreTrustedAuthority tsa in root.TimestampAuthorities)
            {
                var anchors = new List<TrustAnchor>();
                var extra = new List<Certificate>();
                foreach (byte[] der in tsa.Chain)
                {
                    if (Certificate.TryParse(der, out Certificate? c) && c is not null)
                    {
                        if (c.IsSelfIssued)
                        {
                            anchors.Add(TrustAnchor.FromCertificate(c));
                        }
                        else
                        {
                            extra.Add(c);
                        }
                    }
                }

                if (anchors.Count == 0)
                {
                    continue;
                }

                TimeStampRequest req = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = HashAlgorithmName.SHA256, MessageImprint = SHA256.HashData(signature), CertReq = true });
                TimeStampReport rep = TimeStampVerifier.Verify(req, token, new TimeStampVerifyOptions { ExtraCertificates = extra, TrustAnchors = anchors, ReferenceTime = null });
                // The trusted root pins the authority's chain; Sigstore does not ask for revocation data on it, so an authority whose revocation no data settled still counts.
                if (rep.Info is { } info && rep.Outcome is VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown && tsa.ValidAt(info.GenTime))
                {
                    return info.GenTime;
                }
            }
        }
        catch (Exception e) when (e is FormatException or CryptographicException or AlgorithmNotSupportedException or ArgumentException)
        {
            return null;
        }

        return null;
    }

    // ---- transparency log ----

    private static (bool Ok, string Why, bool TimeTrusted) VerifyTlogEntry(SigstoreTlogEntry e, SigstoreBundle bundle, SigstoreArtifact artifact, byte[] signature, Certificate? leaf, PublicKeyInfo? signerKey, SigstoreTrustedRoot root, bool dsse)
    {
        SigstoreTrustedKey? log = root.TransparencyLogs.FirstOrDefault(l => l.KeyId.Span.SequenceEqual(e.LogId.Span));
        if (log is null)
        {
            return (false, "the log is not in the trusted root", false);
        }

        PublicKeyInfo logKey;
        try
        {
            logKey = PublicKeyInfo.Parse(log.SubjectPublicKeyInfo);
        }
        catch (FormatException)
        {
            return (false, "the log's public key in the trusted root is malformed", false);
        }

        if (e.CanonicalizedBody is null)
        {
            return (false, "the entry has no canonicalized body", false);
        }

        byte[] body = e.CanonicalizedBody.Value.ToArray();
        bool timeTrusted = false;
        if (e.SignedEntryTimestamp is { } set)
        {
            // Rekor v1: the signed entry timestamp covers the canonical JSON of body, integratedTime, logID and logIndex.
            string payload = $"{{\"body\":\"{Convert.ToBase64String(body)}\",\"integratedTime\":{e.IntegratedTime},\"logID\":\"{Convert.ToHexStringLower(e.LogId.Span)}\",\"logIndex\":{e.LogIndex}}}";
            if (!VerifyWithLogKey(logKey, Encoding.UTF8.GetBytes(payload), set.Span))
            {
                return (false, "the signed entry timestamp does not verify", false);
            }

            if (!log.ValidAt(DateTimeOffset.FromUnixTimeSeconds(e.IntegratedTime)))
            {
                return (false, "the log key was not valid at the integrated time", false);
            }

            timeTrusted = true;
        }

        if (e.InclusionProof is { } p)
        {
            if (p.LogIndex < 0 || p.TreeSize <= p.LogIndex)
            {
                return (false, "the inclusion proof's index or tree size is inconsistent", false);
            }

            byte[] leafHash = SHA256.HashData([0, .. body]);
            if (!MerkleRoot(leafHash, p.LogIndex, p.TreeSize, p.Hashes, p.RootHash.Span))
            {
                return (false, "the inclusion proof does not lead to the stated root", false);
            }

            if (p.Checkpoint is null || !CheckpointVerifies(p.Checkpoint, logKey, e.LogId.Span, p.TreeSize, p.RootHash.Span))
            {
                return (false, "the checkpoint is missing, does not match the proof, or its signature does not verify", false);
            }
        }
        else if (e.SignedEntryTimestamp is null || !bundle.MediaType.EndsWith("version=0.1", StringComparison.Ordinal))
        {
            // Bundles after v0.1 must carry an inclusion proof; v0.1 may rely on the signed entry timestamp alone.
            return (false, "the entry has no inclusion proof", false);
        }

        (bool bodyOk, string why) = BodyMatches(body, e, bundle, artifact, signature, leaf, signerKey, dsse);
        return bodyOk ? (true, string.Empty, timeTrusted) : (false, why, false);
    }

    private static bool VerifyWithLogKey(PublicKeyInfo key, byte[] data, ReadOnlySpan<byte> sig)
    {
        try
        {
            switch (key.KeyAlgorithm)
            {
                case KeyAlgorithm.EllipticCurve:
                    using (ECDsa ec = key.ToECDsa())
                    {
                        HashAlgorithmName h = ec.KeySize == 384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
                        return ec.VerifyData(data, sig, h, DSASignatureFormat.Rfc3279DerSequence);
                    }

                case KeyAlgorithm.Ed25519:
                    return Ed25519.Verify(key.KeyBits.Span, data, sig);
                case KeyAlgorithm.Rsa:
                    if (!RecursiveAI.OneCrypto.Internal.PlatformSignatures.RsaSignatureInRange(key, sig))
                    {
                        return false; // RFC 8017 §8.2.2 step 1, on every platform
                    }

                    using (RSA rsa = key.ToRsa())
                    {
                        return rsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    }

                default:
                    return false;
            }
        }
        catch (Exception e) when (e is CryptographicException or AlgorithmNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>RFC 9162 §2.1.3.2 / RFC 6962 §2.1.1: recomputes the root from a leaf hash and its audit path.</summary>
    internal static bool MerkleRoot(byte[] leafHash, long index, long size, IReadOnlyList<byte[]> path, ReadOnlySpan<byte> expectedRoot)
    {
        long fn = index, sn = size - 1;
        byte[] r = leafHash;
        foreach (byte[] p in path)
        {
            if (sn == 0)
            {
                return false;
            }

            if ((fn & 1) == 1 || fn == sn)
            {
                r = SHA256.HashData([1, .. p, .. r]);
                if ((fn & 1) == 0)
                {
                    while ((fn & 1) == 0 && fn != 0)
                    {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            }
            else
            {
                r = SHA256.HashData([1, .. r, .. p]);
            }

            fn >>= 1;
            sn >>= 1;
        }

        return sn == 0 && CryptographicOperations.FixedTimeEquals(r, expectedRoot);
    }

    /// <summary>A signed-note checkpoint (C2SP signed-note, tlog-checkpoint): origin, tree size and root hash, signed by the log.</summary>
    private static bool CheckpointVerifies(string envelope, PublicKeyInfo logKey, ReadOnlySpan<byte> logId, long treeSize, ReadOnlySpan<byte> root)
    {
        int split = envelope.IndexOf("\n\n", StringComparison.Ordinal);
        if (split < 0)
        {
            return false;
        }

        string text = envelope[..(split + 1)];
        string[] lines = text.Split('\n');
        if (lines.Length < 4 || !long.TryParse(lines[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long size) || size != treeSize)
        {
            return false;
        }

        try
        {
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(lines[2]), root))
            {
                return false;
            }
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] data = Encoding.UTF8.GetBytes(text);
        foreach (string line in envelope[(split + 2)..].Split('\n'))
        {
            if (!line.StartsWith("\u2014 ", StringComparison.Ordinal))
            {
                continue;
            }

            int sp = line.LastIndexOf(' ');
            try
            {
                byte[] blob = Convert.FromBase64String(line[(sp + 1)..]);
                // C2SP signed-note: a 4-byte key hint (the first four bytes of the log's key id), then the signature.
                if (blob.Length > 4 && blob.AsSpan(0, 4).SequenceEqual(logId[..4]) && VerifyWithLogKey(logKey, data, blob.AsSpan(4)))
                {
                    return true;
                }
            }
            catch (FormatException)
            {
                continue;
            }
        }

        return false;
    }

    private static (bool Ok, string Why) BodyMatches(byte[] body, SigstoreTlogEntry e, SigstoreBundle bundle, SigstoreArtifact artifact, byte[] signature, Certificate? leaf, PublicKeyInfo? signerKey, bool dsse)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body);
            JsonElement r = doc.RootElement;
            string kind = Pj.Str(r, "kind", true)!;
            if (kind != e.Kind)
            {
                return (false, "the entry body's kind differs from the bundle's");
            }

            JsonElement spec = Pj.Obj(r, "spec");
            byte[] payloadDigest = dsse ? SHA256.HashData(bundle.Payload!.Value.Span) : artifact.Sha256;
            // A hashedrekord entry for a DSSE bundle commits to the hash of the pre-authentication encoding (client spec §4.4).
            byte[] entryDigest = dsse ? SHA256.HashData(Pae(bundle.PayloadType!, bundle.Payload!.Value.Span)) : artifact.Sha256;
            var sigs = new List<byte[]>();
            var signers = new List<byte[]>();
            if (Pj.Has(spec, "hashedRekordV002"))
            {
                // Rekor v2: protobuf-JSON, digest and signature as base64, the verifier as a DER certificate or key.
                JsonElement h = Pj.Obj(spec, "hashedRekordV002");
                if (!CryptographicOperations.FixedTimeEquals(Pj.Bytes(Pj.Obj(h, "data"), "digest", true)!, entryDigest))
                {
                    return (false, "the entry's artifact hash does not match the artifact");
                }

                JsonElement s = Pj.Obj(h, "signature");
                sigs.Add(Pj.Bytes(s, "content", true)!);
                signers.Add(VerifierDer(Pj.Obj(s, "verifier")));
            }
            else if (Pj.Has(spec, "dsseV002"))
            {
                if (!dsse)
                {
                    return (false, "a DSSE entry for a message-signature bundle");
                }

                JsonElement d = Pj.Obj(spec, "dsseV002");
                if (!CryptographicOperations.FixedTimeEquals(Pj.Bytes(Pj.Obj(d, "payloadHash"), "digest", true)!, payloadDigest))
                {
                    return (false, "the entry's payload hash does not match the envelope payload");
                }

                foreach (JsonElement s in Pj.Arr(d, "signatures", true))
                {
                    sigs.Add(Pj.Bytes(s, "content", true)!);
                    signers.Add(VerifierDer(Pj.Obj(s, "verifier")));
                }
            }
            else if (kind == "hashedrekord")
            {
                JsonElement hash = Pj.Obj(Pj.Obj(spec, "data"), "hash");
                if (!string.Equals(Pj.Str(hash, "algorithm"), "sha256", StringComparison.Ordinal) || !string.Equals(Pj.Str(hash, "value", true), Convert.ToHexStringLower(entryDigest), StringComparison.OrdinalIgnoreCase))
                {
                    return (false, "the entry's artifact hash does not match the artifact");
                }

                JsonElement s = Pj.Obj(spec, "signature");
                sigs.Add(Pj.Bytes(s, "content", true)!);
                signers.Add(PemDer(Pj.Bytes(Pj.Obj(s, "publicKey"), "content", true)!));
            }
            else if (kind is "dsse" or "intoto")
            {
                if (!dsse)
                {
                    return (false, "a DSSE entry for a message-signature bundle");
                }

                JsonElement content = kind == "intoto" ? Pj.Obj(spec, "content") : spec;
                if (!string.Equals(Pj.Str(Pj.Obj(content, "payloadHash"), "value", true), Convert.ToHexStringLower(payloadDigest), StringComparison.OrdinalIgnoreCase))
                {
                    return (false, "the entry's payload hash does not match the envelope payload");
                }

                JsonElement env = kind == "intoto" ? Pj.Obj(content, "envelope") : content;
                foreach (JsonElement s in Pj.Arr(env, "signatures", true))
                {
                    byte[] raw = Pj.Bytes(s, kind == "intoto" ? "sig" : "signature", true)!;
                    sigs.Add(raw);
                    sigs.Add(DoubleDecode(raw)); // intoto 0.0.2 stores the signature as base64 of its base64 text
                    byte[]? v = Pj.Bytes(s, "publicKey") ?? Pj.Bytes(s, "verifier");
                    if (v is not null)
                    {
                        signers.Add(PemDer(v));
                    }
                }
            }
            else
            {
                return (false, $"the entry kind \"{kind}\" is not supported");
            }

            if (!sigs.Any(x => x.AsSpan().SequenceEqual(signature)))
            {
                return (false, "the entry's signature differs from the bundle's");
            }

            if (leaf is not null)
            {
                if (!signers.Any(v => v.AsSpan().SequenceEqual(leaf.Encoded.Span)))
                {
                    return (false, "the entry's certificate differs from the bundle's");
                }
            }
            else if (signerKey is not null && !signers.Any(v => v.AsSpan().SequenceEqual(signerKey.Encoded.Span)))
            {
                return (false, "the entry's public key differs from the policy key");
            }

            return (true, string.Empty);
        }
        catch (Exception ex) when (ex is JsonException or SigstoreParseException or FormatException or ArgumentException)
        {
            return (false, "the entry body is malformed");
        }
    }

    private static byte[] VerifierDer(JsonElement verifier) =>
        Pj.Has(verifier, "x509Certificate") ? Pj.Bytes(Pj.Obj(verifier, "x509Certificate"), "rawBytes", true)! : Pj.Bytes(Pj.Obj(verifier, "publicKey"), "rawBytes", true)!;

    private static byte[] DoubleDecode(byte[] raw)
    {
        try
        {
            return Convert.FromBase64String(Encoding.ASCII.GetString(raw));
        }
        catch (FormatException)
        {
            return [];
        }
    }

    /// <summary>A Rekor v1 entry stores a certificate or key as the base64 of its PEM text; this returns the DER inside, or empty.</summary>
    private static byte[] PemDer(byte[] pemBytes)
    {
        try
        {
            string[] lines = Encoding.UTF8.GetString(pemBytes).Replace("\r", string.Empty, StringComparison.Ordinal).Split('\n');
            return Convert.FromBase64String(string.Concat(lines.Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal))));
        }
        catch (FormatException)
        {
            return [];
        }
    }
}
