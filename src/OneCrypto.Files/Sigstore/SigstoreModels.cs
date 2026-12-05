using System.Text.Json;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>What went wrong while reading a Sigstore bundle or trusted root.</summary>
public enum SigstoreParseError
{
    /// <summary>The text is not JSON, or a field has the wrong type.</summary>
    Malformed,

    /// <summary>The bundle's media type or version is not one this library reads.</summary>
    UnsupportedVersion,

    /// <summary>A required field is missing.</summary>
    MissingField,

    /// <summary>A resource limit was exceeded.</summary>
    LimitExceeded,
}

/// <summary>Raised for a malformed Sigstore bundle or trusted root; <c>TryParse</c> beside each parser avoids the exception.</summary>
public sealed class SigstoreParseException : FormatException
{
    /// <summary>Creates an exception.</summary>
    public SigstoreParseException(SigstoreParseError error, string message)
        : base(message) => Error = error;

    /// <summary>Creates an exception with no details.</summary>
    public SigstoreParseException()
        : this(SigstoreParseError.Malformed, "malformed Sigstore data") { }

    /// <summary>Creates an exception with a message.</summary>
    public SigstoreParseException(string message)
        : this(SigstoreParseError.Malformed, message) { }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public SigstoreParseException(string message, Exception innerException)
        : base(message, innerException) { }

    /// <summary>The kind of failure.</summary>
    public SigstoreParseError Error { get; }
}

/// <summary>Typed access to protobuf-JSON fields (bytes are base64, 64-bit integers are strings or numbers).</summary>
internal static class Pj
{
    public const int MaxBytes = 16 << 20;

    public static JsonElement Doc(string json, out JsonDocument doc)
    {
        if (json.Length > MaxBytes)
        {
            throw new SigstoreParseException(SigstoreParseError.LimitExceeded, "the JSON document is too large");
        }

        try
        {
            doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        }
        catch (JsonException e)
        {
            throw new SigstoreParseException("the JSON is malformed: " + e.Message, e);
        }

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new SigstoreParseException(SigstoreParseError.Malformed, "the JSON document is not an object");
        }

        return doc.RootElement;
    }

    public static bool Has(JsonElement e, string name) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind != JsonValueKind.Null;

    public static JsonElement Obj(JsonElement e, string name, bool required = true)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v))
        {
            return v.ValueKind == JsonValueKind.Object ? v : throw new SigstoreParseException(SigstoreParseError.Malformed, $"\"{name}\" is not an object");
        }

        return required ? throw new SigstoreParseException(SigstoreParseError.MissingField, $"\"{name}\" is missing") : default;
    }

    public static IEnumerable<JsonElement> Arr(JsonElement e, string name, bool required = false)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v))
        {
            if (v.ValueKind != JsonValueKind.Array)
            {
                throw new SigstoreParseException(SigstoreParseError.Malformed, $"\"{name}\" is not an array");
            }

            return v.EnumerateArray();
        }

        return required ? throw new SigstoreParseException(SigstoreParseError.MissingField, $"\"{name}\" is missing") : [];
    }

    public static string? Str(JsonElement e, string name, bool required = false)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v))
        {
            if (v.ValueKind == JsonValueKind.Null)
            {
                return required ? throw new SigstoreParseException(SigstoreParseError.MissingField, $"\"{name}\" is null") : null;
            }

            return v.ValueKind == JsonValueKind.String ? v.GetString() : throw new SigstoreParseException(SigstoreParseError.Malformed, $"\"{name}\" is not a string");
        }

        return required ? throw new SigstoreParseException(SigstoreParseError.MissingField, $"\"{name}\" is missing") : null;
    }

    public static byte[]? Bytes(JsonElement e, string name, bool required = false)
    {
        string? s = Str(e, name, required);
        if (s is null)
        {
            return null;
        }

        try
        {
            return Convert.FromBase64String(s);
        }
        catch (FormatException)
        {
            throw new SigstoreParseException(SigstoreParseError.Malformed, $"\"{name}\" is not valid base64");
        }
    }

    public static long? Long(JsonElement e, string name, bool required = false)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v))
        {
            if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out long n))
            {
                return n;
            }

            if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out long m))
            {
                return m;
            }

            throw new SigstoreParseException(SigstoreParseError.Malformed, $"\"{name}\" is not an integer");
        }

        return required ? throw new SigstoreParseException(SigstoreParseError.MissingField, $"\"{name}\" is missing") : null;
    }
}

/// <summary>A transparency log entry in a bundle (protobuf-specs <c>TransparencyLogEntry</c>).</summary>
public sealed class SigstoreTlogEntry
{
    internal SigstoreTlogEntry(long logIndex, byte[] logId, string kind, string version, long integratedTime, byte[]? signedEntryTimestamp, SigstoreInclusionProof? proof, byte[]? body)
    {
        LogIndex = logIndex;
        LogId = logId;
        Kind = kind;
        Version = version;
        IntegratedTime = integratedTime;
        SignedEntryTimestamp = signedEntryTimestamp is { Length: > 0 } ? (ReadOnlyMemory<byte>?)signedEntryTimestamp : null;
        InclusionProof = proof;
        CanonicalizedBody = body is null ? null : (ReadOnlyMemory<byte>?)body;
    }

    /// <summary>The entry's index in the log.</summary>
    public long LogIndex { get; }

    /// <summary>The log's key id (SHA-256 of its public key).</summary>
    public ReadOnlyMemory<byte> LogId { get; }

    /// <summary>The entry kind, such as <c>hashedrekord</c> or <c>dsse</c>.</summary>
    public string Kind { get; }

    /// <summary>The entry kind's version.</summary>
    public string Version { get; }

    /// <summary>The time the log says it integrated the entry, in seconds since the Unix epoch; trusted only when the signed entry timestamp verifies.</summary>
    public long IntegratedTime { get; }

    /// <summary>The log's signature over the entry (the inclusion promise), or null.</summary>
    public ReadOnlyMemory<byte>? SignedEntryTimestamp { get; }

    /// <summary>The Merkle inclusion proof, or null.</summary>
    public SigstoreInclusionProof? InclusionProof { get; }

    /// <summary>The canonicalized entry body, or null when the bundle omits it.</summary>
    public ReadOnlyMemory<byte>? CanonicalizedBody { get; }
}

/// <summary>A Merkle inclusion proof with its signed checkpoint.</summary>
public sealed class SigstoreInclusionProof
{
    internal SigstoreInclusionProof(long logIndex, byte[] rootHash, long treeSize, IReadOnlyList<byte[]> hashes, string? checkpoint)
    {
        LogIndex = logIndex;
        RootHash = rootHash;
        TreeSize = treeSize;
        Hashes = hashes;
        Checkpoint = checkpoint;
    }

    /// <summary>The leaf's index.</summary>
    public long LogIndex { get; }

    /// <summary>The tree's root hash.</summary>
    public ReadOnlyMemory<byte> RootHash { get; }

    /// <summary>The tree size.</summary>
    public long TreeSize { get; }

    /// <summary>The audit path, leaf side first.</summary>
    public IReadOnlyList<byte[]> Hashes { get; }

    /// <summary>The checkpoint as a signed note, or null.</summary>
    public string? Checkpoint { get; }
}

/// <summary>A Sigstore bundle (protobuf-specs <c>Bundle</c>, versions 0.1 to 0.3), read from its JSON form. Every field is kept as received.</summary>
public sealed class SigstoreBundle
{
    internal SigstoreBundle(string mediaType, IReadOnlyList<byte[]> certificates, bool singleCertificateForm, byte[]? publicKeyHint, IReadOnlyList<SigstoreTlogEntry> entries, IReadOnlyList<byte[]> timestamps, byte[]? messageDigest, string? digestAlgorithm, byte[]? signature, string? payloadType, byte[]? payload, IReadOnlyList<(byte[] Signature, string KeyId)> dsseSignatures)
    {
        MediaType = mediaType;
        Certificates = certificates;
        SingleCertificateForm = singleCertificateForm;
        PublicKeyHint = publicKeyHint;
        TlogEntries = entries;
        Rfc3161Timestamps = timestamps;
        MessageDigest = messageDigest is null ? null : (ReadOnlyMemory<byte>?)messageDigest;
        DigestAlgorithm = digestAlgorithm;
        Signature = signature is null ? null : (ReadOnlyMemory<byte>?)signature;
        PayloadType = payloadType;
        Payload = payload is null ? null : (ReadOnlyMemory<byte>?)payload;
        DsseSignatures = dsseSignatures;
    }

    /// <summary>The bundle's media type, which carries its version.</summary>
    public string MediaType { get; }

    /// <summary>The certificates, leaf first (a chain in v0.1 and v0.2, one certificate in v0.3), as DER; empty for key-based bundles.</summary>
    public IReadOnlyList<byte[]> Certificates { get; }

    /// <summary>True when the bundle uses the single <c>certificate</c> form of v0.3.</summary>
    public bool SingleCertificateForm { get; }

    /// <summary>The public key hint of a key-based bundle, or null.</summary>
    public ReadOnlyMemory<byte>? PublicKeyHint { get; }

    /// <summary>The transparency log entries.</summary>
    public IReadOnlyList<SigstoreTlogEntry> TlogEntries { get; }

    /// <summary>Signed RFC 3161 time-stamp tokens (DER) over the signature.</summary>
    public IReadOnlyList<byte[]> Rfc3161Timestamps { get; }

    /// <summary>For a message-signature bundle: the artifact digest the signer recorded.</summary>
    public ReadOnlyMemory<byte>? MessageDigest { get; }

    /// <summary>The digest algorithm name of <see cref="MessageDigest"/> (<c>SHA2_256</c> and so on).</summary>
    public string? DigestAlgorithm { get; }

    /// <summary>The signature of a message-signature bundle.</summary>
    public ReadOnlyMemory<byte>? Signature { get; }

    /// <summary>For a DSSE bundle: the payload type.</summary>
    public string? PayloadType { get; }

    /// <summary>For a DSSE bundle: the payload bytes.</summary>
    public ReadOnlyMemory<byte>? Payload { get; }

    /// <summary>For a DSSE bundle: the envelope's signatures and key ids.</summary>
    public IReadOnlyList<(byte[] Signature, string KeyId)> DsseSignatures { get; }

    /// <summary>True for a DSSE (attestation) bundle.</summary>
    public bool IsDsse => Payload is not null;

    /// <summary>Reads a bundle from its JSON text.</summary>
    /// <exception cref="SigstoreParseException">The JSON is malformed, a required field is missing or the version is unsupported.</exception>
    public static SigstoreBundle Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        JsonElement root = Pj.Doc(json, out JsonDocument doc);
        using (doc)
        {
            string media = Pj.Str(root, "mediaType", true)!;
            bool known = media.StartsWith("application/vnd.dev.sigstore.bundle+json;version=0.", StringComparison.Ordinal) || media.StartsWith("application/vnd.dev.sigstore.bundle.v0.", StringComparison.Ordinal);
            if (!known)
            {
                throw new SigstoreParseException(SigstoreParseError.UnsupportedVersion, $"the media type \"{media}\" is not a supported bundle version");
            }

            JsonElement vm = Pj.Obj(root, "verificationMaterial");
            var certs = new List<byte[]>();
            bool single = false;
            byte[]? hint = null;
            if (Pj.Has(vm, "x509CertificateChain"))
            {
                foreach (JsonElement c in Pj.Arr(Pj.Obj(vm, "x509CertificateChain"), "certificates", true))
                {
                    certs.Add(Pj.Bytes(c, "rawBytes", true)!);
                }
            }
            else if (Pj.Has(vm, "certificate"))
            {
                single = true;
                certs.Add(Pj.Bytes(Pj.Obj(vm, "certificate"), "rawBytes", true)!);
            }
            else if (Pj.Has(vm, "publicKey"))
            {
                hint = Encoding_Hint(Pj.Str(Pj.Obj(vm, "publicKey"), "hint"));
            }
            else
            {
                throw new SigstoreParseException(SigstoreParseError.MissingField, "the verification material has no certificate or public key");
            }

            var entries = new List<SigstoreTlogEntry>();
            foreach (JsonElement t in Pj.Arr(vm, "tlogEntries"))
            {
                entries.Add(ParseEntry(t));
            }

            var stamps = new List<byte[]>();
            if (Pj.Has(vm, "timestampVerificationData"))
            {
                foreach (JsonElement s in Pj.Arr(Pj.Obj(vm, "timestampVerificationData"), "rfc3161Timestamps"))
                {
                    stamps.Add(Pj.Bytes(s, "signedTimestamp", true)!);
                }
            }

            byte[]? digest = null, sig = null, payload = null;
            string? digestAlg = null, payloadType = null;
            var dsseSigs = new List<(byte[], string)>();
            if (Pj.Has(root, "messageSignature"))
            {
                JsonElement ms = Pj.Obj(root, "messageSignature");
                if (Pj.Has(ms, "messageDigest"))
                {
                    JsonElement md = Pj.Obj(ms, "messageDigest");
                    digestAlg = Pj.Str(md, "algorithm");
                    digest = Pj.Bytes(md, "digest");
                }

                sig = Pj.Bytes(ms, "signature", true);
            }
            else if (Pj.Has(root, "dsseEnvelope"))
            {
                JsonElement de = Pj.Obj(root, "dsseEnvelope");
                payloadType = Pj.Str(de, "payloadType", true);
                payload = Pj.Bytes(de, "payload", true);
                foreach (JsonElement s in Pj.Arr(de, "signatures", true))
                {
                    dsseSigs.Add((Pj.Bytes(s, "sig", true)!, Pj.Str(s, "keyid") ?? string.Empty));
                }
            }
            else
            {
                throw new SigstoreParseException(SigstoreParseError.MissingField, "the bundle has no message signature or DSSE envelope");
            }

            return new SigstoreBundle(media, certs, single, hint, entries, stamps, digest, digestAlg, sig, payloadType, payload, dsseSigs);
        }
    }

    private static byte[]? Encoding_Hint(string? hint) => hint is null ? [] : System.Text.Encoding.UTF8.GetBytes(hint);

    private static SigstoreTlogEntry ParseEntry(JsonElement t)
    {
        long index = Pj.Long(t, "logIndex", true)!.Value;
        if (index < 0)
        {
            throw new SigstoreParseException(SigstoreParseError.Malformed, "a log index is negative");
        }

        byte[] logId = Pj.Bytes(Pj.Obj(t, "logId"), "keyId", true)!;
        JsonElement kv = Pj.Obj(t, "kindVersion");
        string kind = Pj.Str(kv, "kind", true)!;
        string version = Pj.Str(kv, "version", true)!;
        long integrated = Pj.Long(t, "integratedTime") ?? 0;
        byte[]? set = Pj.Has(t, "inclusionPromise") ? Pj.Bytes(Pj.Obj(t, "inclusionPromise"), "signedEntryTimestamp") : null;
        SigstoreInclusionProof? proof = null;
        if (Pj.Has(t, "inclusionProof"))
        {
            JsonElement p = Pj.Obj(t, "inclusionProof");
            var hashes = new List<byte[]>();
            foreach (JsonElement h in Pj.Arr(p, "hashes"))
            {
                hashes.Add(h.ValueKind == JsonValueKind.String ? Convert.FromBase64String(h.GetString()!) : throw new SigstoreParseException(SigstoreParseError.Malformed, "a proof hash is not a string"));
            }

            string? cp = Pj.Has(p, "checkpoint") ? Pj.Str(Pj.Obj(p, "checkpoint"), "envelope") : null;
            proof = new SigstoreInclusionProof(Pj.Long(p, "logIndex", true)!.Value, Pj.Bytes(p, "rootHash", true)!, Pj.Long(p, "treeSize", true)!.Value, hashes, cp);
        }

        byte[]? body = Pj.Bytes(t, "canonicalizedBody");
        return new SigstoreTlogEntry(index, logId, kind, version, integrated, set, proof, body);
    }

    /// <summary>Reads a bundle, returning false instead of throwing.</summary>
    public static bool TryParse(string json, out SigstoreBundle? bundle)
    {
        try
        {
            bundle = Parse(json);
            return true;
        }
        catch (Exception e) when (e is SigstoreParseException or FormatException)
        {
            bundle = null;
            return false;
        }
    }
}

/// <summary>A key or certificate authority entry of a trusted root, with its validity window.</summary>
public sealed class SigstoreTrustedKey
{
    internal SigstoreTrustedKey(byte[] keyId, byte[] spki, string keyDetails, DateTimeOffset? from, DateTimeOffset? to)
    {
        KeyId = keyId;
        SubjectPublicKeyInfo = spki;
        KeyDetails = keyDetails;
        ValidFrom = from;
        ValidTo = to;
    }

    /// <summary>The key id (SHA-256 of the SubjectPublicKeyInfo unless the root says otherwise).</summary>
    public ReadOnlyMemory<byte> KeyId { get; }

    /// <summary>The DER SubjectPublicKeyInfo.</summary>
    public ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <summary>The protobuf-specs key-details name, for example <c>PKIX_ECDSA_P256_SHA_256</c>.</summary>
    public string KeyDetails { get; }

    /// <summary>Start of the validity window, or null.</summary>
    public DateTimeOffset? ValidFrom { get; }

    /// <summary>End of the validity window, or null for open-ended.</summary>
    public DateTimeOffset? ValidTo { get; }

    internal bool ValidAt(DateTimeOffset t) => (ValidFrom is null || t >= ValidFrom) && (ValidTo is null || t <= ValidTo);
}

/// <summary>A certificate authority (Fulcio or a time-stamp authority) of a trusted root: its certificate chain, root last, and validity window.</summary>
public sealed class SigstoreTrustedAuthority
{
    internal SigstoreTrustedAuthority(IReadOnlyList<byte[]> chain, DateTimeOffset? from, DateTimeOffset? to)
    {
        Chain = chain;
        ValidFrom = from;
        ValidTo = to;
    }

    /// <summary>The DER certificates of the chain.</summary>
    public IReadOnlyList<byte[]> Chain { get; }

    /// <summary>Start of the validity window, or null.</summary>
    public DateTimeOffset? ValidFrom { get; }

    /// <summary>End of the validity window, or null for open-ended.</summary>
    public DateTimeOffset? ValidTo { get; }

    internal bool ValidAt(DateTimeOffset t) => (ValidFrom is null || t >= ValidFrom) && (ValidTo is null || t <= ValidTo);
}

/// <summary>A Sigstore trusted root (protobuf-specs <c>TrustedRoot</c>, JSON): the logs, certificate authorities and time-stamp authorities to trust. Obtaining and refreshing it (TUF) is the caller's job.</summary>
public sealed class SigstoreTrustedRoot
{
    internal SigstoreTrustedRoot(IReadOnlyList<SigstoreTrustedKey> tlogs, IReadOnlyList<SigstoreTrustedKey> ctlogs, IReadOnlyList<SigstoreTrustedAuthority> cas, IReadOnlyList<SigstoreTrustedAuthority> tsas)
    {
        TransparencyLogs = tlogs;
        CertificateTransparencyLogs = ctlogs;
        CertificateAuthorities = cas;
        TimestampAuthorities = tsas;
    }

    /// <summary>The transparency logs (Rekor).</summary>
    public IReadOnlyList<SigstoreTrustedKey> TransparencyLogs { get; }

    /// <summary>The certificate transparency logs that sign SCTs.</summary>
    public IReadOnlyList<SigstoreTrustedKey> CertificateTransparencyLogs { get; }

    /// <summary>The certificate authorities (Fulcio).</summary>
    public IReadOnlyList<SigstoreTrustedAuthority> CertificateAuthorities { get; }

    /// <summary>The time-stamp authorities.</summary>
    public IReadOnlyList<SigstoreTrustedAuthority> TimestampAuthorities { get; }

    private static DateTimeOffset? Time(JsonElement e, string name) =>
        Pj.Str(e, name) is { } s && DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out DateTimeOffset t) ? t : null;

    // A validity interval must have a start: a missing bound is never read as unbounded.
    private static (DateTimeOffset? From, DateTimeOffset? To) Window(JsonElement e)
    {
        if (!Pj.Has(e, "validFor"))
        {
            return (null, null);
        }

        JsonElement v = Pj.Obj(e, "validFor");
        return (Time(v, "start") ?? throw new SigstoreParseException(SigstoreParseError.MissingField, "a validFor interval has no start"), Time(v, "end"));
    }

    private static SigstoreTrustedKey Key(JsonElement e)
    {
        JsonElement pk = Pj.Obj(e, "publicKey");
        byte[] spki = Pj.Bytes(pk, "rawBytes", true)!;
        (DateTimeOffset? f, DateTimeOffset? t) = Pj.Has(pk, "validFor") ? Window(pk) : Window(e);
        byte[] id = Pj.Has(e, "logId") ? Pj.Bytes(Pj.Obj(e, "logId"), "keyId", true)! : System.Security.Cryptography.SHA256.HashData(spki);
        return new SigstoreTrustedKey(id, spki, Pj.Str(pk, "keyDetails") ?? string.Empty, f, t);
    }

    private static SigstoreTrustedAuthority Authority(JsonElement e)
    {
        var chain = new List<byte[]>();
        foreach (JsonElement c in Pj.Arr(Pj.Obj(e, "certChain"), "certificates", true))
        {
            chain.Add(Pj.Bytes(c, "rawBytes", true)!);
        }

        (DateTimeOffset? f, DateTimeOffset? t) = Window(e);
        return new SigstoreTrustedAuthority(chain, f, t);
    }

    /// <summary>Reads a trusted root from its JSON text.</summary>
    /// <exception cref="SigstoreParseException">The JSON is malformed or a required field is missing.</exception>
    public static SigstoreTrustedRoot Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        JsonElement root = Pj.Doc(json, out JsonDocument doc);
        using (doc)
        {
            try
            {
                return new SigstoreTrustedRoot(
                    [.. Pj.Arr(root, "tlogs").Select(Key)],
                    [.. Pj.Arr(root, "ctlogs").Select(Key)],
                    [.. Pj.Arr(root, "certificateAuthorities").Select(Authority)],
                    [.. Pj.Arr(root, "timestampAuthorities").Select(Authority)]);
            }
            catch (FormatException e) when (e is not SigstoreParseException)
            {
                throw new SigstoreParseException("the trusted root has invalid base64", e);
            }
        }
    }

    /// <summary>Reads a trusted root, returning false instead of throwing.</summary>
    public static bool TryParse(string json, out SigstoreTrustedRoot? root)
    {
        try
        {
            root = Parse(json);
            return true;
        }
        catch (SigstoreParseException)
        {
            root = null;
            return false;
        }
    }
}
