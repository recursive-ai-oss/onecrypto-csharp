using System.Linq;
using System.Collections.ObjectModel;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>What kind of cryptographic asset an inventory entry describes.</summary>
public enum AssetKind
{
    /// <summary>An X.509 certificate (RFC 5280), including one carried in a bundle, PDF, mail message or store.</summary>
    Certificate,
    /// <summary>A PKCS #10 certification request (RFC 2986).</summary>
    CertificateRequest,
    /// <summary>A certificate revocation list (RFC 5280 §5).</summary>
    RevocationList,
    /// <summary>An OCSP response (RFC 6960).</summary>
    OcspResponse,
    /// <summary>A public key outside a certificate: SubjectPublicKeyInfo, OpenSSH, OpenPGP.</summary>
    PublicKey,
    /// <summary>A private key, encrypted or not. Only its algorithm and protection are read; the key itself is never exported.</summary>
    PrivateKey,
    /// <summary>A container of keys and certificates (PKCS #12, GnuPG keybox).</summary>
    KeyStore,
    /// <summary>A digital signature over data: CMS SignedData, a PDF signature, an OpenPGP or SSH signature.</summary>
    Signature,
    /// <summary>Data encrypted to recipients or a password: CMS EnvelopedData, an OpenPGP message, an encrypted archive.</summary>
    EncryptedData,
    /// <summary>An RFC 3161 time-stamp token.</summary>
    Timestamp,
    /// <summary>A network endpoint and the protocol it speaks (the TLS probe).</summary>
    Endpoint,
}

/// <summary>How a cryptographic algorithm stands against a quantum computer and against today's attackers.</summary>
public enum PqVerdict
{
    /// <summary>Public-key mathematics a large quantum computer breaks (RSA, DSA, DH, elliptic curves, EdDSA, X25519).</summary>
    QuantumVulnerable,
    /// <summary>A classical and a post-quantum algorithm combined, so that either one has to be broken.</summary>
    Hybrid,
    /// <summary>A post-quantum algorithm used alone (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS).</summary>
    PostQuantum,
    /// <summary>A symmetric cipher, hash or MAC with a quantum-safe margin at the size in use.</summary>
    SymmetricOk,
    /// <summary>Broken or deprecated today, quantum computer or not: MD5, SHA-1 signatures, RSA under 2048 bits, 64-bit block ciphers, RC4.</summary>
    Weak,
    /// <summary>An algorithm the inventory does not know.</summary>
    Unknown,
}

/// <summary>The part an algorithm plays in an asset.</summary>
public enum AlgorithmRole
{
    /// <summary>Signing or verifying.</summary>
    Signature,
    /// <summary>Establishing a shared secret: Diffie-Hellman, ECDH, a KEM.</summary>
    KeyEstablishment,
    /// <summary>Encrypting a key or data directly with a public key (RSA encryption).</summary>
    PublicKeyEncryption,
    /// <summary>A public key whose use is not fixed by the container (an RSA key in a certificate or file).</summary>
    KeyPair,
    /// <summary>A hash function.</summary>
    Hash,
    /// <summary>A symmetric cipher or AEAD.</summary>
    SymmetricEncryption,
    /// <summary>A password-based or key-derivation function.</summary>
    KeyDerivation,
    /// <summary>A message authentication code.</summary>
    Mac,
    /// <summary>Key wrapping.</summary>
    KeyWrap,
}

/// <summary>How serious a finding is. <see cref="High"/> and above call for action now.</summary>
public enum Severity
{
    /// <summary>Worth knowing; no action required yet.</summary>
    Info,
    /// <summary>Plan the change.</summary>
    Low,
    /// <summary>Change before the date the finding names.</summary>
    Medium,
    /// <summary>Weak or exposed today.</summary>
    High,
}

/// <summary>The kind of problem a finding reports.</summary>
public enum FindingReason
{
    /// <summary>A public-key algorithm a quantum computer breaks (signature or certificate).</summary>
    QuantumVulnerable,
    /// <summary>Encrypted data or a key-establishment exchange that can be recorded now and decrypted later.</summary>
    HarvestNowDecryptLater,
    /// <summary>A weak or deprecated algorithm: SHA-1, MD5, RSA under 2048 bits, legacy ciphers.</summary>
    Weak,
    /// <summary>The asset has expired or is about to.</summary>
    Expiry,
}

/// <summary>The kind of change that fixes a finding. A later release implements each as <c>onecrypto fix &lt;verb&gt;</c>.</summary>
public enum FixVerb
{
    /// <summary>Issue a new certificate or key from the CA or ACME account that issued the old one.</summary>
    Reissue,
    /// <summary>Sign the document or artefact again with a new key (PDF, CMS, OpenPGP, code signing).</summary>
    ReSign,
    /// <summary>Encrypt the data again to new recipient keys (CMS, S/MIME, OpenPGP, age, encrypted archives).</summary>
    ReEncrypt,
    /// <summary>Replace the key (SSH, OpenPGP) and publish the replacement.</summary>
    Rotate,
    /// <summary>Change the server's TLS key-exchange configuration; nothing in the file system to fix.</summary>
    Reconfigure,
}

/// <summary>Why a path or member could not be turned into assets.</summary>
public enum ScanIssueKind
{
    /// <summary>The data looks like a cryptographic format but is not one the inventory reads; <see cref="ScanIssue.Reason"/> says why.</summary>
    Unrecognised,
    /// <summary>A recognised format that is damaged.</summary>
    Malformed,
    /// <summary>A default limit stopped the scan of this item (depth, expanded size, entry count, file size).</summary>
    LimitExceeded,
    /// <summary>The item could not be opened or read (permissions, vanished file).</summary>
    Unreadable,
    /// <summary>The item is encrypted and its contents could not be listed without a password. The encryption itself is reported as an asset.</summary>
    Encrypted,
}

/// <summary>Where an asset was found: a file and, inside it, a path of archive members, an offset or a line.</summary>
/// <param name="Path">The file or directory entry on disk, or a pseudo path such as <c>os-store:CurrentUser/My</c> or <c>tls:host:443</c>.</param>
/// <param name="Members">Archive members, mail items and attachments between the file and the asset, outermost first.</param>
/// <param name="Line">The 1-based line in a text file, when the format is line-oriented.</param>
/// <param name="Offset">The byte offset in the innermost item, when known.</param>
public sealed record ScanLocation(string Path, IReadOnlyList<string> Members, int? Line = null, long? Offset = null)
{
    /// <summary>A location for a file on disk.</summary>
    public static ScanLocation ForFile(string path) => new(path, []);

    /// <summary>The location of a member of this item (an archive entry, a message, an attachment).</summary>
    public ScanLocation Child(string member) => this with { Members = [.. Members, member], Line = null, Offset = null };

    /// <summary>The same item at a line.</summary>
    public ScanLocation AtLine(int line) => this with { Line = line };

    /// <summary>The same item at a byte offset.</summary>
    public ScanLocation AtOffset(long offset) => this with { Offset = offset };

    /// <summary>The text form used in reports: <c>path!member!member</c>, then <c>:line</c> or <c>@offset</c>.</summary>
    public override string ToString()
    {
        string s = Path;
        foreach (string m in Members)
        {
            s += "!" + m;
        }

        return Line is int l ? s + ":" + l : Offset is long o ? s + "@" + o : s;
    }
}

/// <summary>One algorithm in use in an asset, with what the inventory concludes about it.</summary>
/// <param name="Name">The algorithm's usual name: <c>RSA</c>, <c>ECDSA</c>, <c>ML-DSA-65</c>, <c>SHA-256</c>, <c>AES-256-CBC</c>.</param>
/// <param name="Role">What the algorithm is used for here.</param>
/// <param name="Verdict">The post-quantum readiness verdict.</param>
/// <param name="Oid">The object identifier, when the format carries one.</param>
/// <param name="KeySizeBits">The key size in bits (the RSA modulus, the curve size), when it has one.</param>
/// <param name="Curve">The named curve, for elliptic-curve algorithms.</param>
/// <param name="ParameterSet">The parameter set for post-quantum algorithms (<c>ML-DSA-65</c>, <c>SLH-DSA-SHAKE-128s</c>).</param>
/// <param name="Note">Why the verdict is what it is, in a sentence.</param>
public sealed record AlgorithmUse(string Name, AlgorithmRole Role, PqVerdict Verdict, string? Oid = null, int? KeySizeBits = null, string? Curve = null, string? ParameterSet = null, string? Note = null)
{
    /// <summary>The stable key that identifies this algorithm (and size or curve) in the report and in the bill of materials.</summary>
    public string Key => (Name + (KeySizeBits is int b ? "-" + b : string.Empty) + (Curve is not null ? "-" + Curve : string.Empty)).ToLowerInvariant().Replace(' ', '-');
}

/// <summary>One cryptographic asset the scan found.</summary>
public sealed class CryptoAsset
{
    /// <summary>Creates an asset.</summary>
    public CryptoAsset(string id, AssetKind kind, string format, string name, ScanLocation location)
    {
        Id = id;
        Kind = kind;
        Format = format;
        Name = name;
        Location = location;
    }

    /// <summary>A report-unique identifier (<c>asset-17</c>); the bill of materials uses it as the component reference.</summary>
    public string Id { get; internal set; }

    /// <summary>The kind of asset.</summary>
    public AssetKind Kind { get; }

    /// <summary>The container or encoding it was read from: <c>x509-certificate</c>, <c>pkcs8-encrypted</c>, <c>openpgp-key</c>, <c>cms-signed-data</c>, <c>tls-endpoint</c>.</summary>
    public string Format { get; }

    /// <summary>A short human-readable name: a certificate subject, a key fingerprint, a file name.</summary>
    public string Name { get; }

    /// <summary>Where it was found.</summary>
    public ScanLocation Location { get; }

    /// <summary>The algorithms in use. The first is the asset's own (a certificate's public key, a signature's algorithm); the rest are what it was built with.</summary>
    public IList<AlgorithmUse> Algorithms { get; } = [];

    /// <summary>Format-specific facts as name and value (subject, issuer, fingerprint, creation time, KDF).</summary>
    public IDictionary<string, string> Properties { get; } = new SortedDictionary<string, string>(StringComparer.Ordinal);

    /// <summary>The start of the validity or creation time, when the asset has one.</summary>
    public DateTimeOffset? NotBefore { get; set; }

    /// <summary>The end of the validity period, when the asset has one.</summary>
    public DateTimeOffset? NotAfter { get; set; }

    /// <summary>The ids of assets this one is made of or depends on (a certificate depends on its key and the key on its algorithm; a signature on its signer certificate).</summary>
    public IList<string> DependsOn { get; } = [];

    /// <summary>What the asset is used for, which sets the CNSA 2.0 date that applies to it.</summary>
    public UseContext Context { get; set; } = UseContext.General;

    /// <summary>Adds a property, ignoring empty values.</summary>
    public CryptoAsset With(string key, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            Properties[key] = value;
        }

        return this;
    }
}

/// <summary>What an asset is used for; the CNSA 2.0 transition dates differ by use.</summary>
public enum UseContext
{
    /// <summary>No particular use known.</summary>
    General,
    /// <summary>Software, firmware or document signing, including PDF and code signing.</summary>
    Signing,
    /// <summary>Web servers, browsers and cloud services: TLS certificates and endpoints.</summary>
    Web,
    /// <summary>Encrypting messages, files and keys (key establishment, key transport, mail encryption).</summary>
    Encryption,
    /// <summary>Network equipment and remote access: SSH, VPN.</summary>
    Network,
}

/// <summary>One thing that needs doing, with the command that will do it.</summary>
/// <param name="Id">A report-unique identifier (<c>finding-3</c>).</param>
/// <param name="AssetId">The asset it concerns.</param>
/// <param name="Severity">How urgent it is.</param>
/// <param name="Reason">The kind of problem.</param>
/// <param name="Summary">One sentence saying what is wrong and why it matters.</param>
/// <param name="Algorithm">The algorithm at fault.</param>
/// <param name="Deadline">The date the CNSA 2.0 (or NIST IR 8547) timeline applies, with its source; empty when the finding has no date.</param>
/// <param name="Verb">The fix verb.</param>
/// <param name="Command">The exact command line the fix verb will take.</param>
/// <param name="Location">Where the asset is.</param>
public sealed record Finding(string Id, string AssetId, Severity Severity, FindingReason Reason, string Summary, string Algorithm, string Deadline, FixVerb Verb, string Command, ScanLocation Location);

/// <summary>An item the scan could not turn into assets, and why.</summary>
/// <param name="Location">Where it is.</param>
/// <param name="Kind">The category.</param>
/// <param name="Reason">A sentence naming the cause.</param>
public sealed record ScanIssue(ScanLocation Location, ScanIssueKind Kind, string Reason);

/// <summary>Counts for a scan.</summary>
public sealed class ScanStatistics
{
    /// <summary>Files and archive members examined.</summary>
    public long ItemsExamined { get; internal set; }

    /// <summary>Items that held at least one asset.</summary>
    public long ItemsWithAssets { get; internal set; }

    /// <summary>Bytes read, including expanded archive members.</summary>
    public long BytesRead { get; internal set; }

    /// <summary>The deepest nesting reached (an archive inside an archive inside a mail inside a store).</summary>
    public int MaxDepthReached { get; internal set; }

    /// <summary>Wall-clock time spent.</summary>
    public TimeSpan Elapsed { get; internal set; }
}

/// <summary>What a scan found: the assets, what needs fixing, and what could not be read.</summary>
public sealed class InventoryReport
{
    internal InventoryReport(IReadOnlyList<CryptoAsset> assets, IReadOnlyList<Finding> findings, IReadOnlyList<ScanIssue> issues, ScanStatistics statistics, DateTimeOffset referenceTime)
    {
        Assets = assets;
        Findings = findings;
        Issues = issues;
        Statistics = statistics;
        ReferenceTime = referenceTime;
    }

    /// <summary>Every asset, in the order found.</summary>
    public IReadOnlyList<CryptoAsset> Assets { get; }

    /// <summary>The fix list: one finding per asset that needs action, most severe first.</summary>
    public IReadOnlyList<Finding> Findings { get; }

    /// <summary>What could not be read.</summary>
    public IReadOnlyList<ScanIssue> Issues { get; }

    /// <summary>Counts.</summary>
    public ScanStatistics Statistics { get; }

    /// <summary>The instant against which expiry and deadlines were judged.</summary>
    public DateTimeOffset ReferenceTime { get; }

    /// <summary>The assets of one kind.</summary>
    public IEnumerable<CryptoAsset> Of(AssetKind kind) => Assets.Where(a => a.Kind == kind);

    /// <summary>A read-only empty report.</summary>
    internal static InventoryReport Empty(DateTimeOffset at) => new(new ReadOnlyCollection<CryptoAsset>([]), [], [], new ScanStatistics(), at);
}
