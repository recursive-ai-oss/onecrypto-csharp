using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>The CAdES baseline levels of ETSI EN 319 122-1 §6.</summary>
public enum CadesLevel
{
    /// <summary>Not a baseline CAdES signature (a required signed attribute is missing, or it is not a signature).</summary>
    None,

    /// <summary>B-B (§6.3, table 1): content-type, message-digest, signing-certificate and signing-time are signed.</summary>
    Basic,

    /// <summary>B-T: B-B plus a signature time-stamp over the signature value (§5.3).</summary>
    Timestamped,

    /// <summary>B-LT: B-T plus the validation data of the signer's and the time-stamp authorities' chains, in SignedData's <c>certificates</c>/<c>crls</c> or in certificate-values/revocation-values.</summary>
    LongTerm,

    /// <summary>B-LTA: B-LT plus an archive-time-stamp-v3 with its ats-hash-index-v3 (§5.5).</summary>
    LongTermArchive,
}

/// <summary>Where B-LT validation data is written.</summary>
public enum CadesValidationForm
{
    /// <summary>
    /// In SignedData's <c>certificates</c> and <c>crls</c> fields: CRLs as CertificateLists, OCSP responses as <c>[1] OtherRevocationInfoFormat</c> with id-ri-ocsp-response
    /// (EN 319 122-1 §6.3 requirements q and r). This is the form the current baseline asks for.
    /// </summary>
    SignedDataFields,

    /// <summary>As the unsigned attributes certificate-values and revocation-values (the form of EN 319 122-1 before version 1.2 and of ETSI TS 101 733).</summary>
    Attributes,
}

/// <summary>Why a CAdES signing or augmentation call stopped.</summary>
public enum CadesError
{
    /// <summary>An argument or option is not usable.</summary>
    InvalidArgument,

    /// <summary>The input is not a SignedData message this call can work on.</summary>
    UnsupportedSignature,

    /// <summary>The policy refused the signature algorithm.</summary>
    PolicyRejected,

    /// <summary>The level asks for a time-stamp function and none was given.</summary>
    NoTimestampFunction,

    /// <summary>The time-stamp authority's answer was refused (status, imprint, nonce or signature).</summary>
    TimestampRefused,

    /// <summary>No path from a certificate to a trust anchor was found, so no validation data can be collected for it.</summary>
    NoChain,

    /// <summary>The signed content is needed (a detached signature's archive time-stamp) and was not supplied.</summary>
    MissingContent,

    /// <summary>The signature was changed after its archive time-stamp in a way the time-stamp does not cover, or an archive time-stamp does not match.</summary>
    ArchiveMismatch,
}

/// <summary>Raised by the signing and augmentation calls when they cannot do what was asked. Verification never throws for bad input.</summary>
public sealed class CadesException : Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="reason">Why.</param>
    /// <param name="message">What happened, in plain words.</param>
    public CadesException(CadesError reason, string message)
        : base(message)
    {
        Reason = reason;
    }

    /// <summary>Creates the exception with a cause.</summary>
    /// <param name="reason">Why.</param>
    /// <param name="message">What happened, in plain words.</param>
    /// <param name="innerException">The cause.</param>
    public CadesException(CadesError reason, string message, Exception innerException)
        : base(message, innerException)
    {
        Reason = reason;
    }

    /// <summary>Creates an exception for an unspecified failure.</summary>
    public CadesException()
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    /// <param name="message">What happened.</param>
    public CadesException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception with a message and a cause.</summary>
    /// <param name="message">What happened.</param>
    /// <param name="innerException">The cause.</param>
    public CadesException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>Why the call stopped.</summary>
    public CadesError Reason { get; }
}

/// <summary>
/// Gets an RFC 3161 time-stamp from an authority. The library never opens a connection: the caller plugs a transport in here (the <c>.Online</c> package's
/// client, a test authority, a hardware module). Return the DER <c>TimeStampResp</c> or the bare token.
/// </summary>
/// <param name="request">The <c>TimeStampReq</c> to answer. Its imprint is the hash of the data to be time-stamped, its nonce must be echoed and <c>certReq</c> is set.</param>
/// <param name="cancellationToken">Cancels the call.</param>
/// <returns>The response or token octets.</returns>
public delegate ValueTask<byte[]> CadesTimestampFunction(TimeStampRequest request, CancellationToken cancellationToken);

/// <summary>
/// What is needed to collect validation data for B-LT and B-LTA: trust anchors, a pool of intermediates, the data the caller already holds, and optional
/// sources that look more up. Nothing is fetched unless a source is given, and the sources are the caller's.
/// </summary>
public sealed class CadesValidationData
{
    /// <summary>Trust anchors. Required: the chain of each certificate is found from these.</summary>
    public IReadOnlyList<TrustAnchor> TrustAnchors { get; init; } = [];

    /// <summary>Untrusted intermediates to build paths with, besides the certificates the signature carries.</summary>
    public IReadOnlyList<Certificate> Intermediates { get; init; } = [];

    /// <summary>CRLs and OCSP responses the caller holds. Those that apply to a certificate on a collected path are written into the signature.</summary>
    public RevocationData? Revocation { get; init; }

    /// <summary>Finds revocation data for a certificate. Null means only <see cref="Revocation"/> is used.</summary>
    public IRevocationSource? RevocationSource { get; init; }

    /// <summary>Finds issuers a path lacks. Null means only the signature's and the caller's certificates are used.</summary>
    public ICertificateSource? CertificateSource { get; init; }

    /// <summary>The instant the signer's path is validated at when the signature has no time-stamp. Required: nothing here reads a clock.</summary>
    public required DateTimeOffset ReferenceTime { get; init; }

    /// <summary>The algorithm policy (default <see cref="CryptoPolicy.Standard"/>).</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;

    /// <summary>Also write the trust anchor certificates (default true; EN 319 122-1 §6.3 asks for the full set of certificates used to validate).</summary>
    public bool IncludeAnchors { get; init; } = true;

    /// <summary>Where the data is written (default <see cref="CadesValidationForm.SignedDataFields"/>).</summary>
    public CadesValidationForm Form { get; init; } = CadesValidationForm.SignedDataFields;
}

/// <summary>A signature policy to name in the signature-policy-identifier attribute (EN 319 122-1 §5.2.9.1).</summary>
public sealed class CadesSignaturePolicy
{
    /// <summary>The policy object identifier.</summary>
    public required string Identifier { get; init; }

    /// <summary>The hash algorithm of <see cref="Digest"/>.</summary>
    public required HashAlgorithmName DigestAlgorithm { get; init; }

    /// <summary>The hash of the policy document, computed as the policy says.</summary>
    public required ReadOnlyMemory<byte> Digest { get; init; }

    /// <summary>Where the policy document can be found (an SPURI qualifier), or null.</summary>
    public string? Uri { get; init; }
}

/// <summary>Choices for <see cref="CadesSigner"/>.</summary>
public sealed class CadesSignOptions
{
    /// <summary>The level to reach (default <see cref="CadesLevel.Basic"/>). Above Basic a <see cref="Timestamp"/> function is required, and from LongTerm up <see cref="ValidationData"/> is.</summary>
    public CadesLevel Level { get; init; } = CadesLevel.Basic;

    /// <summary>The signing-time attribute. Required: the library reads no clock.</summary>
    public required DateTimeOffset SigningTime { get; init; }

    /// <summary>True to leave the content out of the message (a detached signature; the default writes it in, an attached one).</summary>
    public bool Detached { get; init; }

    /// <summary>The content type object identifier (default id-data).</summary>
    public string ContentType { get; init; } = RecursiveAI.OneCrypto.Wire.Cms.CmsOids.Data;

    /// <summary>Certificates to carry besides the signer's (its chain), so a verifier needs nothing else.</summary>
    public IReadOnlyList<Certificate> Certificates { get; init; } = [];

    /// <summary>A content-hints description (EN 319 122-1 §5.2.4.1), written with the content type. Null writes no content-hints.</summary>
    public string? ContentDescription { get; init; }

    /// <summary>A mime-type attribute (§5.2.4.2), for example <c>application/pdf</c>. Null writes none.</summary>
    public string? MimeType { get; init; }

    /// <summary>Commitment type identifiers (§5.2.3), for example <see cref="CadesOids.ProofOfApproval"/>; at most one is written (the attribute has cardinality 0 or 1), the first.</summary>
    public IReadOnlyList<string> CommitmentTypes { get; init; } = [];

    /// <summary>A signature policy to name. Null writes no attribute: the policy is implied (§5.2.9).</summary>
    public CadesSignaturePolicy? SignaturePolicy { get; init; }

    /// <summary>Further signed attributes.</summary>
    public IReadOnlyList<CmsAttributeEntry> AdditionalSignedAttributes { get; init; } = [];

    /// <summary>The time-stamp authority function for the signature and archive time-stamps.</summary>
    public CadesTimestampFunction? Timestamp { get; init; }

    /// <summary>Hash of the time-stamp message imprints (default SHA-256).</summary>
    public HashAlgorithmName TimestampHash { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>What to collect for LongTerm and LongTermArchive.</summary>
    public CadesValidationData? ValidationData { get; init; }

    /// <summary>The algorithm policy asked about the new signature (default <see cref="CryptoPolicy.Standard"/>).</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;

    /// <summary>A copy of these options for a detached signature.</summary>
    internal CadesSignOptions AsDetached() => new()
    {
        Level = Level,
        SigningTime = SigningTime,
        Detached = true,
        ContentType = ContentType,
        Certificates = Certificates,
        ContentDescription = ContentDescription,
        MimeType = MimeType,
        CommitmentTypes = CommitmentTypes,
        SignaturePolicy = SignaturePolicy,
        AdditionalSignedAttributes = AdditionalSignedAttributes,
        Timestamp = Timestamp,
        TimestampHash = TimestampHash,
        ValidationData = ValidationData,
        Policy = Policy,
    };
}

/// <summary>Choices for <see cref="CadesAugmenter"/>.</summary>
public sealed class CadesAugmentOptions
{
    /// <summary>The level to reach for every signer (default <see cref="CadesLevel.LongTermArchive"/>). A signature already at or above the level is left alone except for <see cref="RenewArchiveTimeStamp"/>.</summary>
    public CadesLevel Level { get; init; } = CadesLevel.LongTermArchive;

    /// <summary>The time-stamp authority function. Required for every level above Basic that adds a time-stamp.</summary>
    public CadesTimestampFunction? Timestamp { get; init; }

    /// <summary>Hash of the time-stamp message imprints (default SHA-256).</summary>
    public HashAlgorithmName TimestampHash { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>What to collect. Required for LongTerm and LongTermArchive.</summary>
    public CadesValidationData? ValidationData { get; init; }

    /// <summary>
    /// The signed content of a detached signature. Needed only for an archive time-stamp whose hash differs from the signature's own digest algorithm. A message that
    /// carries content of its own has to carry the same, or augmenting throws <see cref="CadesException"/> (<see cref="CadesError.InvalidArgument"/>). An empty value
    /// counts as not supplied; <see cref="CadesAugmenter.AugmentDetachedAsync"/> takes an empty file.
    /// </summary>
    public ReadOnlyMemory<byte> DetachedContent { get; init; }

    // Set where the caller of this option knows that an empty value is an empty file.
    internal bool DetachedContentSupplied { get; init; }

    /// <summary>Digests of a detached content that was streamed past a hash, by algorithm (set by the streaming entry points; used for the archive time-stamp's content hash).</summary>
    internal IReadOnlyDictionary<HashAlgorithmName, byte[]>? DetachedContentDigests { get; init; }

    /// <summary>
    /// Add one more archive-time-stamp-v3 even when the signature already has one, covering the earlier ones and any validation data collected now
    /// (EN 319 122-1 §5.5.3, renewal before the previous time-stamp's algorithms or certificates expire). Default false.
    /// </summary>
    public bool RenewArchiveTimeStamp { get; init; }

    /// <summary>The algorithm policy the time-stamp answers are checked against (default <see cref="CryptoPolicy.Standard"/>).</summary>
    public CryptoPolicy Policy { get; init; } = CryptoPolicy.Standard;
}
