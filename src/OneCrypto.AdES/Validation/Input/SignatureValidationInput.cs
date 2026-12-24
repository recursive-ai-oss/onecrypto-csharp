using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Validation;

// The format-neutral view of one signature that the EN 319 102-1 process works on. A format adapter (CAdES, XAdES, PAdES, ASiC)
// parses its own structures, hashes the original bytes it was given and fills this view; the process never sees XML or CMS.
// Everything here is immutable and plain data, so an adapter that cannot supply a part leaves it empty and the process reports
// the gap (a missing reference is a failure, a missing revocation value is INDETERMINATE), it never assumes.

/// <summary>Which signature format a <see cref="SignatureValidationInput"/> came from. Only reports and format-specific rules use it.</summary>
public enum SignatureFormat
{
    /// <summary>CMS-based (EN 319 122), including the signature inside a PAdES or ASiC-CAdES container's CMS.</summary>
    CAdES,

    /// <summary>XML-based (EN 319 132).</summary>
    XAdES,

    /// <summary>A PDF signature (EN 319 142): CAdES inside a PDF with its byte ranges and DSS.</summary>
    PAdES,

    /// <summary>Anything else a caller maps into the view (for example a plain CMS signature with no ETSI attributes).</summary>
    Other,
}

/// <summary>What a signed data object reference points at. The process needs the distinction to decide which references are mandatory.</summary>
public enum SignedDataReferenceKind
{
    /// <summary>The signed content itself (CAdES message digest, PDF byte ranges, an XML data object, an ASiC file).</summary>
    SignedContent,

    /// <summary>The signed qualifying properties (XAdES SignedProperties); a signature without a verified one has no signed attributes.</summary>
    SignedProperties,

    /// <summary>Signed key material (XAdES KeyInfo reference).</summary>
    KeyInfo,

    /// <summary>A manifest the signature covers (ASiC-E ASiCManifest, XML-DSig Manifest).</summary>
    Manifest,

    /// <summary>Any other referenced object.</summary>
    Other,
}

/// <summary>One signed data object reference: what the signature says it covers and what the adapter computed over the original bytes (EN 319 102-1 §5.2.4 "Signature integrity"; the hash is always over the original octets, never a re-serialisation).</summary>
public sealed class SignedDataReference
{
    /// <summary>A name for reports: the reference Id or URI, a file name, <c>content</c>.</summary>
    public required string Name { get; init; }

    /// <summary>What it points at.</summary>
    public SignedDataReferenceKind Kind { get; init; } = SignedDataReferenceKind.SignedContent;

    /// <summary>The hash algorithm the signature declares for this reference.</summary>
    public required HashAlgorithmName DigestAlgorithm { get; init; }

    /// <summary>The digest the signature carries (the CAdES <c>message-digest</c> value, the XML <c>DigestValue</c>).</summary>
    public required ReadOnlyMemory<byte> DeclaredDigest { get; init; }

    /// <summary>The digest the adapter computed over the referenced bytes, or empty when the data object could not be obtained or digested (detached content missing, a transform refused). Empty is a failure to find the signed data, never a pass.</summary>
    public ReadOnlyMemory<byte> ComputedDigest { get; init; }

    /// <summary>Why <see cref="ComputedDigest"/> is empty, when it is.</summary>
    public string? UnresolvedReason { get; init; }
}

/// <summary>The cryptographic signature itself: the exact octets that were signed, the algorithm and the value (EN 319 102-1 §5.2.7 cryptographic verification).</summary>
public sealed class SignatureCrypto
{
    /// <summary>The octets the signature value covers, exactly as the signer hashed them: the DER <c>SignedAttrs</c> with its SET tag for CMS, the canonicalised <c>SignedInfo</c> for XML-DSig, the content itself for a CMS signature with no signed attributes.</summary>
    public required ReadOnlyMemory<byte> SignedBytes { get; init; }

    /// <summary>The signature algorithm with its parameters, in the form <see cref="PublicKeyInfo.VerifySignature(AlgorithmIdentifier, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> takes. An XML-DSig adapter maps its algorithm URI to the OID form and converts a raw r||s ECDSA value to DER.</summary>
    public required AlgorithmIdentifier Algorithm { get; init; }

    /// <summary>The signature value in the encoding <see cref="Algorithm"/> expects.</summary>
    public required ReadOnlyMemory<byte> Value { get; init; }
}

/// <summary>How the signature names its signer (CMS <c>SignerIdentifier</c>, XAdES KeyInfo certificate).</summary>
public sealed class SignerIdentifier
{
    /// <summary>The issuer name, for an issuer-and-serial identifier.</summary>
    public DistinguishedName? Issuer { get; init; }

    /// <summary>The serial number octets (big-endian two's complement, as in the certificate), for an issuer-and-serial identifier.</summary>
    public ReadOnlyMemory<byte> SerialNumber { get; init; }

    /// <summary>The subject key identifier, for a key-identifier signer.</summary>
    public ReadOnlyMemory<byte> SubjectKeyIdentifier { get; init; }
}

/// <summary>The signed reference to the signing certificate: ESS <c>signing-certificate(-v2)</c> in CAdES, <c>SigningCertificate(V2)</c> in XAdES (EN 319 102-1 §5.2.3).</summary>
public sealed class SigningCertificateReference
{
    /// <summary>The hash algorithm of <see cref="CertificateDigest"/>.</summary>
    public required HashAlgorithmName DigestAlgorithm { get; init; }

    /// <summary>The digest of the whole DER certificate.</summary>
    public required ReadOnlyMemory<byte> CertificateDigest { get; init; }

    /// <summary>The issuer of the referenced certificate, when the reference carries issuer and serial.</summary>
    public DistinguishedName? Issuer { get; init; }

    /// <summary>The serial number octets, when the reference carries issuer and serial.</summary>
    public ReadOnlyMemory<byte> SerialNumber { get; init; }

    /// <summary>True when the reference sits in the signed attributes or signed properties. A reference that is not covered by the signature protects nothing, and the process says so.</summary>
    public bool IsSigned { get; init; } = true;
}

/// <summary>The kinds of time-stamp a signature can carry (EN 319 102-1 §5.4, §5.5; EN 319 122-1 §6.3; EN 319 132-1 §6.3).</summary>
public enum TimeStampKind
{
    /// <summary>A time-stamp over the signed data before the signature existed (content time-stamp, XAdES AllDataObjectsTimeStamp / IndividualDataObjectsTimeStamp). Proof that the data existed, not of the signature.</summary>
    Content,

    /// <summary>A time-stamp over the signature value (signature-time-stamp, XAdES SignatureTimeStamp): the signature existed at its time.</summary>
    Signature,

    /// <summary>A time-stamp over the signature and the certificate and revocation references (CAdES-C time-stamps, XAdES SigAndRefsTimeStamp, RefsOnlyTimeStamp).</summary>
    SignatureAndReferences,

    /// <summary>An archive time-stamp (CAdES archive-time-stamp-v3, XAdES ArchiveTimeStamp) or a PAdES document time-stamp: covers the signature and the validation data, and every earlier archive time-stamp.</summary>
    Archive,
}

/// <summary>One time-stamp token with what it covers. The process verifies the token itself (signature, signer chain at the token's own time, imprint) and then uses its time as a proof of existence of what it covers.</summary>
public sealed class TimeStampEvidence
{
    /// <summary>A name for reports (attribute name or XML Id).</summary>
    public required string Name { get; init; }

    /// <summary>The kind.</summary>
    public required TimeStampKind Kind { get; init; }

    /// <summary>The RFC 3161 token (a CMS ContentInfo with a TSTInfo), DER or BER as received.</summary>
    public required ReadOnlyMemory<byte> Token { get; init; }

    /// <summary>Returns the digest, with the given hash, of the exact octets this time-stamp's message imprint covers (for an archive time-stamp the concatenation the format defines, with its own canonicalisation). A delegate rather than a byte array so a PDF or ASiC adapter can hash large data without copying it. The process calls it once per imprint check, with the token's hash algorithm.</summary>
    public required Func<HashAlgorithmName, byte[]> ComputeImprint { get; init; }

    /// <summary>True when the covered data includes the signature value, so the time is a proof of existence of the signature. Content time-stamps leave it false.</summary>
    public bool CoversSignature { get; init; }

    /// <summary>True when the covered data includes the certificates and revocation values the signature carries, so the time is a proof of existence of that validation material.</summary>
    public bool CoversValidationData { get; init; }

    /// <summary>True when the covered data includes the previous archive time-stamps (the chaining of EN 319 102-1 §5.6.2.4). An adapter sets it only if its format's rule includes them.</summary>
    public bool CoversPreviousTimeStamps { get; init; }

    // Which earlier time-stamps are covered, when the format says it item by item; null means all that precede this one in the list.
    internal IReadOnlySet<TimeStampEvidence>? CoveredTimeStamps { get; set; }
}

/// <summary>A signed or unsigned attribute (CMS) or property (XAdES) the process does not model, kept so the report and the policy can see what was present.</summary>
/// <param name="Name">The attribute OID or the property element name.</param>
/// <param name="IsSigned">True when covered by the signature.</param>
/// <param name="Encoded">Its value as received.</param>
public sealed record SignatureProperty(string Name, bool IsSigned, ReadOnlyMemory<byte> Encoded);

/// <summary>The signature policy a signature names (EN 319 102-1 §5.2.9 / EN 319 122-1 §5.2.9).</summary>
/// <param name="Identifier">The policy identifier (an OID, or a URI for XAdES). <c>null</c> for an implied policy.</param>
/// <param name="DigestAlgorithm">Hash of the policy document.</param>
/// <param name="Digest">Digest of the policy document.</param>
public sealed record SignaturePolicyIdentifier(string? Identifier, HashAlgorithmName? DigestAlgorithm, ReadOnlyMemory<byte> Digest);

/// <summary>Certificates and revocation data the signature carries or the caller supplies (EN 319 102-1 §5.1.4 validation data). One pool: the process works out which items cover which time.</summary>
public sealed class ValidationMaterial
{
    /// <summary>Certificates of the signing certificate's chain and of the time-stamp and revocation signers (CMS <c>certificates</c>, XAdES CertificateValues, the PDF DSS).</summary>
    public IReadOnlyList<Certificate> Certificates { get; init; } = [];

    /// <summary>CRLs and OCSP responses (CMS <c>revocation-values</c>/<c>crls</c>, XAdES RevocationValues, the PDF DSS).</summary>
    public RevocationData? Revocation { get; init; }

    /// <summary>An empty pool.</summary>
    public static ValidationMaterial Empty { get; } = new();
}

/// <summary>A proof of existence the caller vouches for outside the signature (a notary record, a PDF document time-stamp the adapter did not map, a trusted log). The process uses the time as a POE of everything the caller says it covers (EN 319 102-1 §5.6.2.1).</summary>
/// <param name="Time">The time it proves existence at.</param>
/// <param name="Source">What it is, for the report.</param>
/// <param name="CoversSignature">True when it covers the signature value.</param>
/// <param name="CoversValidationData">True when it covers the validation material.</param>
public sealed record ExternalProofOfExistence(DateTimeOffset Time, string Source, bool CoversSignature = true, bool CoversValidationData = true);

/// <summary>Something the adapter found wrong or refused while reading the signature (EN 319 102-1 §5.2.2 format checking). Any finding with <see cref="Fatal"/> makes the signature FORMAT_FAILURE; the others are carried into the report.</summary>
/// <param name="Rule">A short rule name (<c>xml.wrapping</c>, <c>cms.duplicate-attribute</c>).</param>
/// <param name="Reason">What was wrong, in plain words.</param>
/// <param name="Reference">The clause it comes from.</param>
/// <param name="Fatal">True when the signature cannot be validated further.</param>
public sealed record FormatFinding(string Rule, string Reason, string Reference, bool Fatal = true);

/// <summary>One signature, in the form the EN 319 102-1 process validates. Build one per signature (a counter-signature is its own input, listed in <see cref="CounterSignatures"/>).</summary>
public sealed class SignatureValidationInput
{
    /// <summary>The format it came from.</summary>
    public required SignatureFormat Format { get; init; }

    /// <summary>An identifier for reports (the XML Id, the PDF field name, a counter such as <c>signer-0</c>).</summary>
    public required string Id { get; init; }

    /// <summary>The level the signature claims, if the format says (for example <c>B-LTA</c> from the PAdES profile); the report compares it with what was found. Informational.</summary>
    public string? ClaimedLevel { get; init; }

    /// <summary>Every signed data object reference. Empty means the signature covers nothing and the process refuses it.</summary>
    public required IReadOnlyList<SignedDataReference> References { get; init; }

    /// <summary>The signature value and what it covers.</summary>
    public required SignatureCrypto Signature { get; init; }

    /// <summary>How the signature names its signer, when it does.</summary>
    public SignerIdentifier? Signer { get; init; }

    /// <summary>The certificates the signature offers as the signer (CMS certificates, KeyInfo X509Data). The process picks the one that matches <see cref="SigningCertificate"/> or <see cref="Signer"/>.</summary>
    public IReadOnlyList<Certificate> CandidateCertificates { get; init; } = [];

    /// <summary>The signed reference to the signing certificate, when the signature has one.</summary>
    public SigningCertificateReference? SigningCertificate { get; init; }

    /// <summary>The signing time the signer claims, not trusted.</summary>
    public DateTimeOffset? ClaimedSigningTime { get; init; }

    /// <summary>The signature policy it names.</summary>
    public SignaturePolicyIdentifier? SignaturePolicy { get; init; }

    /// <summary>Attributes and properties the process does not model.</summary>
    public IReadOnlyList<SignatureProperty> Attributes { get; init; } = [];

    /// <summary>Every time-stamp, in document order (earlier first). Content, signature and archive time-stamps alike.</summary>
    public IReadOnlyList<TimeStampEvidence> TimeStamps { get; init; } = [];

    /// <summary>Embedded validation data.</summary>
    public ValidationMaterial ValidationData { get; init; } = ValidationMaterial.Empty;

    /// <summary>Proofs of existence from outside the signature.</summary>
    public IReadOnlyList<ExternalProofOfExistence> ExternalProofs { get; init; } = [];

    /// <summary>Counter-signatures over this signature's value.</summary>
    public IReadOnlyList<SignatureValidationInput> CounterSignatures { get; init; } = [];

    /// <summary>What the adapter found wrong while reading.</summary>
    public IReadOnlyList<FormatFinding> FormatFindings { get; init; } = [];

    /// <summary>Set by a container when it cannot be told which of its data files this signature covers: the process then does not pass it (EN 319 102-1 §5.2.7).</summary>
    internal string? CoverageUnknown { get; init; }

    /// <summary>A copy with the format, identifier, findings, time-stamps and validation material replaced; everything else is carried over as it is.</summary>
    internal SignatureValidationInput CloneWith(SignatureFormat format, string id, IReadOnlyList<FormatFinding> findings, IReadOnlyList<TimeStampEvidence> timeStamps, ValidationMaterial validationData) => new()
    {
        Format = format,
        Id = id,
        ClaimedLevel = ClaimedLevel,
        References = References,
        Signature = Signature,
        Signer = Signer,
        CandidateCertificates = CandidateCertificates,
        SigningCertificate = SigningCertificate,
        ClaimedSigningTime = ClaimedSigningTime,
        SignaturePolicy = SignaturePolicy,
        Attributes = Attributes,
        TimeStamps = timeStamps,
        ValidationData = validationData,
        ExternalProofs = ExternalProofs,
        CounterSignatures = CounterSignatures,
        CoverageUnknown = CoverageUnknown,
        FormatFindings = findings,
    };
}
