using System.Collections.Immutable;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.TrustedLists;

/// <summary>Trusted List vocabulary: the URIs of ETSI TS 119 612 §5.5.1.1 (service types), §5.5.4 (statuses) and §5.5.9 (additional service information and qualifiers).</summary>
public static class TrustedListUris
{
    private const string Svc = "http://uri.etsi.org/TrstSvc/Svctype/";
    private const string Status = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/";
    private const string Ext = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/";

    /// <summary>A certification authority issuing qualified certificates.</summary>
    public const string CaQc = Svc + "CA/QC";
    /// <summary>A certification authority issuing certificates that are not qualified.</summary>
    public const string CaPkc = Svc + "CA/PKC";
    /// <summary>A qualified time-stamping service.</summary>
    public const string QualifiedTimeStamp = Svc + "TSA/QTST";
    /// <summary>A non-qualified time-stamping service.</summary>
    public const string TimeStamp = Svc + "TSA";
    /// <summary>A qualified validation service for qualified electronic signatures.</summary>
    public const string QesValidation = Svc + "QESValidation/Q";
    /// <summary>A qualified remote signature creation device management service.</summary>
    public const string RemoteQSigCdManagement = Svc + "RemoteQSigCDManagement/Q";
    /// <summary>A qualified remote seal creation device management service.</summary>
    public const string RemoteQSealCdManagement = Svc + "RemoteQSealCDManagement/Q";

    /// <summary>Status: granted (qualified, supervised).</summary>
    public const string Granted = Status + "granted";
    /// <summary>Status: withdrawn.</summary>
    public const string Withdrawn = Status + "withdrawn";
    /// <summary>Status: recognised at national level (not qualified).</summary>
    public const string RecognisedAtNationalLevel = Status + "recognisedatnationallevel";
    /// <summary>Status: deprecated at national level.</summary>
    public const string DeprecatedAtNationalLevel = Status + "deprecatedatnationallevel";
    /// <summary>Status: under supervision (the pre-eIDAS qualified status).</summary>
    public const string UnderSupervision = Status + "undersupervision";
    /// <summary>Status: supervision ceased.</summary>
    public const string SupervisionCeased = Status + "supervisionceased";
    /// <summary>Status: supervision revoked.</summary>
    public const string SupervisionRevoked = Status + "supervisionrevoked";
    /// <summary>Status: accredited (the pre-eIDAS accreditation).</summary>
    public const string Accredited = Status + "accredited";
    /// <summary>Status: accreditation ceased.</summary>
    public const string AccreditationCeased = Status + "accreditationceased";
    /// <summary>Status: accreditation revoked.</summary>
    public const string AccreditationRevoked = Status + "accreditationrevoked";
    /// <summary>Status: set by national law.</summary>
    public const string SetByNationalLaw = Status + "setbynationallaw";
    /// <summary>Status: deprecated by national law.</summary>
    public const string DeprecatedByNationalLaw = Status + "deprecatedbynationallaw";

    /// <summary>Additional service information: certificates for electronic signatures.</summary>
    public const string ForESignatures = Ext + "ForeSignatures";
    /// <summary>Additional service information: certificates for electronic seals.</summary>
    public const string ForESeals = Ext + "ForeSeals";
    /// <summary>Additional service information: certificates for website authentication.</summary>
    public const string ForWebSiteAuthentication = Ext + "ForWebSiteAuthentication";

    /// <summary>Qualifier: the certificates are qualified certificates for electronic signatures.</summary>
    public const string QcForESig = Ext + "QCForESig";
    /// <summary>Qualifier: qualified certificates for electronic seals.</summary>
    public const string QcForESeal = Ext + "QCForESeal";
    /// <summary>Qualifier: qualified certificates for website authentication.</summary>
    public const string QcForWsa = Ext + "QCForWSA";
    /// <summary>Qualifier: the private key is in a QSCD.</summary>
    public const string QcWithQscd = Ext + "QCWithQSCD";
    /// <summary>Qualifier: the private key is not in a QSCD.</summary>
    public const string QcNoQscd = Ext + "QCNoQSCD";
    /// <summary>Qualifier: the QSCD is managed on behalf of the signatory.</summary>
    public const string QcQscdManagedOnBehalf = Ext + "QCQSCDManagedOnBehalf";
    /// <summary>Qualifier: the QSCD is stated by the qualified certificate itself.</summary>
    public const string QcQscdStatusAsInCert = Ext + "QCQSCDStatusAsInCert";
    /// <summary>Qualifier: the certificate is not qualified.</summary>
    public const string NotQualified = Ext + "NotQualified";
    /// <summary>Qualifier: the certificates are qualified, the type stated by the certificate itself.</summary>
    public const string QcStatement = Ext + "QCStatement";
}

/// <summary>How the criteria of a qualification element combine (TS 119 612 §5.5.9.2).</summary>
public enum CriteriaAssertion
{
    /// <summary>Every criterion must hold.</summary>
    All,
    /// <summary>At least one criterion must hold.</summary>
    AtLeastOne,
    /// <summary>No criterion may hold.</summary>
    None,
}

/// <summary>The criteria of one qualification element: the certificate properties that select it (key usage bits, policy identifiers, nested lists).</summary>
public sealed class QualificationCriteria
{
    /// <summary>How the criteria combine.</summary>
    public CriteriaAssertion Assertion { get; init; } = CriteriaAssertion.All;

    /// <summary>Required key-usage bits by name (<c>nonRepudiation</c>, <c>digitalSignature</c>) and the value each must have: the bits of one KeyUsage element. A list with several holds each in <see cref="Nested"/>, and this is empty.</summary>
    public ImmutableArray<KeyValuePair<string, bool>> KeyUsage { get; init; } = [];

    /// <summary>The policy identifiers (dotted OIDs) of one PolicySet element; a certificate matches when it asserts all of them (TS 119 612 §5.5.9.2.2.2). A list with several sets holds each in <see cref="Nested"/>, and this is empty.</summary>
    public ImmutableArray<string> PolicySets { get; init; } = [];

    // The ExtendedKeyUsage and CertSubjectDNAttribute criteria of otherCriteriaList; each element is a nested list of its own.
    internal ImmutableArray<string> KeyPurposes { get; init; } = [];

    internal ImmutableArray<string> SubjectAttributes { get; init; } = [];

    /// <summary>Nested criteria lists, including one for each KeyUsage or PolicySet element of a list that has several of that kind, and one for each
    /// ExtendedKeyUsage or CertSubjectDNAttribute element of an <c>otherCriteriaList</c> (those show no key usage or policy of their own).</summary>
    public ImmutableArray<QualificationCriteria> Nested { get; init; } = [];

    /// <summary>True when the list holds criteria this library does not evaluate (<c>otherCriteriaList</c> contents other than ExtendedKeyUsage and CertSubjectDNAttribute, or an unknown element, key-usage bit name or <c>assert</c> value). Unless the other criteria of the element decide it, the element cannot be applied and the qualification says so; if it carries NotQualified or another purpose's QCFor qualifier, an answer that would be Qualified is Indeterminate, and if it carries QCNoQSCD a QSCD is not confirmed.</summary>
    public bool HasUnsupportedCriteria { get; init; }
}

/// <summary>One qualification element: if the certificate meets the criteria, the qualifiers apply (TS 119 612 §5.5.9.2; TS 119 615 §4.3).</summary>
public sealed class QualificationElement
{
    // The Critical attribute of the Qualifications extension the element came from.
    internal bool IsCritical { get; init; }

    /// <summary>The qualifier URIs.</summary>
    public ImmutableArray<string> Qualifiers { get; init; } = [];

    /// <summary>The criteria.</summary>
    public required QualificationCriteria Criteria { get; init; }
}

/// <summary>One state of a trust service: what the list said about it from <see cref="StatusStartingTime"/> until the next state.</summary>
public sealed class TrustServiceState
{
    /// <summary>The service type URI (<see cref="TrustedListUris.CaQc"/> and so on).</summary>
    public string ServiceType { get; init; } = string.Empty;

    /// <summary>The service name (first language the list gives, English preferred).</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>The service's certificates (digital identity of type X509Certificate).</summary>
    public ImmutableArray<Certificate> Certificates { get; init; } = [];

    /// <summary>The subject names (X509SubjectName), in RFC 2253 text as the list gives them.</summary>
    public ImmutableArray<string> SubjectNames { get; init; } = [];

    /// <summary>The subject key identifiers (X509SKI).</summary>
    public ImmutableArray<ReadOnlyMemory<byte>> SubjectKeyIdentifiers { get; init; } = [];

    /// <summary>The status URI.</summary>
    public string Status { get; init; } = string.Empty;

    /// <summary>When this state began.</summary>
    public DateTimeOffset StatusStartingTime { get; init; }

    /// <summary>The AdditionalServiceInformation URIs (<see cref="TrustedListUris.ForESignatures"/> and so on).</summary>
    public ImmutableArray<string> AdditionalServiceInformation { get; init; } = [];

    /// <summary>The qualification elements.</summary>
    public ImmutableArray<QualificationElement> Qualifications { get; init; } = [];

    /// <summary>For a CA/QC service, the time from which the CA keeps revocation status for expired certificates (ExpiredCertsRevocationInfo); null when absent.</summary>
    public DateTimeOffset? ExpiredCertsRevocationInfo { get; init; }

    /// <summary>True when the state grants qualified status (granted, or the pre-eIDAS undersupervision, accredited and setbynationallaw equivalents).</summary>
    public bool IsGranted => Status is TrustedListUris.Granted or TrustedListUris.UnderSupervision or TrustedListUris.Accredited or TrustedListUris.SetByNationalLaw;
}

/// <summary>A trust service with its history (TS 119 612 §5.5, §5.6).</summary>
public sealed class TrustService
{
    /// <summary>The current state.</summary>
    public required TrustServiceState Current { get; init; }

    /// <summary>Earlier states, newest first as the list orders them.</summary>
    public ImmutableArray<TrustServiceState> History { get; init; } = [];

    /// <summary>The state in force at <paramref name="at"/>, or null when the service did not exist yet (the oldest state started later).</summary>
    /// <param name="at">The instant.</param>
    public TrustServiceState? StateAt(DateTimeOffset at)
    {
        TrustServiceState? best = null;
        foreach (TrustServiceState s in History.Prepend(Current))
        {
            if (s.StatusStartingTime <= at && (best is null || s.StatusStartingTime > best.StatusStartingTime))
            {
                best = s;
            }
        }

        return best;
    }
}

/// <summary>A trust service provider and its services.</summary>
public sealed class TrustServiceProvider
{
    /// <summary>The provider's name.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Its trade names.</summary>
    public ImmutableArray<string> TradeNames { get; init; } = [];

    /// <summary>Its services.</summary>
    public ImmutableArray<TrustService> Services { get; init; } = [];
}

/// <summary>A pointer from the list of lists to a member state list (TS 119 612 §5.3.12).</summary>
public sealed class OtherTrustedListPointer
{
    /// <summary>Where the list is published.</summary>
    public string Location { get; init; } = string.Empty;

    /// <summary>The certificates the list is signed with (ServiceDigitalIdentities).</summary>
    public ImmutableArray<Certificate> SigningCertificates { get; init; } = [];

    /// <summary>The scheme territory (<c>LU</c>).</summary>
    public string Territory { get; init; } = string.Empty;

    /// <summary>The list type URI.</summary>
    public string TslType { get; init; } = string.Empty;

    /// <summary>The MIME type the pointer declares (<c>application/vnd.etsi.tsl+xml</c> for the XML list).</summary>
    public string MimeType { get; init; } = string.Empty;

    /// <summary>The scheme operator name.</summary>
    public string OperatorName { get; init; } = string.Empty;
}

/// <summary>A parsed Trusted List: scheme information, pointers (for the list of lists) and providers. Lossless: <see cref="Encoded"/> holds the octets as received and signature verification works on those.</summary>
public sealed class TrustedList
{
    internal TrustedList(ReadOnlyMemory<byte> encoded) { Encoded = encoded; }

    /// <summary>The XML as received.</summary>
    public ReadOnlyMemory<byte> Encoded { get; }

    /// <summary>The list type URI (<c>EUgeneric</c>, <c>EUlistofthelists</c>, a non-EU type).</summary>
    public string TslType { get; internal set; } = string.Empty;

    /// <summary>The scheme territory (<c>EU</c> for the list of lists).</summary>
    public string Territory { get; internal set; } = string.Empty;

    /// <summary>The scheme operator name.</summary>
    public string OperatorName { get; internal set; } = string.Empty;

    /// <summary>The TSLVersionIdentifier.</summary>
    public int Version { get; internal set; }

    /// <summary>The TSLSequenceNumber.</summary>
    public int SequenceNumber { get; internal set; }

    /// <summary>When this list was issued.</summary>
    public DateTimeOffset IssueTime { get; internal set; }

    /// <summary>When the next list is due; the list is stale after it (TS 119 612 §5.3.15).</summary>
    public DateTimeOffset? NextUpdate { get; internal set; }

    /// <summary>Pointers to other lists (the list of lists).</summary>
    public ImmutableArray<OtherTrustedListPointer> Pointers { get; internal set; } = [];

    /// <summary>The providers.</summary>
    public ImmutableArray<TrustServiceProvider> Providers { get; internal set; } = [];

    /// <summary>Findings from parsing that did not stop it (an unreadable certificate, an unknown extension).</summary>
    public ImmutableArray<string> Warnings { get; internal set; } = [];

    /// <summary>All services of all providers.</summary>
    public IEnumerable<(TrustServiceProvider Provider, TrustService Service)> Services => Providers.SelectMany(static p => p.Services.Select(s => (p, s)));
}

/// <summary>Thrown by <see cref="TrustedListParser.Parse(ReadOnlyMemory{byte}, TrustedListLimits?)"/> for a document that is not a well-formed Trusted List or exceeds a limit.</summary>
public sealed class TrustedListParseException : FormatException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="message">What was wrong.</param>
    public TrustedListParseException(string message) : base(message) { }

    /// <summary>Creates the exception.</summary>
    /// <param name="message">What was wrong.</param>
    /// <param name="inner">The cause.</param>
    public TrustedListParseException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>Limits for parsing a Trusted List, on by default.</summary>
public sealed class TrustedListLimits
{
    /// <summary>The defaults.</summary>
    public static TrustedListLimits Default { get; } = new();

    /// <summary>The largest document in octets (default 32 MiB; the largest published lists are a few MiB).</summary>
    public int MaxBytes { get; init; } = 32 << 20;

    /// <summary>The most services in one list (default 50 000).</summary>
    public int MaxServices { get; init; } = 50_000;

    /// <summary>The most history instances per service (default 1 000).</summary>
    public int MaxHistory { get; init; } = 1_000;

    /// <summary>The most certificates per digital identity (default 64).</summary>
    public int MaxCertificatesPerService { get; init; } = 64;

    /// <summary>The deepest criteria nesting (default 8).</summary>
    public int MaxCriteriaDepth { get; init; } = 8;
}
