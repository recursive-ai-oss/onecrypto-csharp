using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.TrustedLists;

/// <summary>Finds the recorded lists under testdata/tl.</summary>
internal static class Recorded
{
    internal static string Dir([CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "testdata", "tl"));

    internal static byte[] Read(string name) => File.ReadAllBytes(Path.Combine(Dir(), name));

    internal static readonly (string File, string Url)[] Members =
    [
        ("tl-lu.xml", "https://trusted-list.lu/tsl.xml"),
        ("tl-ee.xml", "https://sr.riik.ee/tsl/estonian-tsl.xml"),
        ("tl-mt.xml", "https://tsl.mca.org.mt/MT_TSL.xml"),
        ("tl-is.xml", "https://tsl.fjarskiptastofa.is/library/skrar/tsl/tsl.xml"),
        ("tl-li.xml", "https://www.llv.li/serviceportal2/amtsstellen/amt-fuer-kommunikation/trustedlist-li.xml"),
    ];
}

/// <summary>For the synthetic lists the tests build, which carry no signature: a list verifies when its SHA-256 is one the test pinned, which a changed byte breaks the same way a signature would.</summary>
internal sealed class PinnedHashVerifier : ITrustedListSignatureVerifier
{
    private readonly HashSet<string> _pins = [];

    internal void Pin(ReadOnlySpan<byte> xml) => _pins.Add(Convert.ToHexString(SHA256.HashData(xml)));

    public TrustedListSignatureResult Verify(ReadOnlyMemory<byte> xml, IReadOnlyList<Certificate> trustedSigners) =>
        trustedSigners.Count == 0
            ? new(TrustedListSignatureStatus.Invalid, "no trusted signer")
            : _pins.Contains(Convert.ToHexString(SHA256.HashData(xml.Span)))
                ? new(TrustedListSignatureStatus.Valid, string.Empty, trustedSigners[0])
                : new(TrustedListSignatureStatus.Invalid, "the content differs from what was signed");
}

/// <summary>Builds small Trusted Lists around a certificate the test controls.</summary>
internal static class SyntheticTl
{
    internal const string Ns = "http://uri.etsi.org/02231/v2#";
    internal const string Ext5 = "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#";

    internal static string Lotl(string location, Certificate signer, string territory = "XX") => $"""
        <?xml version="1.0" encoding="UTF-8"?>
        <TrustServiceStatusList xmlns="{Ns}"><SchemeInformation>
        <TSLVersionIdentifier>6</TSLVersionIdentifier><TSLSequenceNumber>1</TSLSequenceNumber>
        <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists</TSLType>
        <SchemeOperatorName><Name xml:lang="en">Test Commission</Name></SchemeOperatorName>
        <SchemeTerritory>EU</SchemeTerritory>
        <ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>
        <NextUpdate><dateTime>2027-01-01T00:00:00Z</dateTime></NextUpdate>
        <PointersToOtherTSL><OtherTSLPointer><TSLLocation>{location}</TSLLocation>
        <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId><X509Certificate>{Convert.ToBase64String(signer.Encoded.Span)}</X509Certificate></DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
        <AdditionalInformation>
        <OtherInformation><TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType></OtherInformation>
        <OtherInformation><SchemeTerritory>{territory}</SchemeTerritory></OtherInformation>
        <OtherInformation><MimeType xmlns="http://uri.etsi.org/02231/v2/additionaltypes#">application/vnd.etsi.tsl+xml</MimeType></OtherInformation>
        </AdditionalInformation></OtherTSLPointer></PointersToOtherTSL>
        </SchemeInformation></TrustServiceStatusList>
        """;

    /// <summary>One provider with one CA/QC service whose certificate is <paramref name="ca"/>; <paramref name="states"/> lists (status, start, extensions xml) newest first, the first being current.</summary>
    internal static string List(string providerName, Certificate ca, params (string Status, string Start, string Extensions)[] states)
    {
        string Info(string tag, (string Status, string Start, string Extensions) s) => $"""
            <{tag}><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Test QC CA</Name></ServiceName>
            <ServiceDigitalIdentity><DigitalId><X509Certificate>{Convert.ToBase64String(ca.Encoded.Span)}</X509Certificate></DigitalId></ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/{s.Status}</ServiceStatus>
            <StatusStartingTime>{s.Start}</StatusStartingTime>
            <ServiceInformationExtensions>{s.Extensions}</ServiceInformationExtensions></{tag}>
            """;
        string history = string.Concat(states.Skip(1).Select(s => Info("ServiceHistoryInstance", s)));
        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <TrustServiceStatusList xmlns="{Ns}" xmlns:q="{Ext5}"><SchemeInformation>
            <TSLVersionIdentifier>6</TSLVersionIdentifier><TSLSequenceNumber>1</TSLSequenceNumber>
            <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>
            <SchemeOperatorName><Name xml:lang="en">Test supervisory body</Name></SchemeOperatorName>
            <SchemeTerritory>XX</SchemeTerritory><ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>
            <NextUpdate><dateTime>2027-01-01T00:00:00Z</dateTime></NextUpdate></SchemeInformation>
            <TrustServiceProviderList><TrustServiceProvider>
            <TSPInformation><TSPName><Name xml:lang="en">{providerName}</Name></TSPName></TSPInformation>
            <TSPServices><TSPService>{Info("ServiceInformation", states[0])}<ServiceHistory>{history}</ServiceHistory></TSPService></TSPServices>
            </TrustServiceProvider></TrustServiceProviderList></TrustServiceStatusList>
            """;
    }

    internal static string Asi(string uri) => $"<Extension Critical=\"true\"><AdditionalServiceInformation><URI>{uri}</URI></AdditionalServiceInformation></Extension>";

    /// <summary>A qualification element selecting certificates with a policy identifier and giving them the qualifiers.</summary>
    internal static string Qual(string policyOid, params string[] qualifiers) => $"""
        <Extension Critical="false"><q:Qualifications><q:QualificationElement>
        <q:Qualifiers>{string.Concat(qualifiers.Select(u => $"<q:Qualifier uri=\"{u}\"/>"))}</q:Qualifiers>
        <q:CriteriaList assert="atLeastOne"><q:PolicySet><q:PolicyIdentifier><Identifier xmlns="http://uri.etsi.org/01903/v1.3.2#" Qualifier="OIDAsURN">urn:oid:{policyOid}</Identifier></q:PolicyIdentifier></q:PolicySet></q:CriteriaList>
        </q:QualificationElement></q:Qualifications></Extension>
        """;
}
