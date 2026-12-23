using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.Tests.TrustedLists;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Qualification;

/// <summary>
/// A published qualified certificate against recorded Trusted Lists. The European Commission signs the list of lists with a certificate issued by DigitalSign Qualified CA G1
/// (profile "Qualified Certificate - Organization"); the issuer is listed on the Portuguese Trusted List. Both documents are public data recorded in testdata/tl.
/// </summary>
public class RealCertificateTests
{
    private static readonly DateTimeOffset s_listDate = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    private static (Certificate Cert, TrustedListSet Set) Load()
    {
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        Certificate[] signers = [.. TrustedListParser.Parse(lotl).Pointers.First(static p => p.Location.EndsWith("eu-lotl.xml", StringComparison.Ordinal)).SigningCertificates];
        var files = new Dictionary<string, ReadOnlyMemory<byte>> { ["https://www.gns.gov.pt/media/TSLPT.xml"] = Recorded.Read("tl-pt.xml") };
        TrustedListSet set = TrustedListSet.Load(lotl, files, new TrustedListOptions
        {
            ListOfListsSigners = signers,
            Verifier = new TrustedListXmlSignatureVerifier(s_listDate),
            Territories = ["PT"],
        });
        Certificate cert = XmlSignature.FindAll(XmlTree.Parse(lotl)).Single().KeyInfoCertificates[0];
        return (cert, set);
    }

    [Fact]
    public void TheListThatNamesTheIssuerIsUsedAndTheCertificateIsAQualifiedSealCertificate()
    {
        (Certificate cert, TrustedListSet set) = Load();
        TrustedListEntry pt = Assert.Single(set.MemberLists, static e => e.Source!.Territory == "PT");
        Assert.True(pt.Used, pt.Signature.Reason + pt.Problem);
        Assert.Equal(TrustedListSignatureStatus.Valid, pt.Signature.Status);

        // The issuer's service entry qualifies, for signatures and seals at once, certificates with both policies of one set (0.4.0.194112.1.2 and
        // .1.3). The certificate carries only the second, so the element does not apply (TS 119 612 §5.5.9.2.2.2) and its own statements decide.
        CertificateQualification q = Qualifier.Determine(cert, set, s_listDate);
        Assert.Equal("PT", q.Territory);
        Assert.NotNull(q.Service);
        Assert.Equal(QualificationStatus.NotQualified, q.ForESignature);
        Assert.Equal(QualificationStatus.Qualified, q.ForESeal);
        Assert.True(q.IsQscd, q.QscdBasis);
    }

    [Fact]
    public void AnElementThatAppliesToTheCertificateWithQualifiersForTwoPurposesContradictsItself()
    {
        // The list below is the recorded one without the first identifier of that set, so its signature no longer verifies and signatures are not required.
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        string[] lines = System.Text.Encoding.UTF8.GetString(Recorded.Read("tl-pt.xml")).Split('\n');
        static bool IsTheFirstIdentifier(string l) => l.Contains("0.4.0.194112.1.2<", StringComparison.Ordinal);
        Assert.Contains(lines, IsTheFirstIdentifier);
        string edited = string.Join('\n', lines.Where(static l => !IsTheFirstIdentifier(l)));
        var files = new Dictionary<string, ReadOnlyMemory<byte>> { ["https://www.gns.gov.pt/media/TSLPT.xml"] = System.Text.Encoding.UTF8.GetBytes(edited) };
        TrustedListSet set = TrustedListSet.Load(lotl, files, new TrustedListOptions { ListOfListsSigners = [], RequireValidSignatures = false, Territories = ["PT"] });
        Certificate cert = XmlSignature.FindAll(XmlTree.Parse(lotl)).Single().KeyInfoCertificates[0];

        // TS 119 615 PRO-4.4.4-12 and its seal counterpart: Indeterminate, never a guess in either direction.
        CertificateQualification q = Qualifier.Determine(cert, set, s_listDate);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESeal);
        Assert.Contains("WARNING_TL_Inconsistency_in_applying_qualifiers", q.Notes);
    }

    [Fact]
    public void TheSameCertificateIsNotQualifiedWithoutTheListThatNamesItsIssuer()
    {
        (Certificate cert, TrustedListSet set) = Load();
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        TrustedListSet withoutPt = TrustedListSet.Load(lotl, new Dictionary<string, ReadOnlyMemory<byte>>(), new TrustedListOptions
        {
            ListOfListsSigners = [.. TrustedListParser.Parse(lotl).Pointers.First(static p => p.Location.EndsWith("eu-lotl.xml", StringComparison.Ordinal)).SigningCertificates],
            Verifier = new TrustedListXmlSignatureVerifier(s_listDate),
        });
        Assert.False(Qualifier.Determine(cert, withoutPt, s_listDate).IsQualified);
        _ = set;
    }
}
