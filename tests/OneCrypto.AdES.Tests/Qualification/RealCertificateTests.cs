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
    public void TheListThatNamesTheIssuerIsUsedAndItsOwnQualifiersContradictEachOther()
    {
        (Certificate cert, TrustedListSet set) = Load();
        TrustedListEntry pt = Assert.Single(set.MemberLists, static e => e.Source!.Territory == "PT");
        Assert.True(pt.Used, pt.Signature.Reason + pt.Problem);
        Assert.Equal(TrustedListSignatureStatus.Valid, pt.Signature.Status);

        // The issuer's service entry applies QCForESig and QCForESeal to the same policy set (0.4.0.194112.1.2 and .1.3), which the certificate carries. TS 119 615
        // PRO-4.4.4-12 and its seal counterpart treat that as a contradiction in the list, so the answer is Indeterminate, never a guess in either direction.
        CertificateQualification q = Qualifier.Determine(cert, set, s_listDate);
        Assert.Equal("PT", q.Territory);
        Assert.NotNull(q.Service);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESeal);
        Assert.Contains("WARNING_TL_Inconsistency_in_applying_qualifiers", q.Notes);
    }

    [Fact]
    public void WithTheContradictingQualifierRemovedTheSameCertificateIsAQualifiedSealCertificate()
    {
        // The list below is the recorded one with every QCForESig qualifier line deleted, so its signature no longer verifies and signatures are not required.
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        string xml = System.Text.Encoding.UTF8.GetString(Recorded.Read("tl-pt.xml"));
        string[] lines = xml.Split('\n');
        static bool IsTheQualifier(string l) => l.Contains("SvcInfoExt/QCForESig", StringComparison.Ordinal) && l.Contains("<ns5:Qualifier ", StringComparison.Ordinal);
        Assert.Contains(lines, IsTheQualifier);
        string edited = string.Join('\n', lines.Where(static l => !IsTheQualifier(l)));
        var files = new Dictionary<string, ReadOnlyMemory<byte>> { ["https://www.gns.gov.pt/media/TSLPT.xml"] = System.Text.Encoding.UTF8.GetBytes(edited) };
        TrustedListSet set = TrustedListSet.Load(lotl, files, new TrustedListOptions { ListOfListsSigners = [], RequireValidSignatures = false, Territories = ["PT"] });
        Certificate cert = XmlSignature.FindAll(XmlTree.Parse(lotl)).Single().KeyInfoCertificates[0];
        CertificateQualification q = Qualifier.Determine(cert, set, s_listDate);
        Assert.True(q.ForESeal == QualificationStatus.Qualified, q.ForESeal + " " + string.Join(";", q.Notes));
        Assert.True(q.IsQualified, string.Join(';', q.Notes));
        // The same element still carries QCForESeal, which the e-signature procedure (PRO-4.4.4-12 a 1) also reads as a contradiction.
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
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
