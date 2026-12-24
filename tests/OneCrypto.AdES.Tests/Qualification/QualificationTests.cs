using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.Tests.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Tests.Validation;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using static RecursiveAI.OneCrypto.AdES.Tests.Validation.ProcessKit;

namespace RecursiveAI.OneCrypto.AdES.Tests.Qualification;

// Cases written against ETSI TS 119 615 §4.4 (Tables 1 to 3) and §4.5, over Trusted Lists built around a CA the test controls.
public class QualificationTests
{
    private const string QcPolicy = "1.3.6.1.4.1.99999.1.1";
    private static readonly ProcessKit Kit = Shared;
    private static readonly Lazy<CertificateAuthority> QcCa = new(MakeQcCa);

    private static CertificateAuthority MakeQcCa()
    {
        Certificate c = Kit.Root.Issue(
            PublicKeyInfo.FromAsymmetricAlgorithm(QcKey.Value), DistinguishedName.Create((KnownOids.CommonName, "Test Qualified CA"), ("2.5.4.10", "Test Trust Services")),
            new CertificateIssueOptions { Profile = CertificateProfile.Intermediate, NotBefore = Base.AddYears(-3), Validity = TimeSpan.FromDays(3000) });
        return new CertificateAuthority(c, X509Signer.FromRsa(QcKey.Value, HashAlgorithmName.SHA256), new CertificateAuthorityOptions { CrlUrls = ["http://pki.example.test/qc.crl"] });
    }

    private static readonly Lazy<RSA> QcKey = new(() => RSA.Create(2048));

    // The listed CA's name and key under a certificate old enough to have issued before 2016.
    private static readonly Lazy<CertificateAuthority> EarlierQcCa = new(static () => CertificateAuthority.CreateRoot(
        QcCa.Value.Certificate.Subject, X509Signer.FromRsa(QcKey.Value, HashAlgorithmName.SHA256), At(2008, 1, 1), TimeSpan.FromDays(9000),
        new CertificateAuthorityOptions { CrlUrls = ["http://pki.example.test/qc.crl"] }));

    private static Certificate EndEntity(bool compliance, string[] types, bool sscd, bool policy = true, DateTimeOffset? notBefore = null, bool keyUsage = true)
    {
        var key = RSA.Create(2048);
        var ext = new List<Extension>();
        var statements = new List<QcStatement>();
        if (compliance)
        {
            statements.Add(new QcStatement(QcStatements.QcComplianceOid, default));
        }

        if (types.Length > 0)
        {
            statements.Add(new QcStatement(QcStatements.QcTypeOid, DerWriter.Sequence([.. types.Select(DerWriter.Oid)])));
        }

        if (sscd)
        {
            statements.Add(new QcStatement(QcStatements.QcSscdOid, default));
        }

        if (statements.Count > 0)
        {
            ext.Add(Extension.Create(new QcStatements(statements), false));
        }

        if (policy)
        {
            ext.Add(Extension.Create(new CertificatePolicies([new PolicyInformation(QcPolicy, [])]), false));
        }

        if (!keyUsage)
        {
            return CertificateBuilder.Create(new CertificateOptions
            {
                Subject = DistinguishedName.Create((KnownOids.CommonName, "Qualified Signer")),
                PublicKey = PublicKeyInfo.FromAsymmetricAlgorithm(key),
                NotBefore = At(2024, 1, 1),
                NotAfter = At(2026, 1, 1),
                Extensions = ext,
            }, QcCa.Value.Certificate, X509Signer.FromRsa(QcKey.Value, HashAlgorithmName.SHA256));
        }

        return (notBefore is null ? QcCa : EarlierQcCa).Value.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "Qualified Signer")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = notBefore ?? At(2024, 1, 1),
            Validity = TimeSpan.FromDays(700),
            SubjectAlternativeNames = [GeneralName.Email("qes@example.test")],
            AdditionalExtensions = ext,
        });
    }

    private static TrustedListSet Lists(string provider, params (string Status, string Start, string Extensions)[] states) =>
        Lists(provider, "2027-01-01", states);

    private static TrustedListSet Lists(string provider, string lotlNextUpdate, params (string Status, string Start, string Extensions)[] states) =>
        Load(SyntheticTl.List(provider, QcCa.Value.Certificate, states), lotlNextUpdate);

    private static TrustedListSet Load(string list, string lotlNextUpdate = "2027-01-01")
    {
        byte[] lotl = System.Text.Encoding.UTF8.GetBytes(SyntheticTl.Lotl("https://tl.example.test/xx.xml", Kit.Root.Certificate).Replace("2027-01-01", lotlNextUpdate, StringComparison.Ordinal));
        byte[] tl = System.Text.Encoding.UTF8.GetBytes(list);
        var pins = new PinnedHashVerifier();
        pins.Pin(lotl);
        pins.Pin(tl);
        return TrustedListSet.Load(lotl, new Dictionary<string, ReadOnlyMemory<byte>> { ["https://tl.example.test/xx.xml"] = tl },
            new TrustedListOptions { ListOfListsSigners = [Kit.Root.Certificate], Verifier = pins });
    }

    private static string Granted(string asi, string qualifiers) => SyntheticTl.Asi(asi) + qualifiers;

    private static readonly DateTimeOffset T = At(2025, 3, 1);

    [Fact]
    public void AnExpiredMemberStateListIsUsedWithAWarning()
    {
        // TS 119 615 PRO-4.2.4-10. The member list is due 2027-01-01, the list of lists a year later.
        TrustedListSet lists = Lists("Test Trust Services", "2028-01-01", ("granted", "2016-07-01T00:00:00Z",
            Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcWithQscd, TrustedListUris.QcForESig))));
        Certificate certificate = EndEntity(true, [QcStatements.QcTypeEsign], false);
        Assert.DoesNotContain("WARNING_EUTL_NEXTUPDATE_PASSED", Qualifier.Determine(certificate, lists, T).Notes);
        CertificateQualification late = Qualifier.Determine(certificate, lists, At(2027, 6, 1));
        Assert.Contains("WARNING_EUTL_NEXTUPDATE_PASSED", late.Notes);
        Assert.Equal(QualificationStatus.Qualified, late.ForESignature);
    }

    [Fact]
    public void AQualifiedCertificateWithQscdFromTheListIsAQes()
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z",
            Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcWithQscd, TrustedListUris.QcForESig))));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEsign], false), lists, T);
        Assert.Equal(QualificationStatus.Qualified, q.ForESignature);
        Assert.Equal(QualificationStatus.NotQualified, q.ForESeal);
        Assert.True(q.IsQscd, q.QscdBasis);
        Assert.Equal("Test Trust Services", q.Provider!.Name);
    }

    [Fact]
    public void TheListSaysNoQscdSoItIsAdesQcOnly()
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z",
            Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcNoQscd, TrustedListUris.QcForESig))));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [], true), lists, T);
        Assert.Equal(QualificationStatus.Qualified, q.ForESignature);
        Assert.False(q.IsQscd);
    }

    [Fact]
    public void ACertificateWithoutQcComplianceIsNotQualifiedUnlessTheListSaysSo()
    {
        TrustedListSet silent = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, string.Empty)));
        Assert.Equal(QualificationStatus.NotQualified, Qualifier.Determine(EndEntity(false, [], false), silent, T).ForESignature);

        // Table 1, row 8 column 4: no QcCompliance and no QcType, but the list qualifies it with QCStatement and QCForESig.
        TrustedListSet says = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z",
            Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcStatement, TrustedListUris.QcForESig))));
        Assert.Equal(QualificationStatus.Qualified, Qualifier.Determine(EndEntity(false, [], false), says, T).ForESignature);
    }

    [Fact]
    public void ANotQualifiedQualifierWins()
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z",
            Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.NotQualified))));
        Assert.Equal(QualificationStatus.NotQualified, Qualifier.Determine(EndEntity(true, [], false), lists, T).ForESignature);
    }

    // A qualification element in the form the published lists use: criteria this library does not evaluate sit in otherCriteriaList.
    private static string Unevaluated(string qualifier, string assert, string? policyOid = null)
    {
        string policy = policyOid is null ? string.Empty : $"<q:PolicySet><q:PolicyIdentifier><Identifier xmlns=\"http://uri.etsi.org/01903/v1.3.2#\">urn:oid:{policyOid}</Identifier></q:PolicyIdentifier></q:PolicySet>";
        return $"""
            <Extension Critical="false"><q:Qualifications><q:QualificationElement><q:Qualifiers><q:Qualifier uri="{qualifier}"/></q:Qualifiers>
            <q:CriteriaList assert="{assert}">{policy}<q:otherCriteriaList><LaterCriterion/></q:otherCriteriaList></q:CriteriaList>
            </q:QualificationElement></q:Qualifications></Extension>
            """;
    }

    private static CertificateQualification Judged(string elements) => Qualifier.Determine(
        EndEntity(true, [QcStatements.QcTypeEsign], false),
        Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, elements))),
        T);

    [Fact]
    public void ANotQualifiedElementThatCannotBeEvaluatedLeavesTheAnswerIndeterminate()
    {
        CertificateQualification q = Judged(Unevaluated(TrustedListUris.NotQualified, "atLeastOne"));
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Equal(QualificationStatus.NotQualified, q.ForESeal);
        Assert.Contains(q.Notes, static n => n.Contains("carries NotQualified", StringComparison.Ordinal));
    }

    [Fact]
    public void AnotherElementThatCannotBeEvaluatedIsNotAppliedAndSaysSo()
    {
        CertificateQualification q = Judged(Unevaluated(TrustedListUris.QcStatement, "atLeastOne"));
        Assert.Equal(QualificationStatus.Qualified, q.ForESignature);
        Assert.Contains(q.Notes, static n => n.Contains("does not evaluate", StringComparison.Ordinal));
    }

    [Theory]
    // One met criterion settles atLeastOne and one unmet criterion settles all, whatever the unevaluated one would say.
    [InlineData("atLeastOne", true, QualificationStatus.NotQualified)]
    [InlineData("all", false, QualificationStatus.Qualified)]
    [InlineData("none", true, QualificationStatus.Qualified)]
    [InlineData("all", true, QualificationStatus.Indeterminate)]
    [InlineData("atLeastOne", false, QualificationStatus.Indeterminate)]
    [InlineData("none", false, QualificationStatus.Indeterminate)]
    [InlineData("some", true, QualificationStatus.Indeterminate)]
    public void TheOtherCriteriaDecideWhereTheyCan(string assert, bool policyMatches, QualificationStatus expected) =>
        Assert.Equal(expected, Judged(Unevaluated(TrustedListUris.NotQualified, assert, policyMatches ? QcPolicy : "1.3.6.1.4.1.99999.9")).ForESignature);

    // The shape of a published CA entry: the web and seal elements depend on criteria that are not evaluated, the list is silent on signatures, and
    // the certificate says it is qualified but names no type.
    [Fact]
    public void AnUnappliedElementForAnotherPurposeLeavesTheAnswerIndeterminate()
    {
        string asi = SyntheticTl.Asi(TrustedListUris.ForESignatures) + SyntheticTl.Asi(TrustedListUris.ForESeals) + SyntheticTl.Asi(TrustedListUris.ForWebSiteAuthentication);
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z",
            asi + Unevaluated(TrustedListUris.QcForWsa, "all") + Unevaluated(TrustedListUris.QcForESeal, "all")));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [], false), lists, T);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
    }

    [Fact]
    public void AnUnappliedNoQscdElementLeavesTheDeviceUnconfirmed()
    {
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEsign], true),
            Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, Unevaluated(TrustedListUris.QcNoQscd, "atLeastOne")))), T);
        Assert.Equal(QualificationStatus.Qualified, q.ForESignature);
        Assert.False(q.IsQscd, q.QscdBasis);
        Assert.Contains("cannot be confirmed", q.QscdBasis, StringComparison.Ordinal);
    }

    private static string Criteria(string assert, string body) => $"""
        <Extension Critical="false"><q:Qualifications><q:QualificationElement><q:Qualifiers><q:Qualifier uri="{TrustedListUris.NotQualified}"/></q:Qualifiers>
        <q:CriteriaList assert="{assert}">{body}</q:CriteriaList></q:QualificationElement></q:Qualifications></Extension>
        """;

    private static string Bits(params string[] names) => "<q:KeyUsage>" + string.Concat(names.Select(static n => $"<q:KeyUsageBit name=\"{n}\">true</q:KeyUsageBit>")) + "</q:KeyUsage>";

    // TS 119 612 §5.5.9.2.2: each KeyUsage element is one assertion of the list. The certificates here assert no key usage but the SMime profile's.
    [Theory]
    [InlineData("atLeastOne", "digitalSignature", "crlSign", QualificationStatus.NotQualified)]
    [InlineData("all", "digitalSignature", "crlSign", QualificationStatus.Qualified)]
    [InlineData("none", "digitalSignature", "crlSign", QualificationStatus.Qualified)]
    [InlineData("none", "keyCertSign", "crlSign", QualificationStatus.NotQualified)]
    public void EveryKeyUsageElementIsACriterionOfItsOwn(string assert, string first, string second, QualificationStatus expected) =>
        Assert.Equal(expected, Judged(Criteria(assert, Bits(first) + Bits(second))).ForESignature);

    [Theory]
    // A KeyUsage element naming an unknown bit is not evaluated as a whole: its known bits neither meet nor fail it.
    [InlineData("all")]
    [InlineData("atLeastOne")]
    public void AKeyUsageElementWithAnUnknownBitIsNotEvaluated(string assert) =>
        Assert.Equal(QualificationStatus.Indeterminate, Judged(Criteria(assert, Bits(assert == "all" ? "crlSign" : "digitalSignature", "someLaterBit"))).ForESignature);

    // TS 119 612 §5.5.9.2.2.1: a KeyUsage element needs the extension, so one whose bits are all "false" does not match a certificate without it.
    // The second shape, the bit set or not set, is in published lists.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AKeyUsageElementNeedsTheKeyUsageExtension(bool eitherWay)
    {
        string bits = "<q:KeyUsage><q:KeyUsageBit name=\"keyCertSign\">false</q:KeyUsageBit></q:KeyUsage>" + (eitherWay ? Bits("keyCertSign") : string.Empty);
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, Criteria("atLeastOne", bits))));
        Certificate without = EndEntity(true, [QcStatements.QcTypeEsign], false, keyUsage: false);
        Assert.Null(without.KeyUsage);
        Assert.Equal(QualificationStatus.Qualified, Qualifier.Determine(without, lists, T).ForESignature);
        Assert.Equal(QualificationStatus.NotQualified, Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEsign], false), lists, T).ForESignature);
    }

    private const string OtherPolicy = "1.3.6.1.4.1.99999.9";

    private static string Set(params string[] ids) => "<q:PolicySet>" + string.Concat(ids.Select(static i => $"<q:PolicyIdentifier><Identifier xmlns=\"http://uri.etsi.org/01903/v1.3.2#\">urn:oid:{i}</Identifier></q:PolicyIdentifier>")) + "</q:PolicySet>";

    // TS 119 612 §5.5.9.2.2.2: a policy set is met when the certificate has all its identifiers, and each set is one assertion of the list. The
    // certificates here carry the one policy QcPolicy; the element carries NotQualified, so NotQualified means it was applied.
    [Theory]
    [InlineData("all", false, QualificationStatus.Qualified)]
    [InlineData("atLeastOne", false, QualificationStatus.Qualified)]
    [InlineData("all", true, QualificationStatus.Qualified)]
    [InlineData("atLeastOne", true, QualificationStatus.NotQualified)]
    public void APolicySetNeedsEveryIdentifierAndStaysACriterionOfItsOwn(string assert, bool twoSets, QualificationStatus expected)
    {
        string body = twoSets ? Set(QcPolicy) + Set(OtherPolicy) : Set(QcPolicy, OtherPolicy);
        Assert.Equal(expected, Judged(Criteria(assert, body)).ForESignature);
    }

    [Theory]
    [InlineData("all")]
    [InlineData("atLeastOne")]
    public void APolicySetIsMetByACertificateWithAllItsIdentifiers(string assert) =>
        Assert.Equal(QualificationStatus.NotQualified, Judged(Criteria(assert, Set(QcPolicy, QcPolicy) + Set(QcPolicy))).ForESignature);

    private const string LegalPerson = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForLegalPerson";

    // TS 119 615 PRO-4.4.4-12 a.7.
    [Fact]
    public void ACertificateTheListSaysIsForALegalPersonIsIndeterminateForSignatures()
    {
        string asi = SyntheticTl.Asi(TrustedListUris.ForESignatures) + SyntheticTl.Asi(TrustedListUris.ForESeals);
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", asi + SyntheticTl.Qual(QcPolicy, LegalPerson)));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEseal], false), lists, T);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Equal(QualificationStatus.Qualified, q.ForESeal);
    }

    [Fact]
    public void AnUnappliedLegalPersonElementLeavesTheSignatureAnswerIndeterminate()
    {
        CertificateQualification q = Judged(Unevaluated(LegalPerson, "all"));
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
    }

    private const string Sie = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/";

    // TS 119 615 PRO-4.5.4-03 (before 2016-07-01 the SSCD qualifiers decide) and PRO-4.5.4-04(c) (after it they can only contradict).
    // TS 119 615 PRO-4.4.4-07 and -33 h.2: before 2016-06-30T22:00:00Z, for the signing time or the certificate's notBefore, QCForLegalPerson does
    // not leave the signature answer open. The element is applied or, with criteria that are not evaluated, not applied.
    [Theory]
    [InlineData(false, 2015, 2012)]
    [InlineData(false, 2025, 2015)]
    [InlineData(true, 2015, 2012)]
    [InlineData(true, 2025, 2015)]
    public void TheLegalPersonQualifierDoesNotCountUnderTheEarlierRules(bool unevaluated, int judged, int issued)
    {
        string element = unevaluated
            ? Unevaluated(LegalPerson, "atLeastOne")
            : SyntheticTl.Qual(QcPolicy, LegalPerson);
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, element)),
            ("undersupervision", "2009-01-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, element)));
        Certificate certificate = EndEntity(true, [], false, notBefore: At(issued, 1, 1));
        Assert.Equal(QualificationStatus.Qualified, Qualifier.Determine(certificate, lists, At(judged, 3, 1)).ForESignature);
    }

    [Theory]
    [InlineData(2025, "QCWithSSCD", null, true, false)]
    [InlineData(2025, "QCNoSSCD", null, true, false)]
    [InlineData(2025, "QCWithSSCD", "QCWithQSCD", false, true)]
    [InlineData(2025, "QCQSCDManagedOnBehalf", "QCQSCDStatusAsInCert", true, false)]
    [InlineData(2015, "QCNoSSCD", null, true, false)]
    [InlineData(2015, "QCWithSSCD", null, false, true)]
    [InlineData(2015, "QCSSCDStatusAsInCert", null, true, true)]
    [InlineData(2015, "QCSSCDStatusAsInCert", "QCWithSSCD", true, false)]
    public void TheSecureDeviceAnswerFollowsTheQualifiersOfTheTime(int year, string first, string? second, bool certificateSaysSo, bool expected)
    {
        string[] qualifiers = [TrustedListUris.QcForESig, Sie + first, .. second is null ? Array.Empty<string>() : [Sie + second]];
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2010-01-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, qualifiers))));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [], certificateSaysSo), lists, At(year, 3, 1));
        Assert.Equal(QualificationStatus.Qualified, q.ForESignature);
        Assert.True(expected == q.IsQscd, q.QscdBasis);
    }

    // TS 119 615 PRO-4.5.4-05: a certificate qualified for websites alone has no confirmed QSCD, whatever the list and the certificate say; one
    // qualified for signatures or seals on the same service keeps the answer.
    [Theory]
    [InlineData(QcStatements.QcTypeWeb, false, false)]
    [InlineData(QcStatements.QcTypeWeb, true, false)]
    [InlineData(QcStatements.QcTypeEsign, false, true)]
    [InlineData(QcStatements.QcTypeEsign, true, true)]
    [InlineData(QcStatements.QcTypeEseal, true, true)]
    public void TheSecureDeviceAnswerIsForSignaturesAndSealsOnly(string type, bool listSaysSo, bool expected)
    {
        string asi = SyntheticTl.Asi(TrustedListUris.ForESignatures) + SyntheticTl.Asi(TrustedListUris.ForESeals) + SyntheticTl.Asi(TrustedListUris.ForWebSiteAuthentication);
        string element = SyntheticTl.Qual(QcPolicy, listSaysSo ? TrustedListUris.QcWithQscd : TrustedListUris.QcStatement);
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", asi + element));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [type], true), lists, T);
        Assert.True(q.IsQualified);
        Assert.True(expected == q.IsQscd, q.QscdBasis);
        Assert.Equal(!expected, q.QscdBasis.Contains("cannot be confirmed", StringComparison.Ordinal));
        Assert.Equal(!expected, q.Notes.Any(static n => n.Contains("cannot confirm a QSCD", StringComparison.Ordinal)));
    }

    [Fact]
    public void ASealCertificateIsQualifiedForSealsOnlyAndNotConfusedWithSignatures()
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z",
            Granted(TrustedListUris.ForESeals, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcForESeal))));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEseal], false), lists, T);
        Assert.Equal(QualificationStatus.Qualified, q.ForESeal);
        Assert.Equal(QualificationStatus.NotQualified, q.ForESignature);
    }

    [Fact]
    public void QcComplianceWithTwoTypesIncludingSignatureIsIndeterminateWhenTheListIsSilent()
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, string.Empty)));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEsign, QcStatements.QcTypeEseal], false), lists, T);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Contains(q.Notes, static n => n.StartsWith("WARNING_CERT_Inconsistency", StringComparison.Ordinal));
    }

    [Fact]
    public void TheQualifiedStatusFollowsTheServiceHistory()
    {
        string qualified = Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcWithQscd, TrustedListUris.QcForESig));
        TrustedListSet lists = Lists("Test Trust Services", ("withdrawn", "2025-06-01T00:00:00Z", qualified), ("granted", "2016-07-01T00:00:00Z", qualified));
        Certificate cert = EndEntity(true, [], false);
        Assert.Equal(QualificationStatus.Qualified, Qualifier.Determine(cert, lists, At(2025, 3, 1)).ForESignature);
        Assert.Equal(QualificationStatus.NotQualified, Qualifier.Determine(cert, lists, At(2025, 7, 1)).ForESignature);
        Assert.Equal(QualificationStatus.NotQualified, Qualifier.Determine(cert, lists, At(2015, 1, 1)).ForESignature);
    }

    [Fact]
    public void AnIssuerNameThatDisagreesWithTheListedProviderIsIndeterminate()
    {
        TrustedListSet lists = Lists("Some Other Provider", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcForESig))));
        CertificateQualification q = Qualifier.Determine(EndEntity(true, [], false), lists, T);
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Contains("ERROR_TSP_NAME_INCONSISTENCY_BETWEEN_CERT_AND_TL", q.Notes);
    }

    [Fact]
    public void AnUnlistedIssuerGivesNoConfirmation()
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, string.Empty)));
        var (cert, _) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        CertificateQualification q = Qualifier.Determine(cert, lists, T);
        Assert.False(q.IsQualified);
        Assert.Contains("No_confirmation_found_in_EUMSTL", q.Notes);
    }

    [Fact]
    public void ASignatureConclusionNeedsAValidSignatureAndUsesTheProvenTime()
    {
        // A qualified certificate whose service was withdrawn before today, signature proven by a time-stamp from before the withdrawal.
        string qualified = Granted(TrustedListUris.ForESignatures, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcWithQscd, TrustedListUris.QcForESig));
        TrustedListSet lists = Lists("Test Trust Services", ("withdrawn", "2025-06-01T00:00:00Z", qualified), ("granted", "2016-07-01T00:00:00Z", qualified));
        var key = RSA.Create(2048);
        Certificate cert = QcCa.Value.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "Qualified Signer")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = At(2024, 6, 1),
            Validity = TimeSpan.FromDays(700),
            SubjectAlternativeNames = [GeneralName.Email("qes@example.test")],
            AdditionalExtensions = [Extension.Create(new QcStatements([new QcStatement(QcStatements.QcComplianceOid, default)]), false), Extension.Create(new CertificatePolicies([new PolicyInformation(QcPolicy, [])]), false)],
        });
        RevocationData baseCrls = Kit.Crls(At(2025, 12, 1));
        RevocationData crls = new() { Crls = [.. baseCrls.Crls, QcCa.Value.IssueCrl(new CrlIssueOptions { ThisUpdate = At(2025, 12, 1), NextUpdate = At(2026, 1, 1), Number = 1 })] };
        SignatureValidationInput sig = Signature(cert, key, "doc"u8.ToArray(), [QcCa.Value.Certificate], revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2025, 3, 1))]);
        var policy = new ValidationPolicy { TrustSource = Kit.Trust };
        SignatureValidationResult r = SignatureValidator.Validate(sig, policy, At(2025, 12, 5));
        Assert.True(r.IsValid, r + " " + r.Reason + " " + string.Join("; ", r.BuildingBlocks.Select(b => $"{b.Name}:{b.SubIndication} {b.Reason}")));
        SignatureQualification sq = Qualifier.Conclude(r, lists);
        Assert.Equal(SignatureQualificationLevel.Qes, sq.Level);

        // Without the proof of time the certificate is judged today, after the withdrawal, and is no longer qualified.
        SignatureValidationInput bare = Signature(cert, key, "doc"u8.ToArray(), [QcCa.Value.Certificate], revocation: crls);
        SignatureQualification late = Qualifier.Conclude(SignatureValidator.Validate(bare, policy, At(2025, 12, 5)), lists);
        Assert.Equal(SignatureQualificationLevel.AdES, late.Level);

        SignatureValidationInput broken = Signature(cert, key, "doc"u8.ToArray(), [QcCa.Value.Certificate]);
        Assert.Equal(SignatureQualificationLevel.NotValid, Qualifier.Conclude(SignatureValidator.Validate(broken, policy, At(2025, 12, 5)), lists).Level);
    }

    private static string AllThree => SyntheticTl.Asi(TrustedListUris.ForESignatures) + SyntheticTl.Asi(TrustedListUris.ForESeals) + SyntheticTl.Asi(TrustedListUris.ForWebSiteAuthentication);

    // TS 119 615 PRO-4.4.4-33 a and b.
    [Theory]
    [InlineData(QcStatements.QcTypeEseal)]
    [InlineData(QcStatements.QcTypeWeb)]
    public void BeforeJuly2016ThereIsNoQualifiedSealOrWebsiteCertificate(string type)
    {
        TrustedListSet lists = Lists("Test Trust Services", ("granted", "2010-01-01T00:00:00Z", AllThree));
        Certificate old = EndEntity(true, [type], false, notBefore: At(2015, 6, 1));
        CertificateQualification q = Qualifier.Determine(old, lists, At(2016, 1, 1));
        Assert.Equal(QualificationStatus.NotQualified, q.ForESeal);
        Assert.Equal(QualificationStatus.NotQualified, q.ForWebSiteAuthentication);
        Assert.Contains("not qualified", q.QscdBasis, StringComparison.Ordinal);
    }

    // TS 119 615 PRO-4.5.4-04: the qualifiers of the services for the purpose confirmed.
    [Fact]
    public void AWebsiteServiceSaysNothingAboutTheDeviceOfASignatureCertificate()
    {
        // Two services of one provider for the same CA: the signature one is silent about the device, the website one claims it.
        static string Service(string asi, string qualifiers) => SyntheticTl.List("Test Trust Services", QcCa.Value.Certificate, ("granted", "2016-07-01T00:00:00Z", Granted(asi, qualifiers)));
        string web = Service(TrustedListUris.ForWebSiteAuthentication, SyntheticTl.Qual(QcPolicy, TrustedListUris.QcWithQscd));
        int from = web.IndexOf("<TSPService>", StringComparison.Ordinal), to = web.IndexOf("</TSPServices>", StringComparison.Ordinal);
        TrustedListSet lists = Load(Service(TrustedListUris.ForESignatures, string.Empty).Replace("</TSPServices>", web[from..to] + "</TSPServices>", StringComparison.Ordinal));
        CertificateQualification q = Judged(lists);
        Assert.Equal(QualificationStatus.Qualified, q.ForESignature);
        Assert.False(q.IsQscd, q.QscdBasis);
    }

    private static CertificateQualification Judged(TrustedListSet lists) => Qualifier.Determine(EndEntity(true, [QcStatements.QcTypeEsign], false), lists, T);

    [Theory]
    [InlineData("false", true)]
    [InlineData("true", false)]
    public void AnUnknownQualifierIsNamedAndACriticalOneLeavesTheDeviceUnconfirmed(string critical, bool qscd)
    {
        string element = SyntheticTl.Qual(QcPolicy, TrustedListUris.QcWithQscd, "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCLater")
            .Replace("Critical=\"false\"", "Critical=\"" + critical + "\"", StringComparison.Ordinal);
        CertificateQualification q = Judged(Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures, element))));
        Assert.Equal(qscd, q.IsQscd);
        Assert.Contains(q.Notes, static n => n.Contains("Unknown", StringComparison.Ordinal));
    }

    private static string OtherCriterion(string body) => Criteria("all", "<q:otherCriteriaList>" + body + "</q:otherCriteriaList>");

    // TS 119 612 §5.5.9.2.2.3; the element carries NotQualified, so NotQualified means its criterion was met.
    [Theory]
    [InlineData("CertSubjectDNAttribute", "AttributeOID", "2.5.4.3", QualificationStatus.NotQualified)]
    [InlineData("CertSubjectDNAttribute", "AttributeOID", "2.5.4.65", QualificationStatus.Qualified)]
    [InlineData("ExtendedKeyUsage", "KeyPurposeId", "1.3.6.1.5.5.7.3.4", QualificationStatus.NotQualified)]
    [InlineData("ExtendedKeyUsage", "KeyPurposeId", "1.3.6.1.5.5.7.3.1", QualificationStatus.Qualified)]
    public void SubjectAttributeAndKeyPurposeCriteriaAreEvaluated(string element, string item, string oid, QualificationStatus expected)
    {
        CertificateQualification q = Judged(Lists("Test Trust Services", ("granted", "2016-07-01T00:00:00Z", Granted(TrustedListUris.ForESignatures,
            OtherCriterion($"<{element}><{item}><Identifier>urn:oid:{oid}</Identifier></{item}></{element}>")))));
        Assert.Equal(expected, q.ForESignature);
    }

    [Fact]
    public void AListBeyondTheLimitIsNamedAsLeftOut()
    {
        byte[] lotl = System.Text.Encoding.UTF8.GetBytes(SyntheticTl.Lotl("https://tl.example.test/xx.xml", Kit.Root.Certificate));
        var pins = new PinnedHashVerifier();
        pins.Pin(lotl);
        TrustedListSet lists = TrustedListSet.Load(lotl, new Dictionary<string, ReadOnlyMemory<byte>>(), new TrustedListOptions { ListOfListsSigners = [Kit.Root.Certificate], Verifier = pins, MaxLists = 0 });
        TrustedListEntry left = Assert.Single(lists.MemberLists);
        Assert.False(left.Used);
        Assert.Contains("MaxLists", left.Problem, StringComparison.Ordinal);
    }
}
