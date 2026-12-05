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

    private static Certificate EndEntity(bool compliance, string[] types, bool sscd, bool policy = true)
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

        return QcCa.Value.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(key), DistinguishedName.Create((KnownOids.CommonName, "Qualified Signer")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime,
            NotBefore = At(2024, 1, 1),
            Validity = TimeSpan.FromDays(700),
            SubjectAlternativeNames = [GeneralName.Email("qes@example.test")],
            AdditionalExtensions = ext,
        });
    }

    private static TrustedListSet Lists(string provider, params (string Status, string Start, string Extensions)[] states)
    {
        byte[] lotl = System.Text.Encoding.UTF8.GetBytes(SyntheticTl.Lotl("https://tl.example.test/xx.xml", Kit.Root.Certificate));
        byte[] tl = System.Text.Encoding.UTF8.GetBytes(SyntheticTl.List(provider, QcCa.Value.Certificate, states));
        var pins = new PinnedHashVerifier();
        pins.Pin(lotl);
        pins.Pin(tl);
        return TrustedListSet.Load(lotl, new Dictionary<string, ReadOnlyMemory<byte>> { ["https://tl.example.test/xx.xml"] = tl },
            new TrustedListOptions { ListOfListsSigners = [Kit.Root.Certificate], Verifier = pins });
    }

    private static string Granted(string asi, string qualifiers) => SyntheticTl.Asi(asi) + qualifiers;

    private static readonly DateTimeOffset T = At(2025, 3, 1);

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
}
