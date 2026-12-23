using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.Tests.Cades;
using RecursiveAI.OneCrypto.AdES.Tests.TrustedLists;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

public class BaselineRuleTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] Content = "An order for one fox."u8.ToArray();

    [Fact]
    public async Task ASignerWithoutSignedAttributesIsNotCades()
    {
        TestSigner s = Kit.Signer(KeyKind.P256);
        SignedData cms = SignedData.Create(Content, [new CmsSignerSpec { Certificate = s.Certificate, Key = s.Key, SignedAttributes = false }], new SignedDataOptions { Certificates = Kit.Chain });

        CadesReport report = CadesVerifier.Verify(cms, Kit.Verify(Kit.Now, CadesRoundTripTests.Revocation()));

        Assert.Equal(CadesVerdict.Invalid, report.Verdict);
        Assert.Contains(report.Signers[0].Checks, static c => c.Rule == "signed-attributes" && c.Status == CmsCheckStatus.Failed);
        CadesException e = await Assert.ThrowsAsync<CadesException>(async () => await CadesAugmenter.AugmentAsync(cms, new CadesAugmentOptions { Level = CadesLevel.Timestamped, Timestamp = Kit.Tsa(Kit.Now) }, TestContext.Current.CancellationToken));
        Assert.Equal(CadesError.UnsupportedSignature, e.Reason);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LongTermWithoutRevocationDataForEveryCertificateIsRefused(bool onlyTheAuthoritiesAnswered)
    {
        // In the second case the CRL of the root covers the intermediate, and nothing covers the signer.
        RevocationData? some = onlyTheAuthoritiesAnswered
            ? new RevocationData { Crls = [.. Kit.Crls(Kit.Now).Crls.Where(c => c.Issuer.Matches(Kit.Root.Certificate.Subject))] }
            : null;
        var cades = new CadesSignOptions { SigningTime = Kit.Now, Certificates = Kit.Chain, Level = CadesLevel.LongTerm, Timestamp = Kit.Tsa(Kit.Now), ValidationData = Kit.Validation(Kit.Now, some) };

        CadesException e = await Assert.ThrowsAsync<CadesException>(async () => await CadesSigner.SignAsync(Content, CadesRoundTripTests.Spec(KeyKind.Rsa2048), cades, TestContext.Current.CancellationToken));
        Assert.Contains("No revocation data", e.Message, StringComparison.Ordinal);

        TestSigner s = Kit.Signer(KeyKind.Rsa2048);
        byte[] xades = XadesSigner.Sign(XadesSignRequest.Enveloping(Content, "text/plain"), new XadesSignOptions { SigningTime = Kit.Now, SignerCertificate = s.Certificate, Chain = Kit.Chain }, s.Key);
        var augment = new XadesAugmentOptions
        {
            Timestamp = (request, ct) => Kit.Tsa(Kit.Now)(request, ct),
            ValidationData = new XadesValidationData { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now, Revocation = some },
        };
        InvalidOperationException x = await Assert.ThrowsAsync<InvalidOperationException>(async () => await XadesAugmenter.AugmentAsync(xades, XadesLevel.LongTerm, augment, TestContext.Current.CancellationToken));
        Assert.Contains("No revocation data", x.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OneXadesSignatureCoversEveryFileOfAContainer()
    {
        TestSigner s = Kit.Signer(KeyKind.P256);
        AsicEntry[] files = [new("a.txt", Encoding.ASCII.GetBytes("alpha")), new("dir/b.txt", Encoding.ASCII.GetBytes("beta"))];
        AsicContainer container = await AsicXadesSigner.SignExtendedAsync(files, new XadesSignOptions { SigningTime = Kit.Now, SignerCertificate = s.Certificate, Chain = Kit.Chain }, s.Key,
            cancellationToken: TestContext.Current.CancellationToken);
        var options = new AsicVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now, Revocation = Kit.Crls(Kit.Now) };

        AsicReport whole = AsicVerifier.Verify(container.Write(), options);
        Assert.Equal(CadesVerdict.Valid, whole.Verdict);
        Assert.Equal(["a.txt", "dir/b.txt"], Assert.Single(whole.Signatures).CoveredDataObjects.Order(StringComparer.Ordinal));

        AsicReport cut = AsicVerifier.Verify(new AsicContainer([.. container.Entries.Where(static e => e.Name != "dir/b.txt")]).Write(), options);
        Assert.NotEqual(CadesVerdict.Valid, cut.Verdict);
    }

    [Fact]
    public void AnExpiredListOfListsQualifiesNothing()
    {
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        TrustedList parsed = TrustedListParser.Parse(lotl);
        Certificate[] signers = [.. parsed.Pointers.First(static p => p.Location.EndsWith("eu-lotl.xml", StringComparison.Ordinal)).SigningCertificates];
        var files = Recorded.Members.ToDictionary(static m => m.Url, static m => (ReadOnlyMemory<byte>)Recorded.Read(m.File));
        DateTimeOffset after = parsed.NextUpdate!.Value.AddDays(1);

        TrustedListSet set = TrustedListSet.Load(lotl, files, new TrustedListOptions { ListOfListsSigners = signers, Verifier = new TrustedListXmlSignatureVerifier(after), Territories = ["LU"] });

        Assert.False(set.ListOfLists.Used);
        Assert.StartsWith("LOTL_NEXTUPDATE_PASSED", set.ListOfLists.Problem, StringComparison.Ordinal);
        Assert.Empty(set.UsedLists);
        Assert.Empty(new TrustedListTrustSource(set).GetAnchors(parsed.NextUpdate.Value.AddDays(-1)));
        CertificateQualification q = Qualifier.Determine(Kit.Signer(KeyKind.P256).Certificate, set, parsed.NextUpdate.Value.AddDays(-1));
        Assert.Equal(QualificationStatus.Indeterminate, q.ForESignature);
        Assert.Contains("LOTL_NEXTUPDATE_PASSED", q.Notes);
    }

    [Fact]
    public void XadesDoesNotSignWithSha1()
    {
        TestSigner s = Kit.Signer(KeyKind.Rsa2048);
        var options = new XadesSignOptions { SigningTime = Kit.Now, SignerCertificate = s.Certificate, Digest = HashAlgorithmName.SHA1 };

        Assert.Throws<PolicyViolationException>(() => XadesSigner.Sign(XadesSignRequest.Enveloping(Content, "text/plain"), options, s.Key));
    }

    [Fact]
    public async Task TheDigestsOfAnAsicManifestAreJudgedByThePolicy()
    {
        AsicContainer container = await AsicSigner.SignExtendedAsync([new AsicEntry("a.txt", Content)], CadesRoundTripTests.Spec(KeyKind.P256),
            new CadesSignOptions { SigningTime = Kit.Now, Certificates = Kit.Chain }, TestContext.Current.CancellationToken);
        AsicEntry manifest = container.Entries.Single(static e => e.Name.Contains("Manifest", StringComparison.Ordinal) && e.Name.StartsWith("META-INF/ASiC", StringComparison.Ordinal));
        string sha1 = Encoding.UTF8.GetString(manifest.Content.Span).Replace("http://www.w3.org/2001/04/xmlenc#sha256", "http://www.w3.org/2000/09/xmldsig#sha1", StringComparison.Ordinal);
        byte[] changed = container.With(new AsicEntry(manifest.Name, Encoding.UTF8.GetBytes(sha1))).Write();
        var options = new AsicVerifyOptions { TrustAnchors = [Kit.Anchor], ReferenceTime = Kit.Now, Policy = CryptoPolicy.Strict };

        AsicReport report = AsicVerifier.Verify(changed, options);

        Assert.Contains(report.Findings, static f => f.Fatal && f.Message.Contains("digests with SHA1", StringComparison.Ordinal));
    }
}
