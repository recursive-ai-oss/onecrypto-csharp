using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.TrustedLists;

public class TrustedListTests
{
    private static TrustedList Lotl => TrustedListParser.Parse(Recorded.Read("eu-lotl.xml"));

    [Fact]
    public void TheRecordedListOfListsParsesWithItsPointers()
    {
        TrustedList l = Lotl;
        Assert.Equal(6, l.Version);
        Assert.EndsWith("EUlistofthelists", l.TslType, StringComparison.Ordinal);
        Assert.True(l.Pointers.Length >= 25, $"{l.Pointers.Length} pointers");
        OtherTrustedListPointer lu = l.Pointers.First(p => p.Territory == "LU" && p.MimeType.Contains("tsl+xml", StringComparison.Ordinal));
        Assert.Equal("https://trusted-list.lu/tsl.xml", lu.Location);
        Assert.NotEmpty(lu.SigningCertificates);
        Assert.True(l.NextUpdate > l.IssueTime);
    }

    [Theory]
    [InlineData("tl-lu.xml")]
    [InlineData("tl-ee.xml")]
    [InlineData("tl-mt.xml")]
    [InlineData("tl-is.xml")]
    [InlineData("tl-li.xml")]
    public void EveryRecordedMemberListParses(string file)
    {
        TrustedList l = TrustedListParser.Parse(Recorded.Read(file));
        Assert.NotEmpty(l.Providers);
        Assert.True(l.Services.Any());
        Assert.Contains(l.Services, s => s.Service.Current.Certificates.Length > 0);
        Assert.Equal(2, l.Territory.Length);
    }

    [Fact]
    public void ServiceStatusFollowsTheHistoryAtPastTimes()
    {
        TrustedList lu = TrustedListParser.Parse(Recorded.Read("tl-lu.xml"));
        TrustService svc = lu.Services.Select(static s => s.Service)
            .First(static s => s.Current.Name == "LuxTrust Qualified Certification Authority" && s.History.Length >= 3);
        Assert.Equal(TrustedListUris.UnderSupervision, svc.StateAt(new DateTimeOffset(2015, 1, 1, 0, 0, 0, TimeSpan.Zero))!.Status);
        Assert.Equal(TrustedListUris.Granted, svc.StateAt(new DateTimeOffset(2017, 1, 1, 0, 0, 0, TimeSpan.Zero))!.Status);
        Assert.Equal(TrustedListUris.Withdrawn, svc.StateAt(new DateTimeOffset(2018, 1, 1, 0, 0, 0, TimeSpan.Zero))!.Status);
        Assert.Null(svc.StateAt(DateTimeOffset.MinValue));
    }

    private static readonly DateTimeOffset s_now = new(2026, 12, 5, 0, 0, 0, TimeSpan.Zero);

    // The list of lists is signed by the certificates it names for itself; this test has no Official Journal to read them from. In use the caller supplies them from the Journal.
    private static Certificate[] LotlSigners(byte[] lotl) =>
        [.. TrustedListParser.Parse(lotl).Pointers.First(static p => p.Location.EndsWith("eu-lotl.xml", StringComparison.Ordinal)).SigningCertificates];

    private static (TrustedListSet Set, Dictionary<string, ReadOnlyMemory<byte>> Files) Build(bool trustLotl = true, string? tamper = null)
    {
        var files = new Dictionary<string, ReadOnlyMemory<byte>>();
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        foreach (var (file, url) in Recorded.Members)
        {
            byte[] b = Recorded.Read(file);
            if (file == tamper)
            {
                b[b.Length / 2] ^= 0x01;
            }

            files[url] = b;
        }

        Certificate[] signers = trustLotl ? LotlSigners(lotl) : [];
        var set = TrustedListSet.Load(lotl, files, new TrustedListOptions { ListOfListsSigners = signers, Verifier = new TrustedListXmlSignatureVerifier(s_now), Territories = ["LU", "EE", "MT", "IS", "LI"] });
        return (set, files);
    }

    [Fact]
    public void EveryRecordedListVerifiesForRealAndAChangeThatKeepsItWellFormedBreaksIt()
    {
        var verifier = new TrustedListXmlSignatureVerifier(s_now);
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        Certificate[] lotlSigners = LotlSigners(lotl);
        TrustedListSignatureResult lotlResult = verifier.Verify(lotl, lotlSigners);
        Assert.True(lotlResult.Status == TrustedListSignatureStatus.Valid, lotlResult.Reason);
        var (set, _) = Build();
        foreach (TrustedListEntry e in set.MemberLists)
        {
            Assert.True(e.Used, e.Source!.Territory + ": " + e.Signature.Reason + e.Problem);
            Assert.Equal(TrustedListSignatureStatus.Valid, e.Signature.Status);
        }

        byte[] changed = System.Text.Encoding.UTF8.GetBytes(System.Text.Encoding.UTF8.GetString(Recorded.Read("tl-is.xml")).Replace("<TSLSequenceNumber>41<", "<TSLSequenceNumber>42<", StringComparison.Ordinal));
        TrustedListSignatureResult r = verifier.Verify(changed, [.. set.MemberLists.First(static x => x.Source!.Territory == "IS").Source!.SigningCertificates]);
        Assert.Equal(TrustedListSignatureStatus.Invalid, r.Status);
        Assert.Contains("does not verify", r.Reason, StringComparison.Ordinal);

        // The signature is checked only against the certificates the caller trusts, not the one the document carries.
        Assert.Equal(TrustedListSignatureStatus.Invalid, verifier.Verify(Recorded.Read("tl-is.xml"), lotlSigners).Status);
        Assert.Equal(TrustedListSignatureStatus.Invalid, verifier.Verify(Recorded.Read("tl-is.xml"), []).Status);
    }

    [Fact]
    public void ASetOfVerifiedListsIsUsedAndGivesAnchorsThatFollowStatusHistory()
    {
        var (set, _) = Build();
        Assert.True(set.ListOfLists.Used);
        Assert.Equal(5, set.MemberLists.Count(static e => e.Used));
        var source = new TrustedListTrustSource(set);
        int now = source.GetAnchors(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero)).Count;
        int before = source.GetAnchors(new DateTimeOffset(2010, 1, 1, 0, 0, 0, TimeSpan.Zero)).Count;
        Assert.True(now > 0);
        Assert.True(before < now, $"{before} anchors in 2010, {now} now");
    }

    [Fact]
    public void ATamperedListIsRefusedAndTheOthersStillUsed()
    {
        var (set, _) = Build(tamper: "tl-lu.xml");
        TrustedListEntry lu = set.MemberLists.First(static e => e.Source!.Territory == "LU");
        Assert.False(lu.Used);
        Assert.Equal(TrustedListSignatureStatus.Invalid, lu.Signature.Status);
        Assert.Equal(4, set.MemberLists.Count(static e => e.Used));
    }

    [Fact]
    public void WithoutAVerifierNothingIsUsedUnlessTheCallerOptsOut()
    {
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        var files = Recorded.Members.ToDictionary(static m => m.Url, static m => (ReadOnlyMemory<byte>)Recorded.Read(m.File));
        var closed = TrustedListSet.Load(lotl, files, new TrustedListOptions { ListOfListsSigners = [], Territories = ["LU"] });
        Assert.False(closed.ListOfLists.Used);
        Assert.Empty(closed.UsedLists);
        var open = TrustedListSet.Load(lotl, files, new TrustedListOptions { ListOfListsSigners = [], Territories = ["LU"], RequireValidSignatures = false });
        Assert.NotEmpty(open.UsedLists);
    }

    [Fact]
    public void AListOfListsThatIsNotVerifiedDoesNotLetItsPointersVouchForMemberLists()
    {
        var (set, _) = Build(trustLotl: false);
        Assert.Empty(set.UsedLists);
    }

    [Fact]
    public async Task TheFetcherOnlyAsksForHttpLocationsListedInTheListOfLists()
    {
        var asked = new List<string>();
        byte[] lotl = Recorded.Read("eu-lotl.xml");
        var verifier = new TrustedListXmlSignatureVerifier(s_now);
        TrustedListSet set = await TrustedListSet.LoadAsync((u, _) =>
        {
            asked.Add(u.AbsoluteUri);
            return ValueTask.FromResult<byte[]?>(u.AbsoluteUri.EndsWith("eu-lotl.xml", StringComparison.Ordinal) ? lotl : null);
        }, new Uri("https://ec.europa.eu/tools/lotl/eu-lotl.xml"), new TrustedListOptions { ListOfListsSigners = LotlSigners(lotl), Verifier = verifier, Territories = ["LU"], MaxLists = 3 });
        Assert.All(asked, static a => Assert.StartsWith("http", a, StringComparison.Ordinal));
        Assert.Equal("https://ec.europa.eu/tools/lotl/eu-lotl.xml", asked[0]);
        Assert.Contains("https://trusted-list.lu/tsl.xml", asked);
        Assert.Throws<ArgumentException>(() => TrustedListSet.LoadAsync((_, _) => ValueTask.FromResult<byte[]?>(null), new Uri("ftp://example.test/x"), new TrustedListOptions { ListOfListsSigners = [] }).AsTask().GetAwaiter().GetResult());
        _ = set;
    }

    [Fact]
    public void HostileDocumentsAreRefusedWithTypedErrors()
    {
        byte[] dtd = """<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><TrustServiceStatusList>&b;</TrustServiceStatusList>"""u8.ToArray();
        Assert.Throws<TrustedListParseException>(() => TrustedListParser.Parse(dtd));
        Assert.Throws<TrustedListParseException>(() => TrustedListParser.Parse("<other/>"u8.ToArray()));
        Assert.False(TrustedListParser.TryParse("not xml"u8.ToArray(), out _));
        Assert.Throws<TrustedListParseException>(() => TrustedListParser.Parse(Recorded.Read("tl-mt.xml"), new TrustedListLimits { MaxBytes = 1000 }));
        Assert.Throws<TrustedListParseException>(() => TrustedListParser.Parse(Recorded.Read("tl-lu.xml"), new TrustedListLimits { MaxServices = 2 }));
    }

    [Theory]
    [InlineData(127, true)]
    [InlineData(128, false)]
    public void ElementsNestNoDeeperThanTheLimit(int levelsBelowTheRoot, bool accepted)
    {
        const string Head = "<TrustServiceStatusList><SchemeInformation><ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime></SchemeInformation>";
        string nested = string.Concat(Enumerable.Repeat("<a>", levelsBelowTheRoot)) + string.Concat(Enumerable.Repeat("</a>", levelsBelowTheRoot));
        byte[] closed = System.Text.Encoding.UTF8.GetBytes(Head + nested + "</TrustServiceStatusList>");

        Assert.Equal(accepted, TrustedListParser.TryParse(closed, out _));

        // A document that only opens elements is refused without being read to its end.
        byte[] open = System.Text.Encoding.UTF8.GetBytes(Head + string.Concat(Enumerable.Repeat("<a>", 100_000)));
        Assert.Throws<TrustedListParseException>(() => TrustedListParser.Parse(open));
    }

    [Fact]
    public void MutatedListsNeverThrowAnythingButTheTypedError()
    {
        // A smoke test in the spirit of a fuzz target: seeded byte flips and truncations of a real list.
        byte[] original = Recorded.Read("tl-is.xml");
        var rnd = new Random(7);
        for (int i = 0; i < 300; i++)
        {
            byte[] m = [.. original];
            int flips = 1 + rnd.Next(4);
            for (int f = 0; f < flips; f++)
            {
                m[rnd.Next(m.Length)] = (byte)rnd.Next(256);
            }

            if (i % 5 == 0)
            {
                m = m[..rnd.Next(m.Length)];
            }

            _ = TrustedListParser.TryParse(m, out _);
        }
    }
}
