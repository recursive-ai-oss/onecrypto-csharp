using System.Security.Cryptography;
using RecursiveAI.OneCrypto;

namespace OneCrypto.Tests.Cms;

// The SHA-3 used where the platform has none, fed in pieces (FIPS 202 §6.1).
public class CmsDigestSpongeTests
{
    [Theory]
    [InlineData(KnownOids.Sha3256, "A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A", "3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532")]
    [InlineData(KnownOids.Sha3384, "0C63A75B845E4F7D01107D852E4C2485C51A50AAAA94FC61995E71BBEE983A2AC3713831264ADB47FB6BD1E058D5F004", "EC01498288516FC926459F58E2C6AD8DF9B473CB0FC08C2596DA7CF0E49BE4B298D88CEA927AC7F539F1EDF228376D25")]
    [InlineData(KnownOids.Sha3512, "A69F73CCA23A9AC5C8B567DC185A756E97C982164FE25859E0D1DCC1475C80A615B2123AF1F5F94C11E3E9402C3AC558F500199D95B6D3E301758586281DCD26", "B751850B1A57168A5693CD924B6B096E08F621827444F70D884F5D0240D2712E10E116E9192AF3C91A7EC57647E3934057340B4CF408D5A56592F8274EEC53F0")]
    public void TheSpongeGivesThePublishedDigests(string oid, string empty, string abc)
    {
        using CmsDigest digest = CmsDigest.Sponge(oid)!;
        Assert.Equal(empty, Convert.ToHexString(digest.Finish()));
        digest.Append("a"u8);
        digest.Append("bc"u8);
        Assert.Equal(abc, Convert.ToHexString(digest.Finish()));
    }

    [Fact]
    public void OtherAlgorithmsHaveNoSponge() => Assert.Null(CmsDigest.Sponge(KnownOids.Sha256));
}
