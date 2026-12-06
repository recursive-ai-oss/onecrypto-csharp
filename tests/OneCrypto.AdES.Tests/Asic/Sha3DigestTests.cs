using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Asic;

namespace RecursiveAI.OneCrypto.AdES.Tests.Asic;

// SHA-3 references in manifests, signatures and imprints must compute on platforms whose hash API has no SHA-3 (macOS), so they go
// through the library's own digest function; the FIPS 202 example digests of "abc" pin it everywhere.
public class Sha3DigestTests
{
    [Theory]
    [InlineData("http://www.w3.org/2007/05/xmldsig-more#sha3-256", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")]
    [InlineData("http://www.w3.org/2007/05/xmldsig-more#sha3-384", "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25")]
    [InlineData("http://www.w3.org/2007/05/xmldsig-more#sha3-512", "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")]
    public void AManifestDigestUnderSha3IsComputedOnEveryPlatform(string uri, string expected)
    {
        Assert.True(AsicZip.TryDigest(uri, "abc"u8, out byte[] digest));
        Assert.Equal(expected, Convert.ToHexStringLower(digest));
    }

    [Fact]
    public void TheAdesDigestMatchesTheSha2Platform()
    {
        Assert.Equal(SHA256.HashData("abc"u8), AdesDigest.Hash(HashAlgorithmName.SHA256, "abc"u8));
    }
}
