using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>UMAC with a nonce and a tag that share memory.</summary>
public class UmacOverlapTests
{
    // The tag is written before the nonce is read for the pad, so a shared buffer yields a tag that no peer accepts, silently.
    [Fact]
    public void TheTagDoesNotDependOnWhereTheNonceIsHeld()
    {
        using var umac = new Umac("abcdefghijklmnop"u8, 8);
        byte[] expected = new byte[8];
        umac.AppendData("message"u8);
        umac.GetTagAndReset("bcdefghi"u8, expected);

        byte[] shared = "bcdefghi"u8.ToArray();
        umac.AppendData("message"u8);
        umac.GetTagAndReset(shared, shared);
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(shared));
    }
}
