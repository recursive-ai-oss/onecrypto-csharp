using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Tests.Cms;

/// <summary>Content a caller supplies beside content the message carries has to be the same (RFC 5652 §7, §9).</summary>
public class SuppliedContentTests
{
    private static readonly byte[] s_content = "the caller's content"u8.ToArray();

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DigestedDataChecksWhatIsSupplied(bool detached)
    {
        DigestedData message = DigestedData.Create(s_content, detached: detached);
        Assert.True(message.Verify(s_content).IsValid);
        Assert.False(message.Verify("something else"u8).IsValid);
        Assert.Equal(!detached, message.Verify().IsValid);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AuthenticatedDataChecksWhatIsSupplied(bool detached)
    {
        byte[] kek = RandomNumberGenerator.GetBytes(32);
        AuthenticatedData message = AuthenticatedData.Create(s_content, [CmsRecipient.KeyEncryptionKey(kek, new byte[] { 1 })], new AuthenticatedDataOptions { Detached = detached });
        using var key = CmsDecryptionKey.FromKeyEncryptionKey(kek, [1]);
        Assert.True(message.Verify(key, s_content).IsValid);
        Assert.False(message.Verify(key, "something else"u8).IsValid);
        Assert.Equal(!detached, message.Verify(key).IsValid);
    }
}
