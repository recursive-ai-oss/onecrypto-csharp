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

    // An empty array is an empty file; the default span is no content supplied.
    [Fact]
    public void AnEmptyFileIsContentOfItsOwn()
    {
        byte[] kek = RandomNumberGenerator.GetBytes(32);
        using var key = CmsDecryptionKey.FromKeyEncryptionKey(kek, [1]);
        CmsRecipient recipient = CmsRecipient.KeyEncryptionKey(kek, new byte[] { 1 });
        foreach (bool detached in new[] { false, true })
        {
            Assert.False(DigestedData.Create(s_content, detached: detached).Verify(Array.Empty<byte>()).IsValid);
            Assert.False(AuthenticatedData.Create(s_content, [recipient], new AuthenticatedDataOptions { Detached = detached }).Verify(key, Array.Empty<byte>()).IsValid);
            Assert.True(DigestedData.Create([], detached: detached).Verify(Array.Empty<byte>()).IsValid);
            Assert.True(AuthenticatedData.Create([], [recipient], new AuthenticatedDataOptions { Detached = detached }).Verify(key, Array.Empty<byte>()).IsValid);
        }

        Assert.True(DigestedData.Create(s_content).Verify(default).IsValid);
    }
}
