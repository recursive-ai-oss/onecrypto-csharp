using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;

namespace OneCrypto.Tests.Cms;

/// <summary>What the CMS builders refuse to write, and what they must be able to.</summary>
public class WritingRulesTests
{
    private static readonly byte[] Content = "content of the message"u8.ToArray();

    private static SignerKit Key => CmsKeys.Get(SigKind.P256);

    [Fact]
    public void TheSigningKeyIsTheCertificatesKey()
    {
        var other = new CmsSignerSpec { Certificate = Key.Certificate, Signer = CmsKeys.Get(SigKind.P384).Signer };
        Assert.Throws<ArgumentException>(() => SignedData.Create(Content, [other]));
    }

    // RFC 8419 §3.1.
    [Theory]
    [InlineData(SigKind.Ed25519)]
    [InlineData(SigKind.Ed448)]
    public void EdDsaSignsOnlyWithTheDigestOfItsCurve(SigKind kind)
    {
        CmsSignerSpec spec = CmsKeys.Get(kind).Spec(b => b.DigestAlgorithm = KnownOids.Sha256);
        Assert.Throws<ArgumentException>(() => SignedData.Create(Content, [spec]));
    }

    [Fact]
    public void EmptyContentCompressesToAStreamThatCanBeRead()
    {
        byte[] message = CompressedData.Create([]).Encoded.ToArray();
        Assert.Empty(CompressedData.Parse(message).Decompress());
        var output = new MemoryStream();
        CompressedData.DecompressStream(new MemoryStream(message), output);
        Assert.Equal(0, output.Length);
    }
}
