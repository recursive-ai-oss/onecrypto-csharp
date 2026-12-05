using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>Detached CAdES over a Stream: the same results as over memory, with the content hashed on the way (EN 319 122-1 §5.5.3 step 2, RFC 5652 §5.4).</summary>
public class CadesStreamingTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] Content = RandomNumberGenerator.GetBytes(300_000);

    private static CadesVerifyOptions Verify(RevocationData? revocation = null) => Kit.Verify(Kit.Now.AddDays(1), revocation ?? CadesRoundTripTests.Revocation());

    [Theory]
    [InlineData(KeyKind.Rsa2048, CadesLevel.Basic)]
    [InlineData(KeyKind.P256, CadesLevel.Timestamped)]
    [InlineData(KeyKind.Ed25519, CadesLevel.LongTermArchive)]
    [InlineData(KeyKind.Rsa2048, CadesLevel.LongTermArchive)]
    public async Task AStreamedDetachedSignatureVerifiesStreamedAndInMemory(KeyKind kind, CadesLevel level)
    {
        CadesSignOptions options = CadesRoundTripTests.Options(level);
        SignedData cms = await CadesSigner.SignDetachedAsync(new MemoryStream(Content), CadesRoundTripTests.Spec(kind), options);
        Assert.False(cms.HasEncapsulatedContent);
        Assert.Equal(level, CadesReader.LevelOf(cms, cms.Signers[0]));

        CadesReport streamed = await CadesVerifier.VerifyDetachedAsync(cms, new MemoryStream(Content), Verify());
        CadesReport memory = CadesVerifier.Verify(cms, new CadesVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation(), DetachedContent = Content });
        Assert.Equal(CadesVerdict.Valid, memory.Verdict);
        Assert.True(streamed.Verdict == CadesVerdict.Valid, Describe.Why(streamed));
        Assert.Equal(memory.Signers[0].Level, streamed.Signers[0].Level);
    }

    [Fact]
    public async Task TheStreamedSignatureIsByteForByteWhatTheInMemoryPathSigns()
    {
        // Same content digest, same signed attributes: the message digest attribute is the same either way.
        CadesSignOptions options = CadesRoundTripTests.Options(CadesLevel.Basic, detached: true);
        SignedData a = await CadesSigner.SignDetachedAsync(new MemoryStream(Content), CadesRoundTripTests.Spec(KeyKind.P256), options);
        SignedData b = await CadesSigner.SignAsync(Content, CadesRoundTripTests.Spec(KeyKind.P256), options);
        Assert.True(a.Signers[0].FindSigned(RecursiveAI.OneCrypto.Wire.Cms.CmsOids.MessageDigest)!.Values[0].Span.SequenceEqual(b.Signers[0].FindSigned(RecursiveAI.OneCrypto.Wire.Cms.CmsOids.MessageDigest)!.Values[0].Span));
    }

    [Fact]
    public async Task ATimestampHashOtherThanTheSigningDigestStillGivesAVerifiableArchiveTimestamp()
    {
        // SHA-512 time-stamp imprints over an ECDSA/SHA-256 signature: the archive imprint needs a second hash of the content, taken in the same pass.
        CadesSignOptions o = CadesRoundTripTests.Options(CadesLevel.LongTermArchive);
        var options = new CadesSignOptions
        {
            Level = o.Level, SigningTime = o.SigningTime, Certificates = o.Certificates, Timestamp = o.Timestamp, ValidationData = o.ValidationData, TimestampHash = HashAlgorithmName.SHA512,
        };
        SignedData cms = await CadesSigner.SignDetachedAsync(new MemoryStream(Content), CadesRoundTripTests.Spec(KeyKind.P256), options);
        CadesReport r = await CadesVerifier.VerifyDetachedAsync(cms, new MemoryStream(Content), Verify());
        Assert.True(r.Verdict == CadesVerdict.Valid, Describe.Why(r));
        Assert.Equal(CadesLevel.LongTermArchive, r.Signers[0].Level);
    }

    [Fact]
    public async Task AChangedStreamIsInvalidAndAnAbsentOneIsNeverValid()
    {
        SignedData cms = await CadesSigner.SignDetachedAsync(new MemoryStream(Content), CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Timestamped));
        byte[] changed = [.. Content];
        changed[^1] ^= 1;
        Assert.Equal(CadesVerdict.Invalid, (await CadesVerifier.VerifyDetachedAsync(cms, new MemoryStream(changed), Verify())).Verdict);
        Assert.Equal(CadesVerdict.Invalid, (await CadesVerifier.VerifyDetachedAsync(cms, new MemoryStream(Content[..^1]), Verify())).Verdict);
        Assert.NotEqual(CadesVerdict.Valid, (await CadesVerifier.VerifyDetachedAsync(cms, new MemoryStream([]), Verify())).Verdict);
        // Not SignedData: no signers, and the stream is left alone.
        var untouched = new MemoryStream(Content);
        Assert.Empty((await CadesVerifier.VerifyDetachedAsync(new byte[] { 1, 2, 3 }, untouched, Verify())).Signers);
        Assert.Equal(0, untouched.Position);
    }

    [Fact]
    public async Task AnExistingDetachedSignatureIsRaisedToTheArchiveLevelFromAStream()
    {
        SignedData cms = await CadesSigner.SignDetachedAsync(new MemoryStream(Content), CadesRoundTripTests.Spec(KeyKind.Rsa2048), CadesRoundTripTests.Options(CadesLevel.Basic));
        SignedData lta = await CadesAugmenter.AugmentDetachedAsync(cms, new MemoryStream(Content), new CadesAugmentOptions
        {
            Timestamp = Kit.Tsa(Kit.Now), TimestampHash = HashAlgorithmName.SHA512, ValidationData = Kit.Validation(Kit.Now, CadesRoundTripTests.Revocation()),
        });
        CadesReport r = await CadesVerifier.VerifyDetachedAsync(lta, new MemoryStream(Content), Verify());
        Assert.True(r.Verdict == CadesVerdict.Valid, Describe.Why(r));
        Assert.Equal(CadesLevel.LongTermArchive, r.Signers[0].Level);
    }

    [Fact]
    public async Task ACancelledReadStopsTheSigner()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await CadesSigner.SignDetachedAsync(new MemoryStream(Content), CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Basic), cts.Token));
    }
}
