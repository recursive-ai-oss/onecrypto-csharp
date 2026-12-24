using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>Ed448 signatures use SHAKE256 with a 512-bit output as their message digest (RFC 8419 §3.1).</summary>
public class CadesShake256Tests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnEd448SignatureVerifies(bool detached)
    {
        AdesKit kit = AdesKit.Shared;
        byte[] content = "content"u8.ToArray();
        SignedData cms = CadesSigner.Sign(content, CadesRoundTripTests.Spec(KeyKind.Ed448), CadesRoundTripTests.Options(CadesLevel.Basic, detached));
        CadesVerifyOptions options = kit.Verify(kit.Now, CadesRoundTripTests.Revocation(), detached ? content : null);
        CadesSignerReport signer = Assert.Single(CadesVerifier.Verify(cms, options).Signers);
        Assert.True(signer.Validation.Indication == ValidationIndication.TotalPassed, signer.Validation.Indication + " " + signer.Validation.SubIndication);
    }

    // The same digest serves a time-stamp imprint that names SHAKE256.
    [Fact]
    public void TheDigestIs64Octets() => Assert.Equal(64, AdesDigest.Hash(DigestNames.Shake256, "abc"u8).Length);

    [Fact]
    public void AShake256TimeStampImprintIsReported()
    {
        AdesKit kit = AdesKit.Shared;
        byte[] cms = CadesSigner.Sign("content"u8.ToArray(), CadesRoundTripTests.Spec(KeyKind.P256), CadesRoundTripTests.Options(CadesLevel.Timestamped, false)).Encoded.ToArray();
        // SHAKE256 in place of SHA-256 as the imprint's algorithm: the OID that a 32-octet OCTET STRING follows.
        byte[] sha256 = Convert.FromHexString("0609608648016503040201");
        int patched = 0;
        for (int i = 0; i + sha256.Length + 4 < cms.Length; i++)
        {
            int next = i + sha256.Length;
            if (cms.AsSpan(i, sha256.Length).SequenceEqual(sha256) && cms.AsSpan(next + (cms[next] == 5 ? 2 : 0)).StartsWith((ReadOnlySpan<byte>)[4, 32]))
            {
                cms[next - 1] = 12;
                patched++;
            }
        }

        Assert.Equal(1, patched);
        CadesSignerReport signer = Assert.Single(CadesVerifier.Verify(cms, kit.Verify(kit.Now, CadesRoundTripTests.Revocation())).Signers);
        CadesTimeStampReport stamp = Assert.Single(signer.TimeStamps);
        Assert.Contains(stamp.Checks, static c => c.Status == CmsCheckStatus.Unsupported);
    }
}
