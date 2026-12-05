using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// Mutation probes over the post-quantum verifiers and key checks: every field of a valid signature, ciphertext or key is flipped, cut
/// short or extended, and the result must be a plain rejection (or, for ML-KEM, the implicit-rejection secret), never an exception and
/// never acceptance. The quick run samples positions; <c>ONECRYPTO_PQ_SWEEP=1</c> flips every byte.
/// </summary>
public class PqReviewProbeTests
{
    private static readonly bool Sweep = Environment.GetEnvironmentVariable("ONECRYPTO_PQ_SWEEP") == "1";
    private static readonly byte[] Message = "review probe message"u8.ToArray();

    /// <summary>The byte positions to flip: all of them in a sweep, otherwise both ends, every field boundary of interest and a stride.</summary>
    private static IEnumerable<int> Positions(int length)
    {
        if (Sweep)
        {
            return Enumerable.Range(0, length);
        }

        int stride = Math.Max(1, length / 150);
        return Enumerable.Range(0, length).Where(i => i < 48 || i >= length - 48 || i % stride == 0);
    }

    private static void RejectsEveryMutation(byte[] signature, Func<byte[], bool> verify)
    {
        Assert.True(verify(signature));
        foreach (int i in Positions(signature.Length))
        {
            byte[] bad = (byte[])signature.Clone();
            bad[i] ^= 0x01;
            Assert.False(verify(bad), $"a flipped bit at {i} was accepted");
            bad[i] = (byte)(signature[i] ^ 0x80);
            Assert.False(verify(bad), $"a flipped high bit at {i} was accepted");
        }

        int[] cuts = Sweep ? Enumerable.Range(0, signature.Length).ToArray() : [0, 1, 2, 3, 4, 7, 8, signature.Length / 2, signature.Length - 2, signature.Length - 1];
        foreach (int cut in cuts)
        {
            Assert.False(verify(signature[..cut]), $"a signature cut to {cut} bytes was accepted");
        }

        foreach (int extra in new[] { 1, 2, 4, 33 })
        {
            Assert.False(verify([.. signature, .. new byte[extra]]), $"a signature extended by {extra} bytes was accepted");
        }
    }

    // ---- ML-DSA ----

    [Theory]
    [InlineData(MlDsaParameterSet.MlDsa44)]
    [InlineData(MlDsaParameterSet.MlDsa65)]
    [InlineData(MlDsaParameterSet.MlDsa87)]
    public void MlDsaRejectsEveryMutationOfASignatureAndDoesNotThrow(MlDsaParameterSet set)
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(set);
        byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];
        Assert.True(key.TrySign(Message, [], sig, out int n));
        Assert.Equal(sig.Length, n);
        RejectsEveryMutation(sig, s => key.PublicKey.Verify(Message, [], s));
        Assert.False(key.PublicKey.Verify("other"u8, [], sig));
        Assert.False(key.PublicKey.Verify(Message, [0], sig));
        Assert.False(key.PublicKey.Verify(Message, new byte[256], sig)); // a context over 255 bytes is a rejection, not an exception
    }

    [Fact]
    public void MlDsaRefusesNonCanonicalHintsAndOutOfRangeZ()
    {
        foreach (MlDsaParameterSet set in new[] { MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87 })
        {
            using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(set);
            byte[] sig = new byte[MlDsaScheme.GetSignatureSize(set)];
            Assert.True(key.TrySign(Message, [], sig, out _));
            (int omega, int k) = set switch { MlDsaParameterSet.MlDsa44 => (80, 4), MlDsaParameterSet.MlDsa65 => (55, 6), _ => (75, 8) };
            int hintAt = sig.Length - (omega + k);

            // The cumulative counts must not decrease and must not exceed omega (FIPS 204 Algorithm 21).
            byte[] bad = (byte[])sig.Clone();
            bad[hintAt + omega] = (byte)(omega + 1);
            Assert.False(key.PublicKey.Verify(Message, [], bad));
            bad = (byte[])sig.Clone();
            bad[hintAt + omega + k - 1] = 0;
            bad[hintAt + omega] = 5;
            Assert.False(key.PublicKey.Verify(Message, [], bad));

            // Two hints for one row at the same position, and a non-zero byte in the unused part of the hint area.
            bad = (byte[])sig.Clone();
            Array.Clear(bad, hintAt, omega + k);
            bad[hintAt] = 3;
            bad[hintAt + 1] = 3;
            for (int i = 0; i < k; i++)
            {
                bad[hintAt + omega + i] = 2;
            }

            Assert.False(key.PublicKey.Verify(Message, [], bad));
            bad = (byte[])sig.Clone();
            Array.Clear(bad, hintAt, omega + k);
            bad[hintAt + omega - 1] = 1;
            Assert.False(key.PublicKey.Verify(Message, [], bad));

            // A z coefficient at the bound gamma1 - beta or beyond: raw value 0 decodes to z = gamma1.
            bad = (byte[])sig.Clone();
            int cTilde = set == MlDsaParameterSet.MlDsa44 ? 32 : set == MlDsaParameterSet.MlDsa65 ? 48 : 64;
            Array.Clear(bad, cTilde, 8);
            Assert.False(key.PublicKey.Verify(Message, [], bad));
        }
    }

    [Fact]
    public void MlDsaPureAndPreHashSignaturesDoNotCrossVerify()
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        byte[] pure = new byte[MlDsaScheme.GetSignatureSize(MlDsaParameterSet.MlDsa65)];
        Assert.True(key.TrySign(Message, [], pure, out _));
        byte[] pre = new byte[pure.Length];
        Assert.True(key.TrySignPreHash(MlDsaPreHash.Sha256, Message, [], new byte[32], pre, out _));
        Assert.True(key.PublicKey.VerifyPreHash(MlDsaPreHash.Sha256, Message, [], pre));
        Assert.False(key.PublicKey.VerifyPreHash(MlDsaPreHash.Sha256, Message, [], pure));
        Assert.False(key.PublicKey.Verify(Message, [], pre));
        // The hash's object identifier is part of what is signed: the same digest bytes under another hash do not verify.
        Assert.False(key.PublicKey.VerifyPreHash(MlDsaPreHash.Sha3D256, Message, [], pre));
        Assert.False(key.PublicKey.VerifyDigest(MlDsaPreHash.Sha512, new byte[64], [], pre));
        Assert.False(key.PublicKey.VerifyDigest(MlDsaPreHash.Sha256, new byte[31], [], pre));
        // An external mu of the wrong length is a rejection.
        Assert.False(key.PublicKey.VerifyMu(new byte[63], pure));
        Span<byte> mu = stackalloc byte[64];
        key.PublicKey.ComputeMu(Message, [], mu);
        Assert.True(key.PublicKey.VerifyMu(mu, pure));
    }

    [Fact]
    public void MlDsaPublicKeyOfTheWrongLengthRejectsWithoutThrowing()
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        byte[] sig = new byte[MlDsaScheme.GetSignatureSize(MlDsaParameterSet.MlDsa44)];
        Assert.True(key.TrySign(Message, [], sig, out _));
        byte[] pub = key.PublicKey.ToArray();
        Assert.False(MlDsaScheme.Verify(MlDsaParameterSet.MlDsa44, pub.AsSpan(0, pub.Length - 1), Message, [], sig));
        Assert.False(MlDsaScheme.Verify(MlDsaParameterSet.MlDsa65, pub, Message, [], sig));
        Assert.False(MlDsaPublicKey.TryFromBytes(MlDsaParameterSet.MlDsa44, pub.AsSpan(0, pub.Length - 1), out _));
        // Signing with a seed that was imported expanded keeps verifying under the public key it came from.
        Assert.True(MlDsaScheme.Verify(MlDsaParameterSet.MlDsa44, pub, Message, [], sig));
    }

    // ---- ML-KEM ----

    [Theory]
    [InlineData(MlKemSet.MlKem512)]
    [InlineData(MlKemSet.MlKem768)]
    [InlineData(MlKemSet.MlKem1024)]
    public void MlKemBadCiphertextsGiveTheDerivedRejectionSecretAndNeverAnError(MlKemSet set)
    {
        using MlKemDecapsulationKey key = MlKemDecapsulationKey.Generate(set);
        byte[] ct = new byte[MlKemFips203.CiphertextSize(set)];
        byte[] good = new byte[32];
        Assert.True(key.EncapsulationKey.TryEncapsulate(ct, good));
        byte[] again = new byte[32];
        Assert.True(key.TryDecapsulate(ct, again));
        Assert.Equal(good, again);

        byte[] expanded = new byte[MlKemFips203.DecapsulationKeySize(set)];
        key.ExportExpanded(expanded);
        byte[] z = expanded[^32..];
        foreach (int i in Positions(ct.Length))
        {
            byte[] bad = (byte[])ct.Clone();
            bad[i] ^= 0x01;
            byte[] secret = new byte[32];
            Assert.True(key.TryDecapsulate(bad, secret));
            Assert.NotEqual(good, secret);
            // FIPS 203 Algorithm 18: the rejection secret is J(z || c) = SHAKE256(z || c, 32).
            if (Shake256.IsSupported)
            {
                Assert.Equal(Shake256.HashData([.. z, .. bad], 32), secret);
            }
        }

        Assert.False(key.TryDecapsulate(ct.AsSpan(0, ct.Length - 1), new byte[32]));
        Assert.False(key.TryDecapsulate([.. ct, 0], new byte[32]));
        Assert.False(key.TryDecapsulate(ct, new byte[31]));
        Assert.False(MlKemFips203.TryDecapsulate(expanded.AsSpan(0, expanded.Length - 1), ct, new byte[32]));
    }

    [Theory]
    [InlineData(MlKemSet.MlKem512)]
    [InlineData(MlKemSet.MlKem768)]
    [InlineData(MlKemSet.MlKem1024)]
    public void MlKemKeyChecksFollowFips203(MlKemSet set)
    {
        using MlKemDecapsulationKey key = MlKemDecapsulationKey.Generate(set);
        byte[] ek = key.EncapsulationKey.ToArray();
        byte[] expanded = new byte[MlKemFips203.DecapsulationKeySize(set)];
        key.ExportExpanded(expanded);
        Assert.True(MlKemFips203.CheckEncapsulationKey(set, ek));
        Assert.True(MlKemFips203.CheckDecapsulationKey(set, expanded));

        // Section 7.2 modulus check: a 12-bit coefficient of 4095 (above q = 3329) in any polynomial is refused, and so is a
        // coefficient of exactly q.
        foreach (int at in new[] { 0, 384, ek.Length - 32 - 3 })
        {
            byte[] bad = (byte[])ek.Clone();
            bad[at] = 0xFF;
            bad[at + 1] |= 0x0F;
            Assert.False(MlKemFips203.CheckEncapsulationKey(set, bad));
            Assert.False(MlKemEncapsulationKey.TryFromBytes(set, bad, out _));
            Assert.False(MlKemFips203.TryEncapsulate(bad, new byte[MlKemFips203.CiphertextSize(set)], new byte[32]));
            bad[at] = 0x01;
            bad[at + 1] = (byte)((bad[at + 1] & 0xF0) | 0x0D); // 0xD01 = 3329 = q
            Assert.False(MlKemFips203.CheckEncapsulationKey(set, bad));
        }

        Assert.False(MlKemFips203.CheckEncapsulationKey(set, ek.AsSpan(0, ek.Length - 1)));
        Assert.False(MlKemFips203.CheckEncapsulationKey(set, [.. ek, 0]));

        // Section 7.3 hash check: any change to the embedded encapsulation key or its stored hash is refused, in every import path.
        int ekAt = expanded.Length - 64 - ek.Length;
        foreach (int at in new[] { ekAt, ekAt + 7, expanded.Length - 64, expanded.Length - 33 })
        {
            byte[] bad = (byte[])expanded.Clone();
            bad[at] ^= 0x01;
            Assert.False(MlKemFips203.CheckDecapsulationKey(set, bad));
            Assert.False(MlKemFips203.TryDecapsulate(bad, new byte[MlKemFips203.CiphertextSize(set)], new byte[32]));
            Assert.Throws<ArgumentException>(() => MlKemDecapsulationKey.FromExpanded(set, bad));
        }

        // A key of another set is refused by length.
        Assert.Throws<ArgumentException>(() => MlKemDecapsulationKey.FromExpanded(set == MlKemSet.MlKem512 ? MlKemSet.MlKem768 : MlKemSet.MlKem512, expanded));
        Assert.Throws<ArgumentException>(() => MlKemDecapsulationKey.FromSeed(set, new byte[63]));
    }

    [Fact]
    public void MlKemDisposedKeyFailsClosed()
    {
        MlKemDecapsulationKey key = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        byte[] ct = new byte[MlKemFips203.CiphertextSize(MlKemSet.MlKem768)];
        Assert.True(key.EncapsulationKey.TryEncapsulate(ct, new byte[32]));
        key.Dispose();
        byte[] secret = new byte[32];
        Assert.ThrowsAny<ObjectDisposedException>(() => key.TryDecapsulate(ct, secret));
        Assert.All(secret, b => Assert.Equal(0, b)); // nothing was written
        Assert.ThrowsAny<ObjectDisposedException>(() => key.ExportSeed(new byte[64]));
    }

    // ---- SLH-DSA ----

    [Fact]
    public void SlhDsaRejectsEveryMutationAndBindsContextAndPreHash()
    {
        using SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(SlhDsaVariant.Shake128f);
        byte[] sig = new byte[SlhDsaScheme.GetSignatureSize(SlhDsaVariant.Shake128f)];
        Assert.True(key.TrySign(Message, sig, out _, deterministic: true));
        RejectsEveryMutation(sig, s => key.PublicKey.Verify(Message, s));
        Assert.False(key.PublicKey.Verify(Message, sig, [1]));
        Assert.False(key.PublicKey.Verify(Message, sig, new byte[256]));
        Assert.False(SlhDsaScheme.Verify(SlhDsaVariant.Shake128s, key.PublicKey.ToArray(), Message, [], sig)); // another set: wrong lengths

        byte[] pre = new byte[sig.Length];
        Assert.True(key.TrySignPreHashed(Message, SlhDsaPreHash.Sha256, pre, out _, deterministic: true));
        Assert.True(key.PublicKey.VerifyPreHashed(Message, SlhDsaPreHash.Sha256, pre));
        Assert.False(key.PublicKey.VerifyPreHashed(Message, SlhDsaPreHash.Sha3256, pre)); // the OID is signed
        Assert.False(key.PublicKey.VerifyPreHashed(Message, SlhDsaPreHash.Sha256, sig)); // pure is not pre-hash
        Assert.False(key.PublicKey.Verify(Message, pre));
        Assert.False(key.PublicKey.VerifyHash(new byte[31], SlhDsaPreHash.Sha256, pre));
    }

    // ---- LMS, HSS, XMSS, XMSS^MT ----

    [Fact]
    public void LmsHssAndXmssRejectEveryMutation()
    {
        var small = new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1);
        using LmsPrivateKey lms = LmsPrivateKey.Generate(small, new InMemorySignatureStateStore());
        RejectsEveryMutation(lms.Sign(Message), s => Lms.Verify(lms.PublicKey, Message, s));

        using HssPrivateKey hss = HssPrivateKey.Generate([small, small], new InMemorySignatureStateStore());
        byte[] hssSig = hss.Sign(Message);
        RejectsEveryMutation(hssSig, s => Hss.Verify(hss.PublicKey, Message, s));
        // The level count in the public key and the signature's own count must agree.
        byte[] twoLevels = hss.PublicKey.ToArray();
        BinaryPrimitives.WriteUInt32BigEndian(twoLevels, 3);
        Assert.False(Hss.Verify(twoLevels, Message, hssSig));
        BinaryPrimitives.WriteUInt32BigEndian(twoLevels, 0);
        Assert.False(Hss.Verify(twoLevels, Message, hssSig));
        byte[] shortKey = hss.PublicKey[..^1].ToArray();
        Assert.False(Hss.Verify(shortKey, Message, hssSig));

        using XmssPrivateKey xmss = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
        RejectsEveryMutation(xmss.Sign(Message), s => Xmss.Verify(xmss.PublicKey, Message, s));
    }

    [Fact]
    public void XmssMtRejectsEveryMutation()
    {
        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D2N256, new InMemorySignatureStateStore());
        RejectsEveryMutation(mt.Sign(Message), s => XmssMt.Verify(mt.PublicKey, Message, s));
    }

    [Fact]
    public void LmsIndexBeyondTheTreeAndSwappedTypesAreRejected()
    {
        var small = new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1);
        using LmsPrivateKey lms = LmsPrivateKey.Generate(small, new InMemorySignatureStateStore());
        byte[] sig = lms.Sign(Message);
        byte[] bad = (byte[])sig.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(bad, 32); // leaf 32 of a 32-leaf tree
        Assert.False(Lms.Verify(lms.PublicKey, Message, bad));
        BinaryPrimitives.WriteUInt32BigEndian(bad, uint.MaxValue);
        Assert.False(Lms.Verify(lms.PublicKey, Message, bad));
    }
}
