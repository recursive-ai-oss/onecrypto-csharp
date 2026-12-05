using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;
using OneCrypto.Tests.Support;

namespace OneCrypto.Tests.Keys;

/// <summary>
/// FIPS mode for the operations on keys the library holds: key generation, signing and decapsulation go to the platform or are refused with
/// <see cref="AlgorithmNotSupportedException"/>, never run on the library's own code. A library-held key that is disposed after the hand-over
/// proves the platform copy does the work.
/// </summary>
public class FipsOperationTests
{
    private static readonly CryptoPolicy Fips = CryptoPolicy.Standard with { FipsMode = true };
    private static readonly byte[] Data = "fips operations"u8.ToArray();

    private static void NamesFips(AlgorithmNotSupportedException e, string algorithm)
    {
        Assert.Equal(algorithm, e.Algorithm);
        Assert.False(string.IsNullOrEmpty(e.Platform));
        Assert.Contains("FIPS mode", e.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void MlDsaKeyGenerationAndSigningRunOnThePlatformOrAreRefused()
    {
        if (!PlatformPostQuantum.MlDsaSupported)
        {
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.GenerateMlDsa(MlDsaParameterSet.MlDsa65, Fips)), "ML-DSA");
            MlDsaPrivateKey ours = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromMlDsaPrivateKey(ours, Fips)), "ML-DSA");
            ours.Dispose();
            return;
        }

        using ISigningKey generated = PrivateKey.GenerateMlDsa(MlDsaParameterSet.MlDsa65, Fips);
        Assert.False(generated is IMuSigningKey, "a platform key has no external-mu route");
        Assert.True(generated.DefaultSpec.Verify(generated.PublicKey, Data, generated.Sign(Data, generated.DefaultSpec)).IsValid);

        // A seeded key and an expanded-only key both hand over; the library's copy is disposed and the interface key still signs.
        foreach (bool seeded in new[] { true, false })
        {
            MlDsaPrivateKey ours = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
            if (!seeded)
            {
                byte[] expanded = new byte[MlDsaScheme.GetSecretKeySize(MlDsaParameterSet.MlDsa44)];
                ours.ExportExpanded(expanded);
                ours.Dispose();
                ours = MlDsaPrivateKey.FromExpanded(MlDsaParameterSet.MlDsa44, expanded);
            }

            byte[] pub = ours.PublicKey.ToArray();
            using ISigningKey fips = PrivateKey.FromMlDsaPrivateKey(ours, Fips, ownsKey: true);
            Assert.Throws<ObjectDisposedException>(() => ours.TrySign(Data, [], new byte[MlDsaScheme.GetSignatureSize(MlDsaParameterSet.MlDsa44)], out _));
            byte[] sig = fips.Sign(Data, fips.DefaultSpec);
            Assert.True(MlDsaPublicKey.FromBytes(MlDsaParameterSet.MlDsa44, pub).Verify(Data, [], sig));
        }

        // Without the switch the same call is the library's own route.
        using MlDsaPrivateKey own = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        Assert.IsAssignableFrom<IMuSigningKey>(PrivateKey.FromMlDsaPrivateKey(own, CryptoPolicy.Standard));
    }

    [Fact]
    public void SlhDsaKeyGenerationAndSigningRunOnThePlatformOrAreRefused()
    {
        if (!PlatformPostQuantum.SlhDsaSupported)
        {
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.GenerateSlhDsa(SlhDsaVariant.Shake128f, Fips)), "SLH-DSA");
            using SlhDsaPrivateKey ours = SlhDsaPrivateKey.Generate(SlhDsaVariant.Shake128f);
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromSlhDsa(ours, Fips)), "SLH-DSA");
            return;
        }

        using ISigningKey generated = PrivateKey.GenerateSlhDsa(SlhDsaVariant.Shake128f, Fips);
        Assert.True(generated.DefaultSpec.Verify(generated.PublicKey, Data, generated.Sign(Data, generated.DefaultSpec)).IsValid);

        SlhDsaPrivateKey key = SlhDsaPrivateKey.Generate(SlhDsaVariant.Sha2128f);
        byte[] pub = key.PublicKey.ToArray();
        using ISigningKey fips = PrivateKey.FromSlhDsa(key, Fips, ownsKey: true);
        Assert.Throws<ObjectDisposedException>(() => key.TrySign(Data, new byte[SlhDsaScheme.GetSignatureSize(SlhDsaVariant.Sha2128f)], out _));
        byte[] sig = fips.Sign(Data, fips.DefaultSpec);
        Assert.True(SlhDsaPublicKey.FromBytes(SlhDsaVariant.Sha2128f, pub).Verify(Data, sig));
    }

    [Fact]
    public void MlKemKeyGenerationAndDecapsulationRunOnThePlatformOrAreRefused()
    {
        if (!PlatformPostQuantum.MlKemSupported)
        {
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.GenerateMlKem(MlKemSet.MlKem768, Fips)), "ML-KEM");
            using MlKemDecapsulationKey ours = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromMlKemDecapsulationKey(ours, Fips)), "ML-KEM");
            return;
        }

        using IDecryptionKey generated = PrivateKey.GenerateMlKem(MlKemSet.MlKem768, Fips);
        Assert.NotNull(generated.PublicKey);

        foreach (bool seeded in new[] { true, false })
        {
            MlKemDecapsulationKey ours = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
            if (!seeded)
            {
                byte[] expanded = new byte[MlKemFips203.DecapsulationKeySize(MlKemSet.MlKem768)];
                ours.ExportExpanded(expanded);
                ours.Dispose();
                ours = MlKemDecapsulationKey.FromExpanded(MlKemSet.MlKem768, expanded);
            }

            byte[] ct = new byte[MlKemFips203.CiphertextSize(MlKemSet.MlKem768)];
            byte[] secret = new byte[32];
            Assert.True(ours.EncapsulationKey.TryEncapsulate(ct, secret));
            using IDecryptionKey fips = PrivateKey.FromMlKemDecapsulationKey(ours, Fips, ownsKey: true);
            Assert.Throws<ObjectDisposedException>(() => ours.TryDecapsulate(ct, new byte[32]));
            Assert.Equal(secret, fips.Decrypt(ct, DecryptionSpec.MlKem()));
        }
    }

    [Fact]
    public void CompositesAndHashBasedKeysAreRefusedInFipsMode()
    {
        using CompositeMlDsaPrivateKey cd = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa44Ed25519);
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromCompositeMlDsa(cd, Fips)), "composite ML-DSA");
        using CompositeMlKemPrivateKey ck = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromCompositeMlKem(ck, Fips)), "composite ML-KEM");
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => CmsDecryptionKey.FromCompositeMlKem(ck, Fips)), "composite ML-KEM");

        var small = new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1);
        using HssPrivateKey hss = HssPrivateKey.Generate([small], new InMemorySignatureStateStore());
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromHss(hss, Fips)), "LMS/HSS");
        using XmssPrivateKey xmss = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromXmss(xmss, Fips)), "XMSS");
        using XmssMtPrivateKey mt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D2N256, new InMemorySignatureStateStore());
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => PrivateKey.FromXmssMt(mt, Fips)), "XMSS^MT");

        // Without the switch every one of them is available.
        using ISigningKey a = PrivateKey.FromCompositeMlDsa(cd, CryptoPolicy.Standard);
        using ISigningKey b = PrivateKey.FromHss(hss, CryptoPolicy.Standard);
        Assert.NotNull(a.PublicKey);
        Assert.NotNull(b.PublicKey);
    }

    [Fact]
    public void ThePolicysKeyGenerationFollowsTheSameRule()
    {
        // The default suites are composites: refused in FIPS mode rather than generated on the library's code.
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => Fips.GenerateSigningKey()), "composite ML-DSA");
        NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => Fips.GenerateDecryptionKey()), "composite ML-KEM");
        CryptoPolicy cnsa = CryptoPolicy.Cnsa2 with { FipsMode = true };
        if (PlatformPostQuantum.MlDsaSupported)
        {
            using ISigningKey k = cnsa.GenerateSigningKey();
            Assert.False(k is IMuSigningKey);
        }
        else
        {
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => cnsa.GenerateSigningKey()), "ML-DSA");
        }

        if (!PlatformPostQuantum.MlKemSupported)
        {
            NamesFips(Assert.Throws<AlgorithmNotSupportedException>(() => cnsa.GenerateDecryptionKey()), "ML-KEM");
        }
    }
}
