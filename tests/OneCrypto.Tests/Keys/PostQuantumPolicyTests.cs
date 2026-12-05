using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;

namespace OneCrypto.Tests.Keys;

public class PostQuantumPolicyTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static PublicKeyInfo Rsa()
    {
        using RSA rsa = RSA.Create(2048);
        return PublicKeyInfo.FromAsymmetricAlgorithm(rsa);
    }

    [Fact]
    public void NewKeysFollowThePresetsSuites()
    {
        using RecursiveAI.OneCrypto.Keys.ISigningKey std = CryptoPolicy.Standard.GenerateSigningKey();
        Assert.Equal(KeyAlgorithm.CompositeMlDsa, std.PublicKey.KeyAlgorithm);
        using RecursiveAI.OneCrypto.Keys.ISigningKey cnsa = CryptoPolicy.Cnsa2.GenerateSigningKey();
        Assert.Equal(RecursiveAI.OneCrypto.KnownOids.MlDsa87, cnsa.PublicKey.Algorithm.Oid);
        using RecursiveAI.OneCrypto.Keys.IDecryptionKey kem = CryptoPolicy.Standard.GenerateDecryptionKey();
        Assert.Equal(KeyAlgorithm.CompositeMlKem, kem.PublicKey.KeyAlgorithm);
        using RecursiveAI.OneCrypto.Keys.IDecryptionKey kem1024 = CryptoPolicy.Cnsa2.GenerateDecryptionKey();
        Assert.Equal(RecursiveAI.OneCrypto.KnownOids.MlKem1024, kem1024.PublicKey.Algorithm.Oid);
        using RecursiveAI.OneCrypto.Keys.ISigningKey classical = (CryptoPolicy.Standard with { NewSignatureSuite = PostQuantumSignatureSuite.Classical }).GenerateSigningKey();
        Assert.Equal(KeyAlgorithm.EllipticCurve, classical.PublicKey.KeyAlgorithm);
    }

    [Fact]
    public void PresetsChooseHybridOrPostQuantumOnly()
    {
        Assert.Equal(PostQuantumSignatureSuite.CompositeMlDsa65Ed25519, CryptoPolicy.Standard.NewSignatureSuite);
        Assert.Equal(PostQuantumKemSuite.X25519MlKem768, CryptoPolicy.Standard.NewKemSuite);
        Assert.Equal(PostQuantumMode.Hybrid, CryptoPolicy.Strict.PostQuantum);
        Assert.Equal(PostQuantumMode.PostQuantumOnly, CryptoPolicy.Cnsa2.PostQuantum);
        Assert.Equal(PostQuantumSignatureSuite.MlDsa87, CryptoPolicy.Cnsa2.NewSignatureSuite);
        Assert.Equal(PostQuantumKemSuite.MlKem1024, CryptoPolicy.Cnsa2.NewKemSuite);
        Assert.Equal(PostQuantumMode.Off, CryptoPolicy.Permissive.PostQuantum);
        Assert.False(CryptoPolicy.Standard.FipsMode);
    }

    [Theory]
    [InlineData(CryptoUse.Verify)]
    [InlineData(CryptoUse.Decrypt)]
    public void ClassicalKeysCarryAnAdvisoryUnderStandardAndAreFlaggedUnderCnsa2(CryptoUse use)
    {
        foreach (CryptoPolicy p in new[] { CryptoPolicy.Standard, CryptoPolicy.Strict })
        {
            PolicyDecision d = p.CheckKey(Rsa(), use, Now);
            Assert.Equal(PolicyVerdict.Accepted, d.Verdict);
            Assert.Contains("key.quantum-vulnerable", d.Advisory);
            Assert.Single(new PolicyReport([d]).Advisories);
        }

        PolicyDecision c = CryptoPolicy.Cnsa2.CheckKey(Rsa(), use, Now);
        Assert.Equal(PolicyVerdict.Flagged, c.Verdict);
        Assert.Equal("key.quantum-vulnerable", c.Rule);
        Assert.True(c.IsAllowed);
        Assert.Equal(string.Empty, CryptoPolicy.Permissive.CheckKey(Rsa(), use, Now).Advisory);
    }

    [Fact]
    public void Cnsa2RejectsClassicalForNewDataAndStandardDoesNot()
    {
        Assert.Equal(PolicyVerdict.Rejected, CryptoPolicy.Cnsa2.CheckKey(Rsa(), CryptoUse.Sign, Now).Verdict);
        Assert.Equal(PolicyVerdict.Accepted, CryptoPolicy.Standard.CheckKey(Rsa(), CryptoUse.Sign, Now).Verdict);
    }

    [Fact]
    public void Cnsa2WantsSha384ForSignatures()
    {
        Assert.Equal(PolicyVerdict.Rejected, CryptoPolicy.Cnsa2.CheckHash(HashAlgorithmName.SHA256, CryptoUse.Sign, Now).Verdict);
        Assert.Equal(PolicyVerdict.Flagged, CryptoPolicy.Cnsa2.CheckHash(HashAlgorithmName.SHA256, CryptoUse.Verify, Now).Verdict);
        Assert.Equal(PolicyVerdict.Accepted, CryptoPolicy.Cnsa2.CheckHash(HashAlgorithmName.SHA384, CryptoUse.Sign, Now).Verdict);
        Assert.Equal(PolicyVerdict.Accepted, CryptoPolicy.Cnsa2.CheckHash(HashAlgorithmName.SHA256, CryptoUse.Mac, Now).Verdict);
        Assert.Equal(PolicyVerdict.Accepted, CryptoPolicy.Standard.CheckHash(HashAlgorithmName.SHA256, CryptoUse.Sign, Now).Verdict);
    }

    [Theory]
    [InlineData("RSA", AlgorithmRole.Signature, PqVerdict.QuantumVulnerable)]
    [InlineData("ML-DSA-87", AlgorithmRole.Signature, PqVerdict.PostQuantum)]
    [InlineData("ML-KEM-768", AlgorithmRole.KeyEstablishment, PqVerdict.PostQuantum)]
    [InlineData("MD5", AlgorithmRole.Hash, PqVerdict.Weak)]
    public void ClassifyAnswersFromThePolicy(string name, AlgorithmRole role, PqVerdict expected)
    {
        Assert.Equal(expected, CryptoPolicy.Standard.Classify(name, role, null, null, null, Now).Verdict);
        Assert.Equal(expected, CryptoPolicy.Cnsa2.AsClassifier().Classify(name, role, null, null, null, Now).Verdict);
    }
}
