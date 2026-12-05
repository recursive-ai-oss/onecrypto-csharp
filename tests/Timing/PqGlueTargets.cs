using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for the glue above ML-KEM: the key-interface decryption call that CMS KEMRecipientInfo uses, and the composite
/// ML-KEM decapsulation. One fixed key sees a valid ciphertext in one class and a near-miss (one flipped bit in the ML-KEM part) in the other, so a
/// difference would be the implicit-rejection selection leaking through the glue. The composite target's traditional part is the same in both classes.
/// </summary>
internal static class PqGlueTargets
{
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        yield return new KeyInterfaceDecryptTarget();
        yield return new CompositeDecapsulateTarget();
        yield return new MlDsaTwoPhaseTarget();
    }

    private sealed class KeyInterfaceDecryptTarget : TimingTarget
    {
        private readonly MlKemDecapsulationKey _kem = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        private readonly IDecryptionKey _key;
        private readonly byte[] _valid = new byte[MlKemFips203.CiphertextSize(MlKemSet.MlKem768)];
        private readonly byte[] _invalid = new byte[MlKemFips203.CiphertextSize(MlKemSet.MlKem768)];
        private readonly byte[] _ct = new byte[MlKemFips203.CiphertextSize(MlKemSet.MlKem768)];
        private TimingClass[] _classes = [];

        public KeyInterfaceDecryptTarget()
        {
            _key = PrivateKey.FromMlKemDecapsulationKey(_kem);
        }

        public override string Primitive => "ML-KEM-768 key interface";

        public override string Operation => "decrypt-valid-vs-invalid-ct";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            _kem.EncapsulationKey.TryEncapsulate(_valid, new byte[32]);
            _valid.CopyTo(_invalid, 0);
            _invalid[^1] ^= 1;
        }

        public override void Before(int index) => FillPair(_ct, _valid, _invalid, _classes[index]);

        public override void Run(int index) => s_sink += _key.Decrypt(_ct, DecryptionSpec.MlKem())[0];
    }

    private sealed class CompositeDecapsulateTarget : TimingTarget
    {
        private readonly CompositeMlKemPrivateKey _key = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
        private byte[] _valid = [];
        private byte[] _invalid = [];
        private byte[] _ct = [];
        private TimingClass[] _classes = [];

        public override string Primitive => "Composite ML-KEM-768+X25519";

        public override string Operation => "decapsulate-valid-vs-invalid-ct";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            _key.PublicKey.Encapsulate(out _valid);
            _invalid = (byte[])_valid.Clone();
            _invalid[MlKemFips203.CiphertextSize(MlKemSet.MlKem768) - 1] ^= 1;
            _ct = new byte[_valid.Length];
        }

        public override void Before(int index) => FillPair(_ct, _valid, _invalid, _classes[index]);

        public override void Run(int index) => s_sink += _key.Decapsulate(_ct)[0];
    }

    /// <summary>
    /// The second phase of two-phase ML-DSA signing: the key interface signs a 64-byte mu with fresh randomness under one fixed key. One class signs one
    /// fixed mu, the other a fresh random mu, so the glue (randomness, the call, the wiping) is checked for dependence on the message representative. The
    /// number of signing attempts is public by design (FIPS 204 Algorithm 7) and has the same distribution in both classes for a fixed key; the secret-key
    /// dependence of one attempt is the primitive's own target (<c>ML-DSA-xx/sign-attempt-key</c>). A fixed-versus-random-key version of this target was
    /// tried and measures the per-key attempt-count mean, not the glue.
    /// </summary>
    private sealed class MlDsaTwoPhaseTarget : TimingTarget
    {
        private readonly IMuSigningKey _key = PrivateKey.FromMlDsaPrivateKey(MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65), ownsKey: true);
        private readonly byte[] _fixed = new byte[MlDsaScheme.MuSize];
        private readonly byte[] _random = new byte[MlDsaScheme.MuSize];
        private readonly byte[] _mu = new byte[MlDsaScheme.MuSize];
        private TimingClass[] _classes = [];

        public override string Primitive => "ML-DSA-65 two-phase";

        public override string Operation => "sign-mu-fixed-vs-random-mu";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            RandomNumberGenerator.Fill(_fixed);
        }

        public override void Before(int index)
        {
            RandomNumberGenerator.Fill(_random);
            FillPair(_mu, _fixed, _random, _classes[index]);
        }

        public override void Run(int index) => s_sink += _key.SignMu(_mu, SignatureSpec.MlDsa())[0];
    }
}
