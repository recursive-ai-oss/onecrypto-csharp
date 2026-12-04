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
}
