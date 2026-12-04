using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for ML-KEM. The secrets are the decapsulation key (its seed), the message m of an encapsulation, and, for the
/// implicit-rejection path, whether a ciphertext is valid for the key. Decapsulation is timed with a valid and with an invalid
/// (random) ciphertext under keys that differ between the classes, and in a pair test where one fixed key sees a valid ciphertext in
/// one class and an invalid one in the other: a difference there would be the implicit-rejection branch leaking. Key objects are built
/// in the untimed <see cref="TimingTarget.Before"/> hook by the same code in both classes. Key generation from a seed and encapsulation
/// with a secret m are timed with the public inputs fixed.
/// </summary>
internal static class MlKemTargets
{
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        foreach (MlKemSet set in new[] { MlKemSet.MlKem512, MlKemSet.MlKem768, MlKemSet.MlKem1024 })
        {
            string name = "ML-KEM-" + (int)set;
            yield return new DecapsulateKeyTarget(name, "decapsulate-key-valid-ct", set, invalidCiphertext: false, control: false);
            yield return new DecapsulateKeyTarget(name, "decapsulate-key-invalid-ct", set, invalidCiphertext: true, control: false);

            yield return TimingTarget.FromBytes(name, "keygen-seed", MlKemFips203.SeedSize, seed =>
            {
                byte[] ek = new byte[MlKemFips203.EncapsulationKeySize(set)];
                byte[] dk = new byte[MlKemFips203.DecapsulationKeySize(set)];
                MlKemFips203.TryDeriveKeyPair(set, seed, ek, dk);
                s_sink += ek[0] + dk[0];
            });

            // A fixed public encapsulation key; the secret is the message m.
            using var recipient = MlKemDecapsulationKey.Generate(set);
            byte[] fixedEk = recipient.EncapsulationKey.ToArray();
            yield return TimingTarget.FromBytes(name, "encapsulate-message", MlKemFips203.MessageSize, m =>
            {
                byte[] ct = new byte[MlKemFips203.CiphertextSize(set)];
                byte[] ss = new byte[MlKemFips203.SharedSecretSize];
                MlKemFips203.TryEncapsulateDerandomized(fixedEk, m, ct, ss);
                s_sink += ct[0] + ss[0];
            });
        }

        yield return new DecapsulateKeyTarget("ML-KEM-768", "control-decapsulate-key-valid-ct", MlKemSet.MlKem768, invalidCiphertext: false, control: true);
        yield return new ImplicitRejectionPairTarget(MlKemSet.MlKem768);
        yield return new ImplicitRejectionPairTarget(MlKemSet.MlKem512);
        yield return new ImplicitRejectionPairTarget(MlKemSet.MlKem1024);
    }

    private sealed class DecapsulateKeyTarget(string primitive, string operation, MlKemSet set, bool invalidCiphertext, bool control) : TimingTarget
    {
        private readonly byte[] _fixedSeed = RandomNumberGenerator.GetBytes(MlKemFips203.SeedSize);
        private readonly byte[] _seed = new byte[MlKemFips203.SeedSize];
        private readonly byte[] _message = RandomNumberGenerator.GetBytes(MlKemFips203.MessageSize);
        private readonly byte[] _invalid = RandomNumberGenerator.GetBytes(MlKemFips203.CiphertextSize(set));
        private readonly byte[] _ct = new byte[MlKemFips203.CiphertextSize(set)];
        private readonly byte[] _ss = new byte[MlKemFips203.SharedSecretSize];
        private TimingClass[] _classes = [];
        private MlKemDecapsulationKey? _key;

        public override string Primitive => primitive;

        public override string Operation => operation;

        public override void Prepare(ReadOnlySpan<TimingClass> classes) => _classes = classes.ToArray();

        public override void Before(int index)
        {
            FillKey(_seed, _fixedSeed, _classes[index], control);
            _key?.Dispose();
            _key = MlKemDecapsulationKey.FromSeed(set, _seed);
            if (invalidCiphertext)
            {
                _invalid.CopyTo(_ct, 0);
            }
            else
            {
                _key.EncapsulationKey.TryEncapsulateDerandomized(_message, _ct, _ss);
            }
        }

        public override void Run(int index)
        {
            _key!.TryDecapsulate(_ct, _ss);
            s_sink += _ss[0];
        }
    }

    /// <summary>One fixed key; the Fixed class decapsulates a valid ciphertext, the Random class an invalid one.</summary>
    private sealed class ImplicitRejectionPairTarget(MlKemSet set) : TimingTarget
    {
        private readonly MlKemDecapsulationKey _key = MlKemDecapsulationKey.Generate(set);
        private readonly byte[] _valid = new byte[MlKemFips203.CiphertextSize(set)];
        private readonly byte[] _invalid = RandomNumberGenerator.GetBytes(MlKemFips203.CiphertextSize(set));
        private readonly byte[] _ct = new byte[MlKemFips203.CiphertextSize(set)];
        private readonly byte[] _ss = new byte[MlKemFips203.SharedSecretSize];
        private TimingClass[] _classes = [];

        public override string Primitive => "ML-KEM-" + (int)set;

        public override string Operation => "pair-decapsulate-valid-vs-invalid-ct";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            _key.EncapsulationKey.TryEncapsulate(_valid, _ss);
            // a near-miss: the valid ciphertext with one bit flipped, so the re-encryption differs in the last byte, not the first
            _valid.CopyTo(_invalid, 0);
            _invalid[^1] ^= 1;
        }

        public override void Before(int index) => FillPair(_ct, _valid, _invalid, _classes[index]);

        public override void Run(int index)
        {
            _key.TryDecapsulate(_ct, _ss);
            s_sink += _ss[0];
        }
    }
}
