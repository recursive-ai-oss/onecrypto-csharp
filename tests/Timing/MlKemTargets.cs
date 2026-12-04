using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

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

            // Key generation from a seed: the matrix is sampled from rho, which comes out of the seed and is public (it is in the encapsulation
            // key), so the time of that stage depends on the seed through rho by design. The secret-dependent stage is timed apart, with the
            // matrix and rho fixed and the secret sigma varying: sampling s and e, the NTTs, t = A s + e, the encodings.
            MlKemCore.TryGetParams(set, out MlKemCore.Params p);
            byte[] rho = RandomNumberGenerator.GetBytes(32);
            ushort[] matrix = new ushort[p.K * p.K * 256];
            MlKemCore.GenerateMatrix(matrix, rho, p.K, transposed: false);
            yield return TimingTarget.FromBytes(name, "keygen-secret-stage-sigma", 32, sigma =>
            {
                byte[] ekPke = new byte[p.EncapsulationKeySize];
                byte[] dkPke = new byte[p.K * MlKemCore.PolyBytes];
                MlKemCore.KPkeKeyGenCore(p, rho, sigma, matrix, ekPke, dkPke);
                s_sink += ekPke[0] + dkPke[0];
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

    /// <summary>
    /// Decapsulation under keys that share one public encapsulation key (so the matrix sampling, which depends only on the public seed rho,
    /// takes the same time in both classes) and differ in the secret part: the Fixed class has the real secret vector and implicit-rejection
    /// value, the Random class fresh random ones. The expanded key is imported with the section 7.3 checks, which look only at the public
    /// part, so the secret half can be anything. With a valid ciphertext the Fixed class takes the accepting path and the Random class the
    /// rejecting one, so a difference there would also show the implicit-rejection selection; with an invalid ciphertext both reject.
    /// </summary>
    private sealed class DecapsulateKeyTarget : TimingTarget
    {
        private readonly string _primitive;
        private readonly string _operation;
        private readonly MlKemSet _set;
        private readonly bool _invalid;
        private readonly bool _control;
        private readonly int _dkPkeSize;
        private readonly byte[] _expanded;
        private readonly byte[] _fixedSecret;
        private readonly byte[] _secret;
        private readonly byte[] _dk;
        private readonly byte[] _ct;
        private readonly byte[] _ss = new byte[MlKemFips203.SharedSecretSize];
        private TimingClass[] _classes = [];
        private MlKemDecapsulationKey? _key;

        public DecapsulateKeyTarget(string primitive, string operation, MlKemSet set, bool invalidCiphertext, bool control)
        {
            _primitive = primitive;
            _operation = operation;
            _set = set;
            _invalid = invalidCiphertext;
            _control = control;
            using var real = MlKemDecapsulationKey.Generate(set);
            _expanded = new byte[MlKemFips203.DecapsulationKeySize(set)];
            real.ExportExpanded(_expanded);
            _dkPkeSize = (_expanded.Length - 96) / 2;
            _fixedSecret = [.. _expanded.AsSpan(0, _dkPkeSize), .. _expanded.AsSpan(_expanded.Length - 32, 32)];
            _secret = new byte[_fixedSecret.Length];
            _dk = new byte[_expanded.Length];
            _ct = new byte[MlKemFips203.CiphertextSize(set)];
            if (invalidCiphertext)
            {
                RandomNumberGenerator.Fill(_ct);
            }
            else
            {
                real.EncapsulationKey.TryEncapsulate(_ct, _ss);
            }
        }

        public override string Primitive => _primitive;

        public override string Operation => _operation;

        public override void Prepare(ReadOnlySpan<TimingClass> classes) => _classes = classes.ToArray();

        public override void Before(int index)
        {
            FillKey(_secret, _fixedSecret, _classes[index], _control);
            // dk = dkPke || ek || H(ek) || z, with dkPke and z the secret half
            _secret.AsSpan(0, _dkPkeSize).CopyTo(_dk);
            _expanded.AsSpan(_dkPkeSize, _expanded.Length - _dkPkeSize - 32).CopyTo(_dk.AsSpan(_dkPkeSize));
            _secret.AsSpan(_dkPkeSize, 32).CopyTo(_dk.AsSpan(_expanded.Length - 32));
            _key?.Dispose();
            _key = MlKemDecapsulationKey.FromExpanded(_set, _dk);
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
