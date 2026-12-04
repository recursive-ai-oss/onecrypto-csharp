using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for ML-DSA. The secret is the pair of sampled vectors s1 and s2 (key generation) or the expanded signing key (one
/// signing attempt); rho, the message representative, randomness and attempt counter are public and fixed.
/// </summary>
/// <remarks>
/// Two things in ML-DSA take a data-dependent amount of work by design, and the targets are built so that neither is in what they time:
/// <list type="bullet">
/// <item>Sampling s1 and s2 from the seed (rejection sampling, FIPS 204 Algorithm 31) branches on half-bytes of the hash stream. A fixed seed
/// repeats the same branch pattern every call and the predictor learns it, so a fixed-versus-random test of the whole derivation measures
/// the predictor and not a difference in the arithmetic (a first run showed |t| above 80 for that reason even with seeds chosen to read the
/// same number of half-bytes). The key generation target therefore starts from sampled vectors.</item>
/// <item>Signing repeats attempts until one passes its checks (Fiat-Shamir with aborts). The target runs exactly one attempt; every attempt
/// computes all of its checks whatever their outcome, so its work does not depend on whether it will be accepted.</item>
/// </list>
/// Not measured, and not claimed: the sampling of s1 and s2 from the seed and the number of attempts of a whole signing call.
/// </remarks>
internal static class MlDsaTargets
{
    private static readonly MlDsaParameterSet[] s_sets = [MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87];

    // Written so the work cannot be optimised away.
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        foreach (MlDsaParameterSet set in s_sets)
        {
            yield return new KeyGenTarget(set, control: false);
            yield return new KeyGenTarget(set, control: true);
            yield return new AttemptTarget(set, control: false);
            yield return new AttemptTarget(set, control: true);
        }
    }

    private static string Name(MlDsaParameterSet set) => MlDsaScheme.Parameters(set).Name;

    // Key generation from sampled secrets: t = A s1 + s2, Power2Round and the encodings. The secret is the coefficient vectors s1 and s2;
    // the rejection sampling that produces them from the seed is not part of this target (see the remarks above).
    private sealed class KeyGenTarget : TimingTarget
    {
        private readonly MlDsaParameterSet _set;
        private readonly MlDsaParameters _p;
        private readonly bool _control;
        private readonly int[] _fixed;
        private readonly int[] _other;
        private readonly byte[] _rho = RandomNumberGenerator.GetBytes(32);
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
        private readonly byte[] _publicKey;
        private readonly byte[] _secretKey;
        private int[][] _inputs = [];

        public KeyGenTarget(MlDsaParameterSet set, bool control)
        {
            _set = set;
            _p = MlDsaScheme.Parameters(set);
            _control = control;
            _publicKey = new byte[_p.PublicKeySize];
            _secretKey = new byte[_p.SecretKeySize];
            _fixed = RandomSecrets(_p);
            _other = RandomSecrets(_p);
        }

        private static int[] RandomSecrets(MlDsaParameters p)
        {
            int[] v = new int[(p.K + p.L) * MlDsaParameters.N];
            for (int i = 0; i < v.Length; i++)
            {
                v[i] = RandomNumberGenerator.GetInt32((2 * p.Eta) + 1) - p.Eta;
            }

            return v;
        }

        public override string Primitive => Name(_set);

        public override string Operation => _control ? "keygen-from-secrets-control" : "keygen-from-secrets";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            if (_inputs.Length < classes.Length)
            {
                _inputs = new int[classes.Length][];
                for (int i = 0; i < _inputs.Length; i++)
                {
                    _inputs[i] = new int[_fixed.Length];
                }
            }

            for (int i = 0; i < classes.Length; i++)
            {
                int[] random = RandomSecrets(_p);
                int mask = (int)classes[i] - 1; // Fixed (0) -> all ones, Random (1) -> zero; the control keeps both classes random
                mask &= _control ? 0 : -1;
                for (int n = 0; n < random.Length; n++)
                {
                    _inputs[i][n] = (_fixed[n] & mask) | (random[n] & ~mask);
                }
            }
        }

        public override void Run(int index)
        {
            int[] s = _inputs[index];
            MlDsaCore.KeyGenFromSecrets(_p, _rho, _key, s.AsSpan(0, _p.L * MlDsaParameters.N), s.AsSpan(_p.L * MlDsaParameters.N, _p.K * MlDsaParameters.N), _publicKey, _secretKey);
            s_sink += _publicKey[0] + _secretKey[0];
        }
    }

    private sealed class AttemptTarget : TimingTarget
    {
        private const int PoolSize = 256;
        private readonly MlDsaParameterSet _set;
        private readonly MlDsaParameters _p;
        private readonly bool _control;
        private readonly byte[] _fixed;
        private readonly byte[][] _pool = new byte[PoolSize][];
        private byte[][] _mus = [];
        private readonly byte[] _rnd = RandomNumberGenerator.GetBytes(32);
        private byte[][] _inputs = [];

        public AttemptTarget(MlDsaParameterSet set, bool control)
        {
            _set = set;
            _p = MlDsaScheme.Parameters(set);
            _control = control;
            byte[] publicKey = new byte[_p.PublicKeySize];
            // rho is public, and the matrix expansion from it rejects samples at data-dependent places. Every key gets the same rho, so that
            // the two classes run the same expansion and only the secret parts of the key (K, s1, s2, t0) differ. The keys are then no longer
            // consistent with their public keys, which one attempt does not check.
            byte[] rho = RandomNumberGenerator.GetBytes(32);
            _fixed = new byte[_p.SecretKeySize];
            MlDsaCore.KeyGen(_p, RandomNumberGenerator.GetBytes(32), publicKey, _fixed);
            rho.CopyTo(_fixed, 0);
            for (int i = 0; i < PoolSize; i++)
            {
                _pool[i] = new byte[_p.SecretKeySize];
                MlDsaCore.KeyGen(_p, RandomNumberGenerator.GetBytes(32), publicKey, _pool[i]);
                rho.CopyTo(_pool[i], 0);
            }
        }

        public override string Primitive => Name(_set);

        public override string Operation => _control ? "sign-attempt-key-control" : "sign-attempt-key";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            if (_inputs.Length < classes.Length)
            {
                _inputs = new byte[classes.Length][];
                for (int i = 0; i < _inputs.Length; i++)
                {
                    _inputs[i] = new byte[_p.SecretKeySize];
                }

                _mus = new byte[classes.Length][];
            }

            for (int i = 0; i < classes.Length; i++)
            {
                // A fresh message representative per call, in both classes. With one fixed mu and a fixed key the whole attempt would repeat
                // exactly, so the branch predictor would learn the one data-dependent loop in it (SampleInBall) for the fixed class only.
                _mus[i] = RandomNumberGenerator.GetBytes(64);
                byte[] other = _pool[RandomNumberGenerator.GetInt32(PoolSize)];
                FillPair(_inputs[i], _control ? other : _fixed, other, classes[i]);
            }
        }

        public override void Run(int index)
        {
            // One attempt: decoding the key, moving it to the NTT domain, the mask, w, c, z, the r0 check, c t0 and the hint.
            s_sink += MlDsaCore.Sign(_p, _inputs[index], _mus[index], _rnd, default, firstAttempt: 0, probe: true) ? 1 : 0;
        }
    }
}
