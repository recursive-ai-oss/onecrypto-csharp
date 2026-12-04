using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for ML-DSA. The secret is the key seed (key generation) or the expanded signing key (one signing attempt); the
/// message representative, randomness and attempt counter are public and fixed.
/// </summary>
/// <remarks>
/// Two things in ML-DSA take a data-dependent amount of work by design, and the targets hold both equal between the two classes so that
/// what they measure is the arithmetic, not those two counts:
/// <list type="bullet">
/// <item>Sampling s1 and s2 from the seed reads more or fewer half-bytes depending on the seed (rejection sampling, FIPS 204
/// Algorithm 31). The random class draws seeds that read exactly as many as the fixed seed does.</item>
/// <item>Signing repeats attempts until one passes its checks (Fiat-Shamir with aborts). The target runs exactly one attempt; every attempt
/// computes all of its checks whatever their outcome, so its work does not depend on whether it will be accepted.</item>
/// </list>
/// Not measured, and not claimed: the number of attempts of a whole signing call, and the number of half-bytes read by key generation.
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

    private sealed class KeyGenTarget : TimingTarget
    {
        private const int PoolSize = 512;
        private readonly MlDsaParameterSet _set;
        private readonly bool _control;
        private readonly byte[] _fixed;
        private readonly byte[][] _pool = new byte[PoolSize][];
        private readonly byte[] _publicKey;
        private readonly byte[] _secretKey;
        private byte[][] _inputs = [];

        public KeyGenTarget(MlDsaParameterSet set, bool control)
        {
            _set = set;
            _control = control;
            MlDsaParameters p = MlDsaScheme.Parameters(set);
            _publicKey = new byte[p.PublicKeySize];
            _secretKey = new byte[p.SecretKeySize];
            _fixed = RandomNumberGenerator.GetBytes(32);
            int cost = MlDsaCore.SamplingCost(p, _fixed);
            for (int i = 0; i < PoolSize; i++)
            {
                byte[] seed;
                do
                {
                    seed = RandomNumberGenerator.GetBytes(32);
                }
                while (MlDsaCore.SamplingCost(p, seed) != cost);

                _pool[i] = seed;
            }
        }

        public override string Primitive => Name(_set);

        public override string Operation => _control ? "keygen-seed-control" : "keygen-seed";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            if (_inputs.Length < classes.Length)
            {
                _inputs = new byte[classes.Length][];
                for (int i = 0; i < _inputs.Length; i++)
                {
                    _inputs[i] = new byte[32];
                }
            }

            for (int i = 0; i < classes.Length; i++)
            {
                byte[] other = _pool[RandomNumberGenerator.GetInt32(PoolSize)];
                // The control makes both classes the random one.
                FillPair(_inputs[i], _control ? other : _fixed, other, classes[i]);
            }
        }

        public override void Run(int index)
        {
            MlDsaScheme.DeriveKeyPair(_set, _inputs[index], _publicKey, _secretKey);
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
        private readonly byte[] _mu = RandomNumberGenerator.GetBytes(64);
        private readonly byte[] _rnd = RandomNumberGenerator.GetBytes(32);
        private byte[][] _inputs = [];

        public AttemptTarget(MlDsaParameterSet set, bool control)
        {
            _set = set;
            _p = MlDsaScheme.Parameters(set);
            _control = control;
            byte[] publicKey = new byte[_p.PublicKeySize];
            _fixed = new byte[_p.SecretKeySize];
            MlDsaCore.KeyGen(_p, RandomNumberGenerator.GetBytes(32), publicKey, _fixed);
            for (int i = 0; i < PoolSize; i++)
            {
                _pool[i] = new byte[_p.SecretKeySize];
                MlDsaCore.KeyGen(_p, RandomNumberGenerator.GetBytes(32), publicKey, _pool[i]);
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
            }

            for (int i = 0; i < classes.Length; i++)
            {
                byte[] other = _pool[RandomNumberGenerator.GetInt32(PoolSize)];
                FillPair(_inputs[i], _control ? other : _fixed, other, classes[i]);
            }
        }

        public override void Run(int index)
        {
            // One attempt: decoding the key, moving it to the NTT domain, the mask, w, c, z, the r0 check, c t0 and the hint.
            s_sink += MlDsaCore.Sign(_p, _inputs[index], _mu, _rnd, default, firstAttempt: 0, probe: true) ? 1 : 0;
        }
    }
}
