using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Files;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for the age recipient unwrap glue, the secret paths of <c>.Files</c>.
/// <list type="bullet">
/// <item>The X25519 identity: the stanza is addressed to a third key, so the unwrap fails the same way in both classes; the fixed class uses one identity
/// secret, the random class a fresh secret each call, so only the secret's value differs.</item>
/// <item>The X-Wing decapsulation under one fixed, already expanded key: a valid encapsulated key in one class and a near-miss (one flipped bit in
/// the ML-KEM part) in the other, so a difference would be the implicit-rejection selection leaking through the X-Wing glue and combiner. A fixed
/// against a random identity secret is not measured for the hybrid recipient: the ML-KEM matrix is sampled from the public seed rho, which the
/// identity secret determines, and a repeated seed repeats the sampling's branch pattern (the same effect as in the ML-KEM and ML-DSA notes in
/// timing.md); the X25519 part is covered by the X25519 identity target and ML-KEM by its own targets.</item>
/// </list>
/// </summary>
internal static class AgeTargets
{
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        yield return new X25519IdentityTarget();
        yield return new XWingPairTarget();
    }

    private sealed class X25519IdentityTarget : TimingTarget, IDisposable
    {
        private readonly byte[] _fixed = RandomNumberGenerator.GetBytes(32);
        private readonly byte[] _secret = new byte[32];
        private IReadOnlyList<AgeStanza> _stanza = [];
        private TimingClass[] _classes = [];
        private AgeIdentity? _identity;

        public override string Primitive => "age X25519 identity";

        public override string Operation => "unwrap-fixed-vs-random-secret";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            _stanza = AgeX25519Identity.Generate().Recipient.Wrap(new byte[16]);
        }

        public override void Before(int index)
        {
            _identity?.Dispose();
            FillKey(_secret, _fixed, _classes[index], control: false);
            _identity = new AgeX25519Identity(_secret);
        }

        public override void Run(int index) => s_sink += _identity!.Unwrap(_stanza) is null ? 1 : 0;

        public void Dispose() => _identity?.Dispose();
    }

    private sealed class XWingPairTarget : TimingTarget, IDisposable
    {
        private readonly byte[] _seed = RandomNumberGenerator.GetBytes(32);
        private readonly byte[] _ct = new byte[XWing.CiphertextSize];
        private readonly byte[] _ss = new byte[32];
        private MlKemDecapsulationKey? _kem;
        private byte[] _skX = [];
        private byte[] _pkX = [];
        private byte[] _valid = [];
        private byte[] _invalid = [];
        private TimingClass[] _classes = [];

        public override string Primitive => "X-Wing (age mlkem768x25519)";

        public override string Operation => "decapsulate-valid-vs-near-miss-ct";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            XWing.Expand(_seed, out _kem, out _skX, out _pkX);
            byte[] pk = XWing.EncapsulationKey(_seed);
            _valid = new byte[XWing.CiphertextSize];
            XWing.TryEncapsulate(pk, _valid, new byte[32]);
            _invalid = (byte[])_valid.Clone();
            _invalid[1087] ^= 1;
        }

        public override void Before(int index) => FillPair(_ct, _valid, _invalid, _classes[index]);

        public override void Run(int index) => s_sink += XWing.TryDecapsulateExpanded(_kem!, _skX, _pkX, _ct, _ss) ? _ss[0] : 1;

        public void Dispose() => _kem?.Dispose();
    }
}
