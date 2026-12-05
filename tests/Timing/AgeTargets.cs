using RecursiveAI.OneCrypto.Files;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for the age recipient unwrap glue, the secret paths of <c>.Files</c>. The stanza in every call is addressed to a third key, so the
/// unwrap fails the same way in both classes; the fixed class uses one identity secret, the random class a fresh secret each call, so only the
/// secret's value differs. The hybrid target also has a ciphertext pair (one flipped bit in the ML-KEM part), which would show implicit
/// rejection leaking through the HPKE open.
/// </summary>
internal static class AgeTargets
{
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        yield return new IdentityTarget(hybrid: true);
        yield return new IdentityTarget(hybrid: false);
        yield return new HybridCiphertextPairTarget();
    }

    private sealed class IdentityTarget(bool hybrid) : TimingTarget
    {
        private readonly byte[] _fixed = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        private readonly byte[] _secret = new byte[32];
        private IReadOnlyList<AgeStanza> _stanza = [];
        private TimingClass[] _classes = [];
        private AgeIdentity? _identity;

        public override string Primitive => hybrid ? "age mlkem768x25519 identity" : "age X25519 identity";

        public override string Operation => "unwrap-fixed-vs-random-secret";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            byte[] fileKey = new byte[16];
            _stanza = hybrid ? AgeHybridIdentity.Generate().Recipient.Wrap(fileKey) : AgeX25519Identity.Generate().Recipient.Wrap(fileKey);
        }

        public override void Before(int index)
        {
            _identity?.Dispose();
            FillKey(_secret, _fixed, _classes[index], control: false);
            _identity = hybrid ? new AgeHybridIdentity(_secret) : new AgeX25519Identity(_secret);
        }

        public override void Run(int index) => s_sink += _identity!.Unwrap(_stanza) is null ? 1 : 0;
    }

    private sealed class HybridCiphertextPairTarget : TimingTarget
    {
        private readonly AgeHybridIdentity _identity = AgeHybridIdentity.Generate();
        private IReadOnlyList<AgeStanza> _valid = [];
        private IReadOnlyList<AgeStanza> _invalid = [];
        private IReadOnlyList<AgeStanza> _current = [];
        private TimingClass[] _classes = [];

        public override string Primitive => "age mlkem768x25519 identity";

        public override string Operation => "unwrap-valid-vs-near-miss-ct";

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            _classes = classes.ToArray();
            AgeStanza s = _identity.Recipient.Wrap(new byte[16])[0];
            byte[] enc = Convert.FromBase64String(s.Arguments[1] + new string('=', (4 - s.Arguments[1].Length % 4) % 4));
            enc[1087] ^= 1;
            _valid = [s];
            _invalid = [new AgeStanza([s.Arguments[0], Convert.ToBase64String(enc).TrimEnd('=')], s.Body)];
        }

        // The class picks the input before the timed call, so the timed call is the same code in both classes.
        public override void Before(int index) => _current = _classes[index] == TimingClass.Fixed ? _valid : _invalid;

        public override void Run(int index) => s_sink += _identity.Unwrap(_current) is null ? 1 : 0;
    }
}
