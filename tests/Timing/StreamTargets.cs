using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for the raw ChaCha20, Poly1305, AES-CTR and UMAC primitives: each secret key and each secret message. AES itself
/// is the platform's; the AES-CTR target times the mode around it.
/// </summary>
internal static class StreamTargets
{
    private static readonly byte[] s_nonce = RandomNumberGenerator.GetBytes(8);
    private static readonly byte[] s_message = RandomNumberGenerator.GetBytes(5000);
    private static readonly byte[] s_output = new byte[5000];
    private static readonly byte[] s_tag = new byte[16];
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var chacha = new ChaCha20(key);
        var poly = new Poly1305();
        var ctr = new AesCtr(key, key.AsSpan(0, 16));
        var umac64 = new Umac(key.AsSpan(0, 16), 8);
        var umac128 = new Umac(key.AsSpan(0, 16), 16);

        // Secret messages: 1000 bytes runs ChaCha20's vector and one-block paths; 5000 bytes runs UMAC's second layer.
        foreach (TimingTarget t in Data("ChaCha20", "xor-data-1000B", 1000, m => { chacha.SetNonce(s_nonce); chacha.Transform(m, s_output.AsSpan(0, m.Length)); }))
        {
            yield return t;
        }

        foreach (TimingTarget t in Data("Poly1305", "tag-data-1000B", 1000, m => { poly.SetKey(key); poly.AppendData(m); poly.GetTagAndReset(s_tag); }))
        {
            yield return t;
        }

        foreach (TimingTarget t in Data("AES-CTR", "xor-data-1000B", 1000, m => { ctr.SetCounter(s_tag); ctr.Transform(m, s_output.AsSpan(0, m.Length)); }))
        {
            yield return t;
        }

        foreach (TimingTarget t in Data("UMAC", "umac64-data-1000B", 1000, m => { umac64.AppendData(m); umac64.GetTagAndReset(s_nonce, s_tag.AsSpan(0, 8)); }))
        {
            yield return t;
        }

        foreach (TimingTarget t in Data("UMAC", "umac128-data-5000B", 5000, m => { umac128.AppendData(m); umac128.GetTagAndReset(s_nonce, s_tag); }))
        {
            yield return t;
        }

        // The polynomial steps with a secret accumulator and word, the all-ones word taking the out-of-range path.
        byte[] ones = new byte[48];
        ones.AsSpan().Fill(0xFF);
        yield return TimingTarget.FromBytes("UMAC", "poly64-step-x100", 48, Poly64Steps);
        yield return TimingTarget.FromBytes("UMAC", "pair-poly64-step-x100", 48, Poly64Steps, pair: true, fixedSecret: ones);
        yield return TimingTarget.FromBytes("UMAC", "poly128-step-x100", 48, Poly128Steps);
        yield return TimingTarget.FromBytes("UMAC", "pair-poly128-step-x100", 48, Poly128Steps, pair: true, fixedSecret: ones);

        // Secret keys.
        foreach (bool control in new[] { false, true })
        {
            ChaCha20? c = null;
            yield return new KeyTarget("ChaCha20", "xor-key-1000B", 32, control,
                k => { c?.Dispose(); c = new ChaCha20(k); c.SetNonce(s_nonce); },
                () => c!.Transform(s_message.AsSpan(0, 1000), s_output.AsSpan(0, 1000)));

            var p = new Poly1305();
            yield return new KeyTarget("Poly1305", "tag-key-1000B", 32, control,
                k => p.SetKey(k),
                () => { p.AppendData(s_message.AsSpan(0, 1000)); p.GetTagAndReset(s_tag); });

            AesCtr? a = null;
            yield return new KeyTarget("AES-CTR", "xor-key-1000B", 32, control,
                k => { a?.Dispose(); a = new AesCtr(k, k.AsSpan(0, 16)); },
                () => a!.Transform(s_message.AsSpan(0, 1000), s_output.AsSpan(0, 1000)));

            Umac? u = null;
            yield return new KeyTarget("UMAC", "umac64-key-1000B", 16, control,
                k => { u?.Dispose(); u = new Umac(k, 8); },
                () => { u!.AppendData(s_message.AsSpan(0, 1000)); u.GetTagAndReset(s_nonce, s_tag.AsSpan(0, 8)); });

            Umac? w = null;
            yield return new KeyTarget("UMAC", "umac128-key-5000B", 16, control,
                k => { w?.Dispose(); w = new Umac(k, 16); },
                () => { w!.AppendData(s_message); w.GetTagAndReset(s_nonce, s_tag); });
        }
    }

    // Secret against fixed, its A/A control, and a pair of two fixed values.
    private static IEnumerable<TimingTarget> Data(string primitive, string operation, int length, Action<byte[]> run) =>
    [
        TimingTarget.FromBytes(primitive, operation, length, run),
        TimingTarget.FromBytes(primitive, "control-" + operation, length, run, control: true),
        TimingTarget.FromBytes(primitive, "pair-" + operation, length, run, pair: true, fixedSecret: new byte[length]),
    ];

    private static void Poly64Steps(byte[] secret)
    {
        ulong y = BinaryPrimitives.ReadUInt64LittleEndian(secret);
        ulong k = BinaryPrimitives.ReadUInt64LittleEndian(secret.AsSpan(8)) & 0x01ffffff01ffffffUL;
        ulong m = BinaryPrimitives.ReadUInt64LittleEndian(secret.AsSpan(16));
        for (int i = 0; i < 100; i++)
        {
            y = UmacCore.Poly64(y, k, m);
        }

        s_sink += (int)y;
    }

    private static void Poly128Steps(byte[] secret)
    {
        ReadOnlySpan<byte> s = secret;
        ulong yh = BinaryPrimitives.ReadUInt64LittleEndian(s);
        ulong yl = BinaryPrimitives.ReadUInt64LittleEndian(s[8..]);
        ulong kh = BinaryPrimitives.ReadUInt64LittleEndian(s[16..]) & 0x01ffffff01ffffffUL;
        ulong kl = BinaryPrimitives.ReadUInt64LittleEndian(s[24..]) & 0x01ffffff01ffffffUL;
        ulong mh = BinaryPrimitives.ReadUInt64LittleEndian(s[32..]);
        ulong ml = BinaryPrimitives.ReadUInt64LittleEndian(s[40..]);
        for (int i = 0; i < 100; i++)
        {
            UmacCore.Poly128(ref yh, ref yl, kh, kl, mh, ml);
        }

        s_sink += (int)yl;
    }

    /// <summary>A secret key, as in the other key targets: built in the untimed hook from a buffer filled by the same code in both classes.</summary>
    private sealed class KeyTarget(string primitive, string operation, int keySize, bool control, Action<byte[]> build, Action run) : TimingTarget
    {
        private readonly byte[] _fixedKey = RandomNumberGenerator.GetBytes(keySize);
        private readonly byte[] _key = new byte[keySize];
        private TimingClass[] _classes = [];

        public override string Primitive => primitive;

        public override string Operation => control ? "control-" + operation : operation;

        public override void Prepare(ReadOnlySpan<TimingClass> classes) => _classes = classes.ToArray();

        public override void Before(int index)
        {
            FillKey(_key, _fixedKey, _classes[index], control);
            build(_key);
        }

        public override void Run(int index) => run();
    }
}
