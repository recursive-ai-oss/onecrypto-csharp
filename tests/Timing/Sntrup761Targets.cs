using System.Runtime.InteropServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Timing;

/// <summary>
/// Timing targets for sntrup761. The secrets are the random words behind a short element (the sort), the elements that are inverted
/// (g modulo 3 and f modulo q), f and g in the deterministic part of key generation, the input r of an encapsulation, the secret
/// polynomials of a decapsulation key, and whether a ciphertext is accepted. Public inputs (the public key, the ciphertext) are fixed.
/// The retry of key generation on a non-invertible g is not timed: it depends only on discarded values.
/// </summary>
internal static class Sntrup761Targets
{
    private const int P = Sntrup761Core.P;
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        const string Name = "sntrup761";

        yield return TimingTarget.FromBytes(Name, "sort", 4 * P, secret =>
        {
            Span<int> a = stackalloc int[P];
            Sntrup761Core.ShortFromRandom(MemoryMarshal.Cast<byte, uint>(secret.AsSpan()), a);
            s_sink += a[0];
        });

        yield return TimingTarget.FromBytes(Name, "invert-mod-3", P, secret =>
        {
            Span<int> a = stackalloc int[P];
            Span<int> inverse = stackalloc int[P];
            Small(secret, a);
            Sntrup761Core.InvertMod3(a, inverse);
            s_sink += inverse[0];
        });

        yield return TimingTarget.FromBytes(Name, "invert-mod-q", P, secret =>
        {
            Span<int> a = stackalloc int[P];
            Span<int> inverse = stackalloc int[P];
            Small(secret, a);
            Sntrup761Core.InvertTimes3ModQ(a, inverse);
            s_sink += inverse[0];
        });

        byte[] publicKey = new byte[Sntrup761.PublicKeySize];
        byte[] secretKey = new byte[Sntrup761.SecretKeySize];
        Sntrup761.TryGenerateKeyPair(publicKey, secretKey);

        yield return TimingTarget.FromBytes(Name, "keygen", (4 * P) + P, secret =>
        {
            Span<int> f = stackalloc int[P];
            Span<int> g = stackalloc int[P];
            Span<int> inverse = stackalloc int[P];
            Span<byte> pk = stackalloc byte[Sntrup761.PublicKeySize];
            Span<byte> sk = stackalloc byte[Sntrup761.SecretKeySize];
            Small(secret.AsSpan(4 * P), g);
            Sntrup761Core.ShortFromRandom(MemoryMarshal.Cast<byte, uint>(secret.AsSpan(0, 4 * P)), f);
            Sntrup761Core.InvertMod3(g, inverse);
            Sntrup761Core.KeyFromParts(f, g, inverse, secret.AsSpan(4 * P, 191), pk, sk);
            s_sink += pk[0] + sk[0];
        });

        yield return TimingTarget.FromBytes(Name, "encapsulate-input", 4 * P, secret =>
        {
            Span<int> r = stackalloc int[P];
            Span<byte> ct = stackalloc byte[Sntrup761.CiphertextSize];
            Span<byte> ss = stackalloc byte[Sntrup761.SharedSecretSize];
            Sntrup761Core.ShortFromRandom(MemoryMarshal.Cast<byte, uint>(secret.AsSpan()), r);
            Sntrup761Core.EncapsulateInput(publicKey, r, ct, ss);
            s_sink += ct[0] + ss[0];
        });

        yield return new DecapsulateKeyTarget("decapsulate-key", control: false);
        yield return new DecapsulateKeyTarget("control-decapsulate-key", control: true);
        yield return new RejectionPairTarget();
    }

    // Uniform enough small elements from secret bytes, without a branch or a division by a variable.
    private static void Small(ReadOnlySpan<byte> bytes, Span<int> a)
    {
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = ((bytes[i] * 3) >> 8) - 1;
        }
    }

    /// <summary>
    /// Decapsulation of one ciphertext under keys that share the public half and differ in f, 1/g and rho. The Fixed class has the key the
    /// ciphertext was made for (it is accepted), the Random class fresh secrets (rejected), so the implicit-rejection selection is covered.
    /// </summary>
    private sealed class DecapsulateKeyTarget : TimingTarget
    {
        private const int SecretBytes = (4 * P) + P + 191;

        // f and 1/g come first in a secret key, up to the stored public key.
        private const int PrivateHalf = Sntrup761Core.PublicKeyOffset;

        private readonly string _operation;
        private readonly bool _control;
        private readonly byte[] _secretKey = new byte[Sntrup761.SecretKeySize];
        private readonly byte[] _ct = new byte[Sntrup761.CiphertextSize];
        private readonly byte[] _ss = new byte[Sntrup761.SharedSecretSize];
        private readonly byte[] _secret = new byte[SecretBytes];
        private readonly byte[] _key = new byte[Sntrup761.SecretKeySize];
        private TimingClass[] _classes = [];

        public DecapsulateKeyTarget(string operation, bool control)
        {
            _operation = operation;
            _control = control;
            byte[] publicKey = new byte[Sntrup761.PublicKeySize];
            Sntrup761.TryGenerateKeyPair(publicKey, _secretKey);
            Sntrup761.TryEncapsulate(publicKey, _ct, _ss);
        }

        public override string Primitive => "sntrup761";

        public override string Operation => _operation;

        public override void Prepare(ReadOnlySpan<TimingClass> classes) => _classes = classes.ToArray();

        public override void Before(int index)
        {
            // Both classes build a random key from secret bytes, then the real secrets are blended over it by a byte mask.
            RandomNumberGenerator.Fill(_secret);
            Span<int> f = stackalloc int[P];
            Span<int> v = stackalloc int[P];
            Span<byte> random = stackalloc byte[PrivateHalf];
            Span<uint> words = stackalloc uint[P];
            MemoryMarshal.Cast<byte, uint>(_secret.AsSpan(0, 4 * P)).CopyTo(words);
            Sntrup761Core.ShortFromRandom(words, f);
            Small(_secret.AsSpan(4 * P, P), v);
            Sntrup761Core.EncodeSmall(f, random[..191]);
            Sntrup761Core.EncodeSmall(v, random[191..]);

            _secretKey.CopyTo(_key.AsSpan());
            byte mask = _control ? (byte)0 : (byte)(((int)_classes[index] - 1) & 0xFF); // Fixed (0) -> 0xFF
            for (int i = 0; i < PrivateHalf; i++)
            {
                _key[i] = (byte)((random[i] & ~mask) | (_secretKey[i] & mask));
            }

            int rho = Sntrup761Core.PublicKeyOffset + Sntrup761.PublicKeySize;
            for (int i = 0; i < 191; i++)
            {
                _key[rho + i] = (byte)((_secret[(5 * P) + i] & ~mask) | (_secretKey[rho + i] & mask));
            }
        }

        public override void Run(int index)
        {
            Sntrup761Core.Decapsulate(_key, _ct, _ss);
            s_sink += _ss[0];
        }
    }

    /// <summary>One key; the Fixed class sees a valid ciphertext, the Random class the same with its last (confirmation) byte changed.</summary>
    private sealed class RejectionPairTarget : TimingTarget
    {
        private readonly byte[] _secretKey = new byte[Sntrup761.SecretKeySize];
        private readonly byte[] _valid = new byte[Sntrup761.CiphertextSize];
        private readonly byte[] _invalid = new byte[Sntrup761.CiphertextSize];
        private readonly byte[] _ct = new byte[Sntrup761.CiphertextSize];
        private readonly byte[] _ss = new byte[Sntrup761.SharedSecretSize];
        private TimingClass[] _classes = [];

        public RejectionPairTarget()
        {
            byte[] publicKey = new byte[Sntrup761.PublicKeySize];
            Sntrup761.TryGenerateKeyPair(publicKey, _secretKey);
            Sntrup761.TryEncapsulate(publicKey, _valid, _ss);
            _valid.CopyTo(_invalid, 0);
            _invalid[^1] ^= 1;
        }

        public override string Primitive => "sntrup761";

        public override string Operation => "decapsulate-valid-vs-invalid";

        public override void Prepare(ReadOnlySpan<TimingClass> classes) => _classes = classes.ToArray();

        public override void Before(int index) => FillPair(_ct, _valid, _invalid, _classes[index]);

        public override void Run(int index)
        {
            Sntrup761Core.Decapsulate(_secretKey, _ct, _ss);
            s_sink += _ss[0];
        }
    }
}
