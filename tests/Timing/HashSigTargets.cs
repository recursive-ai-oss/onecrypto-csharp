using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Timing;

/// <summary>
/// Stateful hash-based signature targets (LM-OTS, LMS key generation, WOTS+). The secret in each is the seed from which the private
/// one-time-key elements derive; the identifier, leaf index, address and message are fixed and equal in both classes, so everything
/// public (including the hash-chain lengths, which come from the public message digest) is identical and only the seed differs.
/// Verification takes public data only and is not a target.
/// </summary>
internal static class HashSigTargets
{
    private static readonly byte[] Identifier = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    private static readonly byte[] Randomizer = [.. Enumerable.Range(100, 32).Select(i => (byte)i)];
    private static readonly byte[] Message = "timing"u8.ToArray();
    private static readonly byte[] PublicSeed = [.. Enumerable.Range(7, 32).Select(i => (byte)i)];

    // Written so the call cannot be optimised away.
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        foreach (bool control in new[] { false, true })
        {
            string pre = control ? "control-" : string.Empty;
            yield return TimingTarget.FromBytes("LM-OTS", pre + "sign-seed-sha256-w4", 32, seed => LmotsSign(LmotsType.Sha256N32W4, seed), control: control);
            yield return TimingTarget.FromBytes("LM-OTS", pre + "sign-seed-shake256-n24-w2", 24, seed => LmotsSign(LmotsType.Shake256N24W2, seed), control: control);
            yield return TimingTarget.FromBytes("LM-OTS", pre + "keygen-seed-sha256-w2", 32, seed => LmotsKey(LmotsType.Sha256N32W2, seed), control: control);
            yield return TimingTarget.FromBytes("LMS", pre + "keygen-seed-sha256-n24-h5-w1", 24, seed => LmsKeygen(new LmsParameters(LmsType.Sha256M24H5, LmotsType.Sha256N24W1), seed), control: control);
            yield return TimingTarget.FromBytes("WOTS+", pre + "sign-secret-seed-sha256", 32, secret => WotsSign(XmssType.Sha2H10N256, secret), control: control);
            yield return TimingTarget.FromBytes("WOTS+", pre + "sign-secret-seed-shake256-n24", 24, secret => WotsSign(XmssType.Shake256H10N192, secret), control: control);
            yield return TimingTarget.FromBytes("WOTS+", pre + "keygen-secret-seed-sha256", 32, secret => WotsKey(XmssType.Sha2H10N256, secret), control: control);
        }
    }

    private static void LmotsSign(LmotsType type, byte[] seed)
    {
        LmotsSet.TryGet((uint)type, out LmotsSet s);
        Span<byte> signature = stackalloc byte[4 + 32 + (265 * 32)]; // fixed small buffer: the largest LM-OTS signature
        Lmots.Sign(s, Identifier, 3, seed, Randomizer, Message, signature);
        s_sink += signature[40];
    }

    private static void LmotsKey(LmotsType type, byte[] seed)
    {
        LmotsSet.TryGet((uint)type, out LmotsSet s);
        Span<byte> k = stackalloc byte[32]; // fixed small buffer
        Lmots.PublicKey(s, Identifier, 3, seed, k);
        s_sink += k[0];
    }

    private static void LmsKeygen(LmsParameters p, byte[] seed)
    {
        using LmsPrivateKey key = LmsPrivateKey.FromSeed(p, seed, Identifier, new InMemorySignatureStateStore());
        s_sink += key.PublicKey[30];
    }

    private static void WotsSign(XmssType type, byte[] secret)
    {
        XmssSet.TryGetXmss((uint)type, out XmssSet s);
        Span<byte> digest = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        for (int i = 0; i < s.N; i++)
        {
            digest[i] = (byte)(i * 37 + 11);
        }

        Span<uint> adrs = stackalloc uint[8]; // fixed small buffer
        Span<byte> signature = stackalloc byte[XmssSet.MaxLen * XmssSet.MaxN]; // bounded by the largest parameter set
        Adrs.Reset(adrs, 0, 0);
        adrs[4] = 5;
        Wots.Sign(s, digest[..s.N], secret, PublicSeed.AsSpan(0, s.N), adrs, signature);
        s_sink += signature[7];
    }

    private static void WotsKey(XmssType type, byte[] secret)
    {
        XmssSet.TryGetXmss((uint)type, out XmssSet s);
        Span<uint> adrs = stackalloc uint[8]; // fixed small buffer
        Span<byte> pk = stackalloc byte[XmssSet.MaxLen * XmssSet.MaxN]; // bounded by the largest parameter set
        Adrs.Reset(adrs, 0, 0);
        adrs[4] = 5;
        Wots.PublicKey(s, secret, PublicSeed.AsSpan(0, s.N), adrs, pk);
        s_sink += pk[7];
    }
}
