using System.Security.Cryptography;

namespace OneCrypto.Timing;

/// <summary>
/// The registry of timing targets. A primitive adds its own file with a static method returning its targets and one line
/// in <see cref="All"/>. The list is explicit: nothing is discovered by reflection.
/// </summary>
internal static class Targets
{
    public static IReadOnlyList<TimingTarget> All => s_all.Value;

    /// <summary>The targets to look a name up in: its family alone where that is listed here, which saves building every other family's keys.</summary>
    public static IEnumerable<TimingTarget> For(string name) => name.Split('/')[0] switch
    {
        "planted" => PlantedLeakTargets.Targets(),
#if !TIMING_BASELINE
        "ChaCha20" or "Poly1305" or "AES-CTR" or "UMAC" => StreamTargets.Targets(),
        "FFDH" => FiniteFieldDhTargets.Targets(),
        "sntrup761" => Sntrup761Targets.Targets(),
#endif
        _ => All,
    };

    private static readonly Lazy<IReadOnlyList<TimingTarget>> s_all = new(() =>
    [
        .. SelfCheck.Targets(),
        .. PlantedLeakTargets.Targets(),
        .. CmsKeyTransportTargets.Targets(),
#if !TIMING_BASELINE
        .. CurveTargets.Targets(),
        .. AesModesTargets.Targets(),
        .. LegacyCipherTargets.Targets(),
        .. KdfTargets.Targets(),
        .. SecretModTargets.Targets(),
        .. GnuPGKeyFileTargets.Targets(),
        .. FallbackTargets.Targets(),
        .. OpenPgpTargets.Targets(),
        .. PqcOpenPgpTargets.Targets(),
        .. CmsTargets.Targets(),
        .. HashSigTargets.Targets(),
        .. MlKemTargets.Targets(),
        .. PqGlueTargets.Targets(),
        .. SlhDsaTargets.Targets(),
        .. MlDsaTargets.Targets(),
        .. AgeTargets.Targets(),
        .. StreamTargets.Targets(),
        .. FiniteFieldDhTargets.Targets(),
        .. Sntrup761Targets.Targets(),
#endif
    ]);
}

/// <summary>
/// Targets whose answer is known, used to prove the harness can see a leak and does not invent one.
/// </summary>
internal static class SelfCheck
{
    private const int Length = 1024;

    // Written so the compare cannot be optimised away.
    private static int s_sink;

    public static TimingTarget Leaky { get; } = Compare("selfcheck-leaky", "early-exit-compare", LeakyEquals);

    public static TimingTarget ConstantTime { get; } = Compare("selfcheck-ct", "FixedTimeEquals", FixedTime);

    public static IEnumerable<TimingTarget> Targets() => [Leaky, ConstantTime];

    // Fixed class equals the reference (full scan); random class differs at the first byte (immediate exit).
    private static TimingTarget Compare(string primitive, string operation, Func<byte[], byte[], bool> equals)
    {
        byte[] reference = RandomNumberGenerator.GetBytes(Length);
        return TimingTarget.FromBytes(primitive, operation, Length, input => s_sink += equals(input, reference) ? 1 : 0, reference);
    }

    private static bool LeakyEquals(byte[] a, byte[] b)
    {
        for (int i = 0; i < a.Length; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }

        return true;
    }

    private static bool FixedTime(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);
}
