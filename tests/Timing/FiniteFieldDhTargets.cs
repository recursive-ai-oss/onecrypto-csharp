using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Timing;

/// <summary>
/// Finite-field Diffie-Hellman agreement, where the secret is the 512-bit private exponent and the group and peer value are the same in
/// both classes. Each size runs three times: a fixed random exponent against fresh random ones; a fixed exponent that is almost all zero
/// windows against fresh random ones; and an A/A control with random exponents in both classes.
/// </summary>
internal static class FiniteFieldDhTargets
{
    // Written so the exponentiation cannot be optimised away.
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        foreach (FiniteFieldDhGroup group in new[] { FiniteFieldDhGroup.Modp2048, FiniteFieldDhGroup.Modp3072, FiniteFieldDhGroup.Modp4096, FiniteFieldDhGroup.Modp6144, FiniteFieldDhGroup.Modp8192 })
        {
            byte[] peer = RandomNumberGenerator.GetBytes(group.Size);
            peer[0] = 0x7F; // below p, whose top bits are all ones
            ulong[] value = FiniteFieldDhGroup.ToLimbs(peer, group.Size / 8);
            byte[] secret = new byte[group.Size];
            int length = FiniteFieldDiffieHellman.DefaultPrivateExponentBits / 8;
            byte[] sparse = new byte[length];
            sparse[^1] = 2;

            void Agree(byte[] exponent)
            {
                FiniteFieldDiffieHellman.Power(group, value, exponent, secret);
                s_sink += secret[0];
            }

            string size = group.BitLength.ToString(System.Globalization.CultureInfo.InvariantCulture);
            yield return TimingTarget.FromBytes("FFDH", $"agree-{size}", length, Agree);
            yield return TimingTarget.FromBytes("FFDH", $"agree-{size}-sparse", length, Agree, sparse);
            yield return TimingTarget.FromBytes("FFDH", $"agree-{size}-control", length, Agree, control: true);
        }
    }
}
