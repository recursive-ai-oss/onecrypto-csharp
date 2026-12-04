using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Smoke;

/// <summary>
/// ML-KEM in an app that has to be trimmed, AOT-compiled or run in the browser: generate, encapsulate, decapsulate for each parameter set,
/// the seed and expanded private-key forms, a tampered ciphertext, and one known answer (key generation from a fixed seed) so a
/// wrong build cannot pass by being consistent with itself.
/// </summary>
internal static class MlKemSmoke
{
    public static bool Run()
    {
        foreach (MlKemSet set in new[] { MlKemSet.MlKem512, MlKemSet.MlKem768, MlKemSet.MlKem1024 })
        {
            using var key = MlKemDecapsulationKey.Generate(set);
            byte[] ct = new byte[MlKemFips203.CiphertextSize(set)];
            byte[] ss = new byte[32];
            byte[] back = new byte[32];
            if (!key.EncapsulationKey.TryEncapsulate(ct, ss) || !key.TryDecapsulate(ct, back) || !ss.AsSpan().SequenceEqual(back))
            {
                return false;
            }

            byte[] expanded = new byte[MlKemFips203.DecapsulationKeySize(set)];
            key.ExportExpanded(expanded);
            using var again = MlKemDecapsulationKey.FromExpanded(set, expanded);
            byte[] third = new byte[32];
            ct[3] ^= 1;
            if (!again.TryDecapsulate(ct, third) || third.AsSpan().SequenceEqual(ss) || !key.TryDecapsulate(ct, back) || !back.AsSpan().SequenceEqual(third))
            {
                return false;
            }
        }

        // The all-zero seed of ML-KEM-768: the first eight bytes of the encapsulation key, as an independent implementation derives them.
        byte[] ek = new byte[MlKemFips203.EncapsulationKeySize(MlKemSet.MlKem768)];
        byte[] dk = new byte[MlKemFips203.DecapsulationKeySize(MlKemSet.MlKem768)];
        MlKemFips203.TryDeriveKeyPair(MlKemSet.MlKem768, new byte[64], ek, dk);
        return Convert.ToHexStringLower(ek.AsSpan(0, 8)) == "254a797885c63b14";
    }
}
