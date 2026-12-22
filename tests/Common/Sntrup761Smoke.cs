using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Smoke;

/// <summary>
/// sntrup761 in an app that has to be trimmed, AOT-compiled or run in the browser: generate, encapsulate, decapsulate, a tampered
/// ciphertext, and one recorded answer for a secret key written down by hand (computed separately from the formulas of the
/// specification), so a wrong build cannot pass by agreeing with itself.
/// </summary>
internal static class Sntrup761Smoke
{
    public static bool Run()
    {
        using var key = Sntrup761DecapsulationKey.Generate();
        byte[] ct = new byte[Sntrup761.CiphertextSize];
        byte[] ss = new byte[32];
        byte[] back = new byte[32];
        if (!key.EncapsulationKey.TryEncapsulate(ct, ss) || !key.TryDecapsulate(ct, back) || !ss.AsSpan().SequenceEqual(back))
        {
            return false;
        }

        ct[3] ^= 1;
        if (!key.TryDecapsulate(ct, back) || back.AsSpan().SequenceEqual(ss))
        {
            return false;
        }

        byte[] sk = new byte[Sntrup761.SecretKeySize];
        for (int i = 0; i < 2 * 191; i++)
        {
            sk[i] = 0x24; // small elements 0, 1, -1, -1 repeating
        }

        for (int i = 2 * 191; i < sk.Length - 32; i++)
        {
            sk[i] = (byte)(i * 7); // public key and rho
        }

        System.Security.Cryptography.SHA512.HashData([4, .. sk.AsSpan(2 * 191, Sntrup761.PublicKeySize)]).AsSpan(0, 32).CopyTo(sk.AsSpan(sk.Length - 32));
        for (int i = 0; i < ct.Length; i++)
        {
            ct[i] = (byte)(i * 11);
        }

        return Sntrup761.TryDecapsulate(sk, ct, back) && Convert.ToHexStringLower(back) == "8d7b251545e03550c26e18fd21c38f977c6a1a2513ffe0378cedcb0c50717973";
    }
}
