using System.Security.Cryptography;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Timing;

/// <summary>
/// The glue of the RFC 9980 §4.2 session-key decryption after the two shared secrets are known: the key combiner (SHA3-256 over both shares)
/// and the AES key unwrap that follows. Key classes: the pair of shares is fixed against random; the wrapped key is the same in both, so the
/// unwrap is rejected every time. The ML-KEM decapsulation and the X25519 agreement have their own targets.
/// </summary>
internal static class PqcOpenPgpTargets
{
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        byte[] ecdhCt = RandomNumberGenerator.GetBytes(32);
        byte[] ecdhPub = RandomNumberGenerator.GetBytes(32);
        byte[] wrapped = RandomNumberGenerator.GetBytes(40);
        foreach (bool control in new[] { false, true })
        {
            yield return TimingTarget.FromBytes("OpenPgpKemCombiner", control ? "mlkem768-x25519-combine-unwrap-control" : "mlkem768-x25519-combine-unwrap", 64, shares =>
            {
                byte[] kek = PqcSessionKeys.Combine(shares[..32], shares[32..], ecdhCt, ecdhPub, PublicKeyAlgorithm.MlKem768X25519);
                byte[] sk = new byte[32];
                using var kw = new AesKeyWrap(kek);
                s_sink += kw.TryUnwrap(wrapped, sk) ? 1 : 0;
                CryptographicOperations.ZeroMemory(kek);
            }, control: control);
        }
    }
}
