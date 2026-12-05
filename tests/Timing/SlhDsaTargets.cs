using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace OneCrypto.Timing;

/// <summary>
/// SLH-DSA timing targets. The secrets are SK.seed and SK.prf. Signing reaches the public tree path through the message digest, and
/// that digest depends on the randomiser R = PRF_msg(SK.prf, ...), so the two secrets are measured apart: with SK.seed varying
/// and SK.prf fixed, R and therefore the tree path are the same in both classes; with SK.prf varying, the path differs by call but
/// the number of hashes does not. Message, randomiser and PK.seed are fixed, so any difference comes from the secret. Signing
/// runs on the internal interface with a key assembled in place, because PK.root is only used as a hash input there.
/// </summary>
internal static class SlhDsaTargets
{
    private static int s_sink;

    public static IEnumerable<TimingTarget> Targets()
    {
        foreach (SlhDsaVariant set in new[] { SlhDsaVariant.Shake128f, SlhDsaVariant.Sha2128f, SlhDsaVariant.Sha2192f })
        {
            string name = SlhDsaScheme.GetName(set);
            int n = SlhDsaScheme.GetPublicKeySize(set) / 2;
            byte[] message = System.Security.Cryptography.RandomNumberGenerator.GetBytes(64);
            byte[] pkSeed = System.Security.Cryptography.RandomNumberGenerator.GetBytes(n);
            byte[] pkRoot = System.Security.Cryptography.RandomNumberGenerator.GetBytes(n);
            byte[] fixedPrf = System.Security.Cryptography.RandomNumberGenerator.GetBytes(n);
            byte[] fixedSeed = System.Security.Cryptography.RandomNumberGenerator.GetBytes(n);
            byte[] rand = new byte[n];
            byte[] sigBuffer = new byte[SlhDsaScheme.GetSignatureSize(set)];

            // SK.seed is the secret; SK.prf, PK.seed, PK.root, message and randomiser are fixed. The control runs the same call with both
            // classes drawing fresh random seeds, so whatever it shows is the machine, not the secret.
            // The pair variant is informational and runs only when named ("...-public-variation"). SK.seed changes the roots that the upper layers
            // sign, and the number of chain steps a WOTS+ signature takes is the sum of those roots' base-w digits. Those roots are public (the signature
            // reveals them), so two fixed seeds differ in public work by a fixed amount: a pair of classes shows a persistent mean difference that follows
            // public values, not a secret-dependent path. PK.root, SK.prf and the message digest are held fixed here, so the tree path is the same.
            // The pair variant gives each class its own fixed seed, so neither class repeats data the other does not: a difference that
            // shows against random seeds but not between two fixed seeds comes from repeating identical data, not from the secret.
            foreach (string kind in new[] { "", "control", "pair" })
            {
                bool control = kind == "control";
                bool pair = kind == "pair";
                yield return TimingTarget.FromBytes(name, kind.Length == 0 ? "sign-sk-seed" : pair ? "sign-sk-seed-pair-public-variation" : "sign-sk-seed-" + kind, n, seed =>
                {
                    Span<byte> sk = stackalloc byte[4 * SlhParams.MaxN];
                    sk = sk[..(4 * n)];
                    seed.CopyTo(sk);
                    fixedPrf.CopyTo(sk[n..]);
                    pkSeed.CopyTo(sk[(2 * n)..]);
                    pkRoot.CopyTo(sk[(3 * n)..]);
                    SlhDsaScheme.TrySignInternal(set, sk, message, rand, sigBuffer, out int w);
                    s_sink += sigBuffer[0] + w;
                }, control: control, pair: pair);
            }

            yield return TimingTarget.FromBytes(name, "sign-sk-prf", n, prf =>
            {
                Span<byte> sk = stackalloc byte[4 * SlhParams.MaxN];
                sk = sk[..(4 * n)];
                fixedSeed.CopyTo(sk);
                prf.CopyTo(sk[n..]);
                pkSeed.CopyTo(sk[(2 * n)..]);
                pkRoot.CopyTo(sk[(3 * n)..]);
                SlhDsaScheme.TrySignInternal(set, sk, message, rand, sigBuffer, out int w);
                s_sink += sigBuffer[0] + w;
            });

            yield return TimingTarget.FromBytes(name, "keygen-sk-seed", n, seed =>
            {
                Span<byte> seeds = stackalloc byte[3 * SlhParams.MaxN];
                seeds = seeds[..(3 * n)];
                seed.CopyTo(seeds);
                fixedPrf.CopyTo(seeds[n..]);
                pkSeed.CopyTo(seeds[(2 * n)..]);
                Span<byte> pub = stackalloc byte[2 * SlhParams.MaxN];
                SlhDsaScheme.DerivePublicKey(set, seeds, pub[..(2 * n)]);
                s_sink += pub[n];
            });
        }
    }
}
