using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Fuzz;

/// <summary>
/// The post-quantum key and signature decoders on hostile input. The first byte picks the operation and the set; the rest is the key,
/// signature or ciphertext. Verification and decapsulation run under a valid key of the right set so that the decoders (the ML-DSA hint
/// and z unpacking, the SLH-DSA signature layout, the ML-KEM ciphertext, the composite splits) are reached. Every input must end in a
/// bool, a typed <see cref="CryptographicException"/> from the throwing decoders, or nothing; any other exception is a finding.
/// </summary>
internal static class PqTarget
{
    private static readonly byte[] Message = "fuzz"u8.ToArray();
    private static readonly MlDsaParameterSet[] DsaSets = [MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87];
    private static readonly MlKemSet[] KemSets = [MlKemSet.MlKem512, MlKemSet.MlKem768, MlKemSet.MlKem1024];
    private static readonly SlhDsaVariant[] SlhSets = [SlhDsaVariant.Sha2128f, SlhDsaVariant.Shake128f, SlhDsaVariant.Sha2192f];

    private static readonly Lazy<MlDsaPrivateKey>[] DsaKeys = Array.ConvertAll(DsaSets, s => new Lazy<MlDsaPrivateKey>(() => MlDsaPrivateKey.FromSeed(s, new byte[32])));
    private static readonly Lazy<MlKemDecapsulationKey>[] KemKeys = Array.ConvertAll(KemSets, s => new Lazy<MlKemDecapsulationKey>(() => MlKemDecapsulationKey.FromSeed(s, new byte[64])));
    private static readonly Lazy<SlhDsaPrivateKey>[] SlhKeys = Array.ConvertAll(SlhSets, s => new Lazy<SlhDsaPrivateKey>(() => SlhDsaPrivateKey.FromSeed(s, new byte[SlhSeedSize(s)])));
    private static readonly Lazy<CompositeMlDsaPrivateKey> CompositeSig = new(() => CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519));
    private static readonly Lazy<CompositeMlKemPrivateKey> CompositeKem = new(() => CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519));

    // Three n-byte values: SK.seed, SK.prf and PK.seed (FIPS 205 section 9.1).
    private static int SlhSeedSize(SlhDsaVariant v) => v == SlhDsaVariant.Sha2192f ? 72 : 48;

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 1)
        {
            return;
        }

        int op = data[0] & 15;
        int set = (data[0] >> 4) % 3;
        ReadOnlySpan<byte> body = data[1..];
        try
        {
            switch (op)
            {
                case 0:
                    _ = DsaKeys[set].Value.PublicKey.Verify(Message, default, body);
                    break;
                case 1:
                    _ = MlDsaPublicKey.TryFromBytes(DsaSets[set], body, out _);
                    break;
                case 2:
                    if (MlDsaPrivateKey.TryFromExpanded(DsaSets[set], body, out MlDsaPrivateKey? dk))
                    {
                        dk!.Dispose();
                    }

                    break;
                case 3:
                    _ = SlhKeys[set].Value.PublicKey.Verify(Message, body);
                    break;
                case 4:
                    _ = SlhDsaPublicKey.TryFromBytes(SlhSets[set], body, out _);
                    break;
                case 5:
                    Span<byte> secret = stackalloc byte[32];
                    _ = KemKeys[set].Value.TryDecapsulate(body, secret);
                    break;
                case 6:
                    _ = MlKemEncapsulationKey.TryFromBytes(KemSets[set], body, out _);
                    break;
                case 7:
                    try
                    {
                        using MlKemDecapsulationKey k = MlKemDecapsulationKey.FromExpanded(KemSets[set], body);
                    }
                    catch (ArgumentException)
                    {
                    }

                    break;
                case 8:
                    _ = CompositeSig.Value.PublicKey.Verify(Message, default, body);
                    break;
                case 9:
                    _ = CompositeMlDsaPublicKey.FromBytes(CompositeMlDsaSet.MlDsa65Ed25519, body);
                    break;
                case 10:
                    using (CompositeMlDsaPrivateKey.FromBytes(CompositeMlDsaSet.MlDsa65Ed25519, body))
                    {
                    }

                    break;
                case 11:
                    _ = CompositeKem.Value.Decapsulate(body);
                    break;
                case 12:
                    _ = CompositeMlKemPublicKey.FromBytes(CompositeMlKemSet.MlKem768X25519, body);
                    break;
                default:
                    using (CompositeMlKemPrivateKey.FromBytes(CompositeMlKemSet.MlKem768X25519, body))
                    {
                    }

                    break;
            }
        }
        catch (CryptographicException)
        {
        }
    }

    private static byte[] Frame(int op, int set, ReadOnlySpan<byte> body)
    {
        byte[] frame = new byte[1 + body.Length];
        frame[0] = (byte)(op | (set << 4));
        body.CopyTo(frame.AsSpan(1));
        return frame;
    }

    public static IEnumerable<byte[]> Seeds()
    {
        for (int s = 0; s < 3; s++)
        {
            MlDsaPrivateKey dsa = DsaKeys[s].Value;
            byte[] sig = new byte[MlDsaScheme.GetSignatureSize(DsaSets[s])];
            dsa.TrySign(Message, default, MlDsaScheme.DeterministicRandomness, sig, out _);
            yield return Frame(0, s, sig);
            yield return Frame(1, s, dsa.PublicKey.ToArray());
            byte[] expanded = new byte[MlDsaScheme.GetSecretKeySize(DsaSets[s])];
            dsa.ExportExpanded(expanded);
            yield return Frame(2, s, expanded);

            SlhDsaPrivateKey slh = SlhKeys[s].Value;
            byte[] slhSig = new byte[65536];
            slh.TrySign(Message, slhSig, out int written);
            yield return Frame(3, s, slhSig.AsSpan(0, written));
            yield return Frame(4, s, slh.PublicKey.ToArray());

            MlKemDecapsulationKey kem = KemKeys[s].Value;
            byte[] ek = kem.EncapsulationKey.ToArray();
            byte[] ct = new byte[MlKemFips203.CiphertextSize(KemSets[s])];
            byte[] ss = new byte[32];
            MlKemFips203.TryEncapsulate(ek, ct, ss);
            yield return Frame(5, s, ct);
            yield return Frame(6, s, ek);
            byte[] dk = new byte[MlKemFips203.DecapsulationKeySize(KemSets[s])];
            kem.ExportExpanded(dk);
            yield return Frame(7, s, dk);
        }

        yield return Frame(8, 0, CompositeSig.Value.Sign(Message, default));
        yield return Frame(9, 0, CompositeSig.Value.PublicKey.ToArray());
        yield return Frame(10, 0, CompositeSig.Value.ExportBytes());
        CompositeKem.Value.PublicKey.Encapsulate(out byte[] cct);
        yield return Frame(11, 0, cct);
        yield return Frame(12, 0, CompositeKem.Value.PublicKey.ToArray());
        yield return Frame(13, 0, CompositeKem.Value.ExportBytes());
    }
}
