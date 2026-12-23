using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Fuzz;

/// <summary>
/// The fixed-size values a key exchange takes from its peer: sntrup761 public keys, ciphertexts and stored secret keys, a
/// finite-field Diffie-Hellman group chosen by the other side, and a peer's public value.
/// </summary>
internal static class KexTarget
{
    private static readonly byte[] PublicKey = new byte[Sntrup761.PublicKeySize];
    private static readonly byte[] SecretKey = MakeKeyPair();
    private static readonly FiniteFieldDiffieHellman Fixed = FiniteFieldDiffieHellman.Generate(FiniteFieldDhGroup.Modp2048);

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 1)
        {
            return;
        }

        ReadOnlySpan<byte> rest = data[1..];
        Span<byte> ciphertext = stackalloc byte[Sntrup761.CiphertextSize]; // fixed size
        Span<byte> shared = stackalloc byte[Sntrup761.SharedSecretSize]; // fixed size
        switch (data[0] % 6)
        {
            case 0:
                // Any 1158 bytes are a public key; other lengths are refused.
                bool encapsulated = Sntrup761.TryEncapsulate(rest, ciphertext, shared);
                if (encapsulated != (rest.Length == Sntrup761.PublicKeySize))
                {
                    throw new InvalidOperationException("sntrup761 public key length");
                }

                break;
            case 1:
                byte[] resized = new byte[Sntrup761.PublicKeySize];
                Overlay(rest, resized);
                if (!Sntrup761.TryEncapsulate(resized, ciphertext, shared))
                {
                    throw new InvalidOperationException("sntrup761 refused a public key of the right length");
                }

                break;
            case 2:
                ciphertext.Clear();
                Overlay(rest, ciphertext);
                using (Sntrup761DecapsulationKey key = Sntrup761DecapsulationKey.FromBytes(SecretKey))
                {
                    if (!key.TryDecapsulate(ciphertext, shared))
                    {
                        throw new InvalidOperationException("sntrup761 refused a ciphertext of the right length");
                    }
                }

                break;
            case 3:
                // A stored secret key: the input is changes to a valid one.
                byte[] changed = (byte[])SecretKey.Clone();
                for (int i = 0; i + 2 < rest.Length; i += 3)
                {
                    changed[((rest[i] << 8) | rest[i + 1]) % changed.Length] ^= rest[i + 2];
                }

                if (Sntrup761DecapsulationKey.TryFromBytes(changed, out Sntrup761DecapsulationKey? stored))
                {
                    using (stored)
                    {
                        ciphertext.Clear();
                        stored!.TryDecapsulate(ciphertext, shared);
                    }
                }

                break;
            case 4:
                Derive(Fixed, rest);
                break;
            default:
                // A 2-byte prime length, the prime, a 2-byte generator length, the generator, then the peer's value.
                ReadOnlySpan<byte> prime = Take(ref rest);
                ReadOnlySpan<byte> generator = Take(ref rest);
                FiniteFieldDhGroup group;
                try
                {
                    group = FiniteFieldDhGroup.FromSafePrime(prime, generator);
                }
                catch (FiniteFieldDhGroupException)
                {
                    return;
                }

                try
                {
                    using var dh = FiniteFieldDiffieHellman.Generate(group);
                    Derive(dh, rest);
                }
                catch (FiniteFieldDhGroupException)
                {
                    // A composite modulus can show itself only when a key is made.
                }

                break;
        }
    }

    public static IEnumerable<byte[]> Seeds()
    {
        byte[] ciphertext = new byte[Sntrup761.CiphertextSize];
        byte[] shared = new byte[Sntrup761.SharedSecretSize];
        Sntrup761.TryEncapsulate(PublicKey, ciphertext, shared);
        yield return [0, .. PublicKey];
        yield return [1, .. PublicKey];
        yield return [2, .. ciphertext];
        yield return [3, 0, 0, 1];
        byte[] value = Fixed.ExportPublicKey();
        yield return [4, .. value];
        foreach (FiniteFieldDhGroup group in new[] { FiniteFieldDhGroup.Modp2048, FiniteFieldDhGroup.Modp4096 })
        {
            byte[] prime = group.ExportPrime(), generator = group.ExportGenerator();
            yield return [5, (byte)(prime.Length >> 8), (byte)prime.Length, .. prime, 0, (byte)generator.Length, .. generator, .. value];
        }
    }

    private static void Derive(FiniteFieldDiffieHellman dh, ReadOnlySpan<byte> peer)
    {
        byte[] secret = new byte[dh.Group.Size];
        try
        {
            dh.DeriveSharedSecret(peer, secret);
        }
        catch (FiniteFieldDhPublicKeyException)
        {
        }
    }

    private static void Overlay(ReadOnlySpan<byte> source, Span<byte> destination) =>
        source[..Math.Min(source.Length, destination.Length)].CopyTo(destination);

    private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> rest)
    {
        if (rest.Length < 2)
        {
            rest = default;
            return default;
        }

        int length = Math.Min((rest[0] << 8) | rest[1], rest.Length - 2);
        ReadOnlySpan<byte> taken = rest.Slice(2, length);
        rest = rest[(2 + length)..];
        return taken;
    }

    private static byte[] MakeKeyPair()
    {
        byte[] secret = new byte[Sntrup761.SecretKeySize];
        Sntrup761.TryGenerateKeyPair(PublicKey, secret);
        return secret;
    }
}
