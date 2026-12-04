using System.Numerics;
using System.Security.Cryptography;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// SHA-224, SHA-512/224 and SHA-512/256 for the SLH-DSA pre-hash vectors, which the platform does not offer. Test-only: the
/// constants are derived from their definition in FIPS 180-4 (roots of the first primes) and the whole thing is checked against the
/// platform's SHA-256 and SHA-512 before use, so it is not a second implementation of anything the library ships.
/// </summary>
internal static class SlhTestHashes
{
    private static readonly int[] Primes = FirstPrimes(80);

    // floor(root(p) * 2^64) mod 2^64: the first 64 bits of the fractional part.
    private static ulong Frac64(int prime, int root)
    {
        BigInteger scaled = new BigInteger(prime) << (64 * root);
        BigInteger lo = 0, hi = BigInteger.One << (64 * 2 + 8);
        while (lo < hi)
        {
            BigInteger mid = (lo + hi + 1) >> 1;
            if (BigInteger.Pow(mid, root) <= scaled)
            {
                lo = mid;
            }
            else
            {
                hi = mid - 1;
            }
        }

        return (ulong)(lo & ulong.MaxValue);
    }

    private static int[] FirstPrimes(int count)
    {
        var list = new List<int>();
        for (int c = 2; list.Count < count; c++)
        {
            if (list.All(p => c % p != 0))
            {
                list.Add(c);
            }
        }

        return [.. list];
    }

    private static ulong[] K512 { get; } = Enumerable.Range(0, 80).Select(i => Frac64(Primes[i], 3)).ToArray();

    private static ulong[] IvSha512 { get; } = Enumerable.Range(0, 8).Select(i => Frac64(Primes[i], 2)).ToArray();

    // SHA-224's initial value: the second 32 bits of the fractional parts of the square roots of the 9th to 16th primes.
    private static uint[] IvSha224 { get; } = Enumerable.Range(8, 8).Select(i => (uint)Frac64(Primes[i], 2)).ToArray();

    private static uint[] K256 { get; } = K512.Take(64).Select(k => (uint)(k >> 32)).ToArray();

    private static ulong Rotr(ulong x, int n) => (x >> n) | (x << (64 - n));

    private static uint Rotr(uint x, int n) => (x >> n) | (x << (32 - n));

    private static byte[] Pad(byte[] message, int block, int lengthBytes)
    {
        int total = message.Length + 1 + lengthBytes;
        int padded = (total + block - 1) / block * block;
        byte[] data = new byte[padded];
        message.CopyTo(data, 0);
        data[message.Length] = 0x80;
        ulong bits = (ulong)message.Length * 8;
        for (int i = 0; i < 8; i++)
        {
            data[padded - 1 - i] = (byte)(bits >> (8 * i));
        }

        return data;
    }

    private static byte[] Sha512Core(ulong[] iv, byte[] message, int outLen)
    {
        byte[] data = Pad(message, 128, 16);
        ulong[] h = (ulong[])iv.Clone();
        var w = new ulong[80];
        for (int off = 0; off < data.Length; off += 128)
        {
            for (int t = 0; t < 16; t++)
            {
                w[t] = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(data.AsSpan(off + 8 * t));
            }

            for (int t = 16; t < 80; t++)
            {
                ulong s0 = Rotr(w[t - 15], 1) ^ Rotr(w[t - 15], 8) ^ (w[t - 15] >> 7);
                ulong s1 = Rotr(w[t - 2], 19) ^ Rotr(w[t - 2], 61) ^ (w[t - 2] >> 6);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }

            ulong a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int t = 0; t < 80; t++)
            {
                ulong t1 = hh + (Rotr(e, 14) ^ Rotr(e, 18) ^ Rotr(e, 41)) + ((e & f) ^ (~e & g)) + K512[t] + w[t];
                ulong t2 = (Rotr(a, 28) ^ Rotr(a, 34) ^ Rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
                hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }

            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        byte[] all = new byte[64];
        for (int i = 0; i < 8; i++)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(all.AsSpan(8 * i), h[i]);
        }

        return all[..outLen];
    }

    private static byte[] Sha256Core(uint[] iv, byte[] message, int outLen)
    {
        byte[] data = Pad(message, 64, 8);
        uint[] h = (uint[])iv.Clone();
        var w = new uint[64];
        for (int off = 0; off < data.Length; off += 64)
        {
            for (int t = 0; t < 16; t++)
            {
                w[t] = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(off + 4 * t));
            }

            for (int t = 16; t < 64; t++)
            {
                uint s0 = Rotr(w[t - 15], 7) ^ Rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
                uint s1 = Rotr(w[t - 2], 17) ^ Rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }

            uint a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int t = 0; t < 64; t++)
            {
                uint t1 = hh + (Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[t] + w[t];
                uint t2 = (Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
                hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }

            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }

        byte[] all = new byte[32];
        for (int i = 0; i < 8; i++)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(all.AsSpan(4 * i), h[i]);
        }

        return all[..outLen];
    }

    // FIPS 180-4 section 5.3.6: the SHA-512/t initial value is SHA-512 (with its IV xor a5a5...) of the text "SHA-512/t".
    private static ulong[] IvSha512T(int t)
    {
        ulong[] iv = IvSha512.Select(x => x ^ 0xa5a5a5a5a5a5a5a5UL).ToArray();
        byte[] h = Sha512Core(iv, System.Text.Encoding.ASCII.GetBytes($"SHA-512/{t}"), 64);
        var result = new ulong[8];
        for (int i = 0; i < 8; i++)
        {
            result[i] = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(h.AsSpan(8 * i));
        }

        return result;
    }

    public static byte[] Sha224(byte[] m) => Sha256Core(IvSha224, m, 28);

    public static byte[] Sha512T224(byte[] m) => Sha512Core(IvSha512T(224), m, 28);

    public static byte[] Sha512T256(byte[] m) => Sha512Core(IvSha512T(256), m, 32);

    /// <summary>Checks the derived constants and the two cores against the platform's SHA-256 and SHA-512 on a few lengths.</summary>
    public static bool SelfCheck()
    {
        uint[] iv256 = Enumerable.Range(0, 8).Select(i => (uint)(Frac64(Primes[i], 2) >> 32)).ToArray();
        foreach (int len in new[] { 0, 3, 55, 56, 64, 111, 112, 128, 300 })
        {
            byte[] m = Enumerable.Range(0, len).Select(i => (byte)(i * 7 + 1)).ToArray();
            if (!Sha256Core(iv256, m, 32).AsSpan().SequenceEqual(SHA256.HashData(m)) ||
                !Sha512Core(IvSha512, m, 64).AsSpan().SequenceEqual(SHA512.HashData(m)))
            {
                return false;
            }
        }

        return true;
    }
}
