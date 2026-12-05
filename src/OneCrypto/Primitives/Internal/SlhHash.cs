using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// The hash function address ADRS (FIPS 205 section 4.2): a 32-byte structure, kept as fields and written out big-endian on demand.
/// The three trailing words mean different things per type: key pair, chain or tree height, hash or tree index.
/// </summary>
internal struct SlhAdrs
{
    // Address types, section 4.2.
    public const uint WotsHash = 0;
    public const uint WotsPk = 1;
    public const uint Tree = 2;
    public const uint ForsTree = 3;
    public const uint ForsRoots = 4;
    public const uint WotsPrf = 5;
    public const uint ForsPrf = 6;

    public uint Layer;
    public ulong TreeAddress; // the field is 96 bits wide but no standardised set needs more than 64
    public uint Type;
    public uint W1; // key pair address
    public uint W2; // chain address or tree height
    public uint W3; // hash address or tree index

    /// <summary>Sets the type and clears the three trailing words, as FIPS 205 says setType does.</summary>
    public void SetType(uint type)
    {
        Type = type;
        W1 = 0;
        W2 = 0;
        W3 = 0;
    }

    /// <summary>The full 32-byte form used by SHAKE.</summary>
    public readonly void Write32(Span<byte> d)
    {
        BinaryPrimitives.WriteUInt32BigEndian(d, Layer);
        BinaryPrimitives.WriteUInt32BigEndian(d[4..], 0);
        BinaryPrimitives.WriteUInt64BigEndian(d[8..], TreeAddress);
        BinaryPrimitives.WriteUInt32BigEndian(d[16..], Type);
        BinaryPrimitives.WriteUInt32BigEndian(d[20..], W1);
        BinaryPrimitives.WriteUInt32BigEndian(d[24..], W2);
        BinaryPrimitives.WriteUInt32BigEndian(d[28..], W3);
    }

    /// <summary>The compressed 22-byte form ADRSc used by SHA-2 (section 11.2): one byte of layer, eight of tree address, one of type.</summary>
    public readonly void Write22(Span<byte> d)
    {
        d[0] = (byte)Layer;
        BinaryPrimitives.WriteUInt64BigEndian(d[1..], TreeAddress);
        d[9] = (byte)Type;
        BinaryPrimitives.WriteUInt32BigEndian(d[10..], W1);
        BinaryPrimitives.WriteUInt32BigEndian(d[14..], W2);
        BinaryPrimitives.WriteUInt32BigEndian(d[18..], W3);
    }
}

/// <summary>
/// The tweakable hash functions F, H and T_l, the PRF and the message functions PRF_msg and H_msg for one key (FIPS 205 sections 11.1
/// and 11.2), with the key's PK.seed and, when signing or generating, SK.seed. SHAKE comes from the managed Keccak; SHA-2 from the
/// platform. Nothing here branches on secret data: the SK.seed only ever enters a hash input.
/// </summary>
internal readonly ref struct SlhCtx
{
    private const int Sha256Block = 64;
    private const int Sha512Block = 128;

    public readonly SlhParams P;
    public readonly ReadOnlySpan<byte> PkSeed;
    public readonly ReadOnlySpan<byte> SkSeed;

    public SlhCtx(SlhParams p, ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> skSeed)
    {
        P = p;
        PkSeed = pkSeed;
        SkSeed = skSeed;
    }

    /// <summary>F: one WOTS+ chain step or one FORS leaf (sections 11.1 and 11.2). Output may alias <paramref name="m"/>.</summary>
    public void F(in SlhAdrs adrs, ReadOnlySpan<byte> m, Span<byte> output)
    {
        if (P.Shake)
        {
            Span<byte> a = stackalloc byte[32]; // fixed small buffer
            adrs.Write32(a);
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, output[..P.N], PkSeed, a, m);
            return;
        }

        Sha2Tweak(false, adrs, m, default, output, secret: true); // chain inputs can be secret WOTS+ elements
    }

    /// <summary>H: two child nodes to a parent. Output may alias either input.</summary>
    public void H(in SlhAdrs adrs, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> output)
    {
        if (P.Shake)
        {
            Span<byte> a = stackalloc byte[32]; // fixed small buffer
            adrs.Write32(a);
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, output[..P.N], PkSeed, a, left, right);
            return;
        }

        Sha2Tweak(P.Sha512ForHAndT, adrs, left, right, output);
    }

    /// <summary>T_l: compresses l values of n bytes (the WOTS+ public key, the FORS roots).</summary>
    public void Tl(in SlhAdrs adrs, ReadOnlySpan<byte> m, Span<byte> output)
    {
        if (P.Shake)
        {
            Span<byte> a = stackalloc byte[32]; // fixed small buffer
            adrs.Write32(a);
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, output[..P.N], PkSeed, a, m);
            return;
        }

        // Largest input: padding (128) + ADRSc (22) + 67 values of 32 bytes.
        Span<byte> buf = stackalloc byte[Sha512Block + 22 + SlhParams.MaxLen * SlhParams.MaxN]; // fixed small buffer
        Sha2Tweak(P.Sha512ForHAndT, adrs, m, default, output, buf);
    }

    /// <summary>PRF: derives a secret value (a WOTS+ or FORS secret element) from SK.seed and the address.</summary>
    public void Prf(in SlhAdrs adrs, Span<byte> output)
    {
        int n = P.N;
        if (P.Shake)
        {
            Span<byte> a = stackalloc byte[32]; // fixed small buffer
            adrs.Write32(a);
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, output[..n], PkSeed, a, SkSeed);
            return;
        }

        // The PRF always uses SHA-256 (section 11.2.1 and 11.2.2).
        Span<byte> buf = stackalloc byte[Sha512Block + 22 + SlhParams.MaxN]; // fixed small buffer
        Sha2Tweak(false, adrs, SkSeed, default, output, buf, secret: true);
    }

    private void Sha2Tweak(bool sha512, in SlhAdrs adrs, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> output, bool secret = false) =>
        Sha2Tweak(sha512, adrs, a, b, output, stackalloc byte[Sha512Block + 22 + 2 * SlhParams.MaxN], secret);

    // PK.seed || toByte(0, block - n) || ADRSc || M, hashed and cut to n bytes (section 11.2). The padding makes the seed fill one
    // whole hash block, which is what lets an implementation with access to the compression function reuse the state.
    private void Sha2Tweak(bool sha512, in SlhAdrs adrs, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> output, Span<byte> buf, bool secret = false)
    {
        int n = P.N;
        int block = sha512 ? Sha512Block : Sha256Block;
        // The padding must be zero whatever the buffer held before.
        buf[n..block].Clear();
        PkSeed.CopyTo(buf);
        adrs.Write22(buf[block..]);
        int pos = block + 22;
        a.CopyTo(buf[pos..]);
        pos += a.Length;
        b.CopyTo(buf[pos..]);
        pos += b.Length;
        Span<byte> digest = stackalloc byte[64]; // fixed small buffer
        if (sha512)
        {
            SHA512.HashData(buf[..pos], digest);
        }
        else
        {
            SHA256.HashData(buf[..pos], digest);
        }

        digest[..n].CopyTo(output);
        if (secret)
        {
            // Only the PRF call puts SK.seed in the buffer; the other tweaks hash public values.
            CryptographicOperations.ZeroMemory(buf);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    /// <summary>PRF_msg: the randomiser R from SK.prf, the per-signature random bytes and the message (sections 11.1 and 11.2).</summary>
    public void PrfMsg(ReadOnlySpan<byte> skPrf, ReadOnlySpan<byte> optRand, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, Span<byte> r)
    {
        int n = P.N;
        if (P.Shake)
        {
            Span<byte> head = stackalloc byte[2 * SlhParams.MaxN]; // fixed small buffer
            skPrf.CopyTo(head);
            optRand.CopyTo(head[n..]);
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, r[..n], head[..(2 * n)], prefix, message);
            CryptographicOperations.ZeroMemory(head);
            return;
        }

        // HMAC-SHA-256 for category 1, HMAC-SHA-512 for categories 3 and 5, cut to n bytes.
        int total = optRand.Length + prefix.Length + message.Length;
        byte[]? rented = null;
        Span<byte> data = total <= 1024 ? stackalloc byte[1024] : (rented = ArrayPool<byte>.Shared.Rent(total));
        optRand.CopyTo(data);
        prefix.CopyTo(data[optRand.Length..]);
        message.CopyTo(data[(optRand.Length + prefix.Length)..]);
        Span<byte> mac = stackalloc byte[64]; // fixed small buffer
        if (P.Sha512ForHAndT)
        {
            HMACSHA512.HashData(skPrf, data[..total], mac);
        }
        else
        {
            HMACSHA256.HashData(skPrf, data[..total], mac);
        }

        mac[..n].CopyTo(r);
        if (rented is not null)
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>H_msg: the (m-byte) digest that selects the FORS leaves, the hypertree and the leaf (sections 11.1 and 11.2).</summary>
    public void HMsg(ReadOnlySpan<byte> r, ReadOnlySpan<byte> pkRoot, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, Span<byte> digest)
    {
        int n = P.N;
        Span<byte> head = stackalloc byte[3 * SlhParams.MaxN]; // R || PK.seed || PK.root; fixed small buffer
        r[..n].CopyTo(head);
        PkSeed[..n].CopyTo(head[n..]);
        pkRoot[..n].CopyTo(head[(2 * n)..]);
        head = head[..(3 * n)];
        if (P.Shake)
        {
            Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, digest[..P.M], head, prefix, message);
            return;
        }

        // MGF1 over SHA-256 (category 1) or SHA-512 (3 and 5) seeded with R || PK.seed || Hash(R || PK.seed || PK.root || M),
        // section 11.2.1 and 11.2.2, with the standard 4-byte big-endian counter of MGF1.
        bool big = P.Sha512ForHAndT;
        int hashLen = big ? 64 : 32;
        int total = head.Length + prefix.Length + message.Length;
        byte[]? rented = null;
        Span<byte> data = total <= 1024 ? stackalloc byte[1024] : (rented = ArrayPool<byte>.Shared.Rent(total));
        head.CopyTo(data);
        prefix.CopyTo(data[head.Length..]);
        message.CopyTo(data[(head.Length + prefix.Length)..]);
        Span<byte> seed = stackalloc byte[2 * SlhParams.MaxN + 64 + 4]; // fixed small buffer
        r[..n].CopyTo(seed);
        PkSeed[..n].CopyTo(seed[n..]);
        Span<byte> inner = seed.Slice(2 * n, hashLen);
        if (big)
        {
            SHA512.HashData(data[..total], inner);
        }
        else
        {
            SHA256.HashData(data[..total], inner);
        }

        if (rented is not null)
        {
            ArrayPool<byte>.Shared.Return(rented);
        }

        int seedLen = 2 * n + hashLen;
        Span<byte> block = stackalloc byte[64]; // fixed small buffer
        for (int done = 0, counter = 0; done < P.M; counter++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(seed[seedLen..], (uint)counter);
            if (big)
            {
                SHA512.HashData(seed[..(seedLen + 4)], block);
            }
            else
            {
                SHA256.HashData(seed[..(seedLen + 4)], block);
            }

            int take = Math.Min(hashLen, P.M - done);
            block[..take].CopyTo(digest[done..]);
            done += take;
        }
    }
}
