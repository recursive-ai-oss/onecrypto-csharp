using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>An XMSS or XMSS^MT parameter set in the form the algorithms use (RFC 8391 sections 5.2 to 5.4, NIST SP 800-208 section 5).</summary>
internal readonly struct XmssSet
{
    public const int MaxN = 64;
    public const int MaxLen = 131;

    public uint Code { get; init; }

    public bool MultiTree { get; init; }

    /// <summary>The security parameter n in bytes.</summary>
    public int N { get; init; }

    /// <summary>The length of the domain-separation prefix toByte(x, padding) in front of every hash input.</summary>
    public int Padding { get; init; }

    public HbsHash.Kind Kind { get; init; }

    /// <summary>The total tree height h.</summary>
    public int H { get; init; }

    /// <summary>The number of layers d (1 for XMSS).</summary>
    public int D { get; init; }

    /// <summary>The height of one tree, h / d.</summary>
    public int TreeHeight => H / D;

    /// <summary>WOTS+ chains: len = len1 + len2 with w = 16 (RFC 8391 section 3.1.1).</summary>
    public int Len => (2 * N) + 3;

    /// <summary>The width of the leaf index in a signature: 4 bytes for XMSS, ceil(h / 8) for XMSS^MT (RFC 8391 sections 4.1.8, 4.2.3).</summary>
    public int IndexBytes => MultiTree ? (H + 7) / 8 : 4;

    public HbsHash Hash => new(Kind, N);

    public int PublicKeySize => 4 + (2 * N);

    public int SignatureSize => IndexBytes + N + (D * (Len + TreeHeight) * N);

    // Families in registry order: SHA-256, SHA-512, SHAKE128 (n = 32), SHAKE256 (n = 64), then the SP 800-208 sets SHA-256/192,
    // SHAKE256 with n = 32 and SHAKE256 with n = 24.
    private static void Family(int family, out HbsHash.Kind kind, out int n, out int padding)
    {
        switch (family)
        {
            case 0:
                (kind, n, padding) = (HbsHash.Kind.Sha256, 32, 32);
                break;
            case 1:
                (kind, n, padding) = (HbsHash.Kind.Sha512, 64, 64);
                break;
            case 2:
                (kind, n, padding) = (HbsHash.Kind.Shake128, 32, 32);
                break;
            case 3:
                (kind, n, padding) = (HbsHash.Kind.Shake256, 64, 64);
                break;
            case 4:
                (kind, n, padding) = (HbsHash.Kind.Sha256, 24, 4);
                break;
            case 5:
                (kind, n, padding) = (HbsHash.Kind.Shake256, 32, 32);
                break;
            default:
                (kind, n, padding) = (HbsHash.Kind.Shake256, 24, 4);
                break;
        }
    }

    public static bool TryGetXmss(uint code, out XmssSet set)
    {
        set = default;
        if (code is < 1 or > 21)
        {
            return false;
        }

        Family((int)(code - 1) / 3, out HbsHash.Kind kind, out int n, out int padding);
        int[] heights = [10, 16, 20];
        set = new XmssSet { Code = code, MultiTree = false, N = n, Padding = padding, Kind = kind, H = heights[(code - 1) % 3], D = 1 };
        return true;
    }

    public static bool TryGetXmssMt(uint code, out XmssSet set)
    {
        set = default;
        if (code is < 1 or > 56)
        {
            return false;
        }

        Family((int)(code - 1) / 8, out HbsHash.Kind kind, out int n, out int padding);
        (int h, int d)[] shapes = [(20, 2), (20, 4), (40, 2), (40, 4), (40, 8), (60, 3), (60, 6), (60, 12)];
        (int h, int d) = shapes[(code - 1) % 8];
        set = new XmssSet { Code = code, MultiTree = true, N = n, Padding = padding, Kind = kind, H = h, D = d };
        return true;
    }
}

/// <summary>The keyed hash functions F, H, H_msg, PRF and PRFkeygen of RFC 8391 section 5.1 and SP 800-208 section 5: Hash(toByte(x, padding) || KEY || M).</summary>
internal static class XmssHash
{
    private const byte FunctionF = 0;
    private const byte FunctionH = 1;
    private const byte FunctionHmsg = 2;
    private const byte FunctionPrf = 3;
    private const byte FunctionPrfKeygen = 4;

    private static void Keyed(in XmssSet s, byte function, ReadOnlySpan<byte> key, ReadOnlySpan<byte> m, Span<byte> output)
    {
        Span<byte> head = stackalloc byte[XmssSet.MaxN + (3 * XmssSet.MaxN)]; // fixed small buffer: padding plus a key of at most 3n
        head[..s.Padding].Clear();
        head[s.Padding - 1] = function;
        key.CopyTo(head[s.Padding..]);
        s.Hash.Hash(head[..(s.Padding + key.Length)], m, output);
    }

    public static void F(in XmssSet s, ReadOnlySpan<byte> key, ReadOnlySpan<byte> m, Span<byte> output) => Keyed(s, FunctionF, key, m, output);

    public static void H(in XmssSet s, ReadOnlySpan<byte> key, ReadOnlySpan<byte> m, Span<byte> output) => Keyed(s, FunctionH, key, m, output);

    public static void HMsg(in XmssSet s, ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> output) => Keyed(s, FunctionHmsg, key, message, output);

    public static void Prf(in XmssSet s, ReadOnlySpan<byte> key, ReadOnlySpan<byte> m, Span<byte> output) => Keyed(s, FunctionPrf, key, m, output);

    public static void PrfKeygen(in XmssSet s, ReadOnlySpan<byte> key, ReadOnlySpan<byte> m, Span<byte> output) => Keyed(s, FunctionPrfKeygen, key, m, output);

    /// <summary>PRF(SEED, ADRS): the key or bitmask for one hash call (RFC 8391 section 2.5).</summary>
    public static void PrfAddress(in XmssSet s, ReadOnlySpan<byte> seed, ReadOnlySpan<uint> adrs, Span<byte> output)
    {
        Span<byte> a = stackalloc byte[32]; // fixed small buffer
        Adrs.Write(adrs, a);
        Prf(s, seed, a, output);
    }

    /// <summary>RAND_HASH (RFC 8391 algorithm 7): H(KEY, (LEFT xor BM_0) || (RIGHT xor BM_1)) with KEY, BM_0 and BM_1 from the address.</summary>
    public static void RandHash(in XmssSet s, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, ReadOnlySpan<byte> seed, Span<uint> adrs, Span<byte> output)
    {
        int n = s.N;
        Span<byte> key = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        Span<byte> input = stackalloc byte[2 * XmssSet.MaxN]; // fixed small buffer
        Span<byte> mask = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        adrs[7] = 0;
        PrfAddress(s, seed, adrs, key);
        adrs[7] = 1;
        PrfAddress(s, seed, adrs, mask);
        for (int i = 0; i < n; i++)
        {
            input[i] = (byte)(left[i] ^ mask[i]);
        }

        adrs[7] = 2;
        PrfAddress(s, seed, adrs, mask);
        for (int i = 0; i < n; i++)
        {
            input[n + i] = (byte)(right[i] ^ mask[i]);
        }

        H(s, key[..n], input[..(2 * n)], output);
    }
}

/// <summary>The 32-byte hash function address of RFC 8391 section 2.5 as eight 32-bit words: layer, tree (2 words), type, then four type-specific words.</summary>
internal static class Adrs
{
    public const uint TypeOts = 0;
    public const uint TypeLTree = 1;
    public const uint TypeTree = 2;

    public static void Reset(Span<uint> a, uint layer, ulong tree)
    {
        a.Clear();
        a[0] = layer;
        a[1] = (uint)(tree >> 32);
        a[2] = (uint)tree;
    }

    // Whenever the type changes, every following word is cleared (RFC 8391 section 2.5).
    public static void SetType(Span<uint> a, uint type)
    {
        a[3] = type;
        a[4] = 0;
        a[5] = 0;
        a[6] = 0;
        a[7] = 0;
    }

    public static void Write(ReadOnlySpan<uint> a, Span<byte> bytes)
    {
        for (int i = 0; i < 8; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(bytes[(4 * i)..], a[i]);
        }
    }
}

/// <summary>WOTS+ (RFC 8391 section 3.1) with w = 16, and the L-tree that compresses a WOTS+ public key to one leaf (section 4.1.5).</summary>
internal static class Wots
{
    // The base-16 digits of M' followed by the checksum digits (RFC 8391 algorithms 1, 5 and 6 with w = 16).
    private static void Digits(in XmssSet s, ReadOnlySpan<byte> message, Span<byte> digits)
    {
        int csum = 0;
        for (int i = 0; i < s.N; i++)
        {
            digits[2 * i] = (byte)(message[i] >> 4);
            digits[(2 * i) + 1] = (byte)(message[i] & 15);
            csum += (15 - digits[2 * i]) + (15 - digits[(2 * i) + 1]);
        }

        // The checksum is shifted left by 4 so that its 12 bits fill the top of two bytes, then read as three base-16 digits.
        csum <<= 4;
        int len1 = 2 * s.N;
        digits[len1] = (byte)((csum >> 12) & 15);
        digits[len1 + 1] = (byte)((csum >> 8) & 15);
        digits[len1 + 2] = (byte)((csum >> 4) & 15);
    }

    // Iterates F `steps` times from position `start` on x (RFC 8391 algorithm 2): the key and bitmask of each step come from the address.
    [MethodImpl(MethodImplOptions.NoInlining)] // kept separate so the compiled code can be inspected for secret-dependent branches
    public static void Chain(in XmssSet s, Span<byte> x, int start, int steps, ReadOnlySpan<byte> seed, Span<uint> adrs)
    {
        int n = s.N;
        Span<byte> key = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        Span<byte> mask = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        Span<byte> t = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        for (int k = start; k < start + steps; k++)
        {
            adrs[6] = (uint)k;
            adrs[7] = 0;
            XmssHash.PrfAddress(s, seed, adrs, key);
            adrs[7] = 1;
            XmssHash.PrfAddress(s, seed, adrs, mask);
            for (int i = 0; i < n; i++)
            {
                t[i] = (byte)(x[i] ^ mask[i]);
            }

            XmssHash.F(s, key[..n], t[..n], x);
        }

        CryptographicOperations.ZeroMemory(t);
    }

    // sk[i] = PRFkeygen(S_XMSS, SEED || ADRS) (SP 800-208 section 7.2.1, algorithm 10').
    [MethodImpl(MethodImplOptions.NoInlining)] // kept separate so the compiled code can be inspected for secret-dependent branches
    private static void PrivateElement(in XmssSet s, ReadOnlySpan<byte> secretSeed, ReadOnlySpan<byte> seed, Span<uint> adrs, int chain, Span<byte> destination)
    {
        Span<byte> m = stackalloc byte[XmssSet.MaxN + 32]; // fixed small buffer
        seed[..s.N].CopyTo(m);
        adrs[5] = (uint)chain;
        adrs[6] = 0;
        adrs[7] = 0;
        Adrs.Write(adrs, m[s.N..]);
        XmssHash.PrfKeygen(s, secretSeed[..s.N], m[..(s.N + 32)], destination);
    }

    /// <summary>The WOTS+ public key (len values of n bytes) of the key pair at the OTS address already set in <paramref name="adrs"/> (RFC 8391 algorithm 4).</summary>
    public static void PublicKey(in XmssSet s, ReadOnlySpan<byte> secretSeed, ReadOnlySpan<byte> seed, Span<uint> adrs, Span<byte> pk)
    {
        for (int i = 0; i < s.Len; i++)
        {
            Span<byte> x = pk.Slice(i * s.N, s.N);
            PrivateElement(s, secretSeed, seed, adrs, i, x);
            Chain(s, x, 0, 15, seed, adrs);
        }
    }

    /// <summary>Signs the n-byte <paramref name="message"/> with the key pair at the address (RFC 8391 algorithm 5).</summary>
    public static void Sign(in XmssSet s, ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretSeed, ReadOnlySpan<byte> seed, Span<uint> adrs, Span<byte> signature)
    {
        Span<byte> digits = stackalloc byte[XmssSet.MaxLen]; // fixed small buffer
        Digits(s, message, digits);
        for (int i = 0; i < s.Len; i++)
        {
            Span<byte> x = signature.Slice(i * s.N, s.N);
            PrivateElement(s, secretSeed, seed, adrs, i, x);
            Chain(s, x, 0, digits[i], seed, adrs);
        }
    }

    /// <summary>The public key a signature implies (RFC 8391 algorithm 6).</summary>
    public static void PublicKeyFromSignature(in XmssSet s, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> message, ReadOnlySpan<byte> seed, Span<uint> adrs, Span<byte> pk)
    {
        Span<byte> digits = stackalloc byte[XmssSet.MaxLen]; // fixed small buffer
        Digits(s, message, digits);
        for (int i = 0; i < s.Len; i++)
        {
            Span<byte> x = pk.Slice(i * s.N, s.N);
            signature.Slice(i * s.N, s.N).CopyTo(x);
            adrs[5] = (uint)i;
            Chain(s, x, digits[i], 15 - digits[i], seed, adrs);
        }
    }

    /// <summary>Compresses a WOTS+ public key to one n-byte node in place with the unbalanced L-tree (RFC 8391 algorithm 8). The address has type L-tree and the leaf index set.</summary>
    public static void LTree(in XmssSet s, Span<byte> pk, ReadOnlySpan<byte> seed, Span<uint> adrs)
    {
        int n = s.N;
        int length = s.Len;
        adrs[5] = 0;
        Span<byte> node = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        while (length > 1)
        {
            for (int i = 0; i < length / 2; i++)
            {
                adrs[6] = (uint)i;
                XmssHash.RandHash(s, pk.Slice(2 * i * n, n), pk.Slice(((2 * i) + 1) * n, n), seed, adrs, node);
                node[..n].CopyTo(pk.Slice(i * n, n));
            }

            if ((length & 1) == 1)
            {
                pk.Slice((length - 1) * n, n).CopyTo(pk.Slice(length / 2 * n, n));
            }

            length = (length + 1) / 2;
            adrs[5]++;
        }
    }

    /// <summary>The root a signature implies when it is a tree signature (RFC 8391 algorithm 13). The address carries the layer and tree.</summary>
    public static void RootFromSignature(in XmssSet s, int treeHeight, ulong leaf, ReadOnlySpan<byte> otsSignature, ReadOnlySpan<byte> auth, ReadOnlySpan<byte> message, ReadOnlySpan<byte> seed, Span<uint> adrs, Span<byte> root)
    {
        int n = s.N;
        Span<byte> pk = stackalloc byte[XmssSet.MaxLen * XmssSet.MaxN]; // bounded by the largest parameter set (8 KiB)
        pk = pk[..(s.Len * n)];
        Adrs.SetType(adrs, Adrs.TypeOts);
        adrs[4] = (uint)leaf;
        PublicKeyFromSignature(s, otsSignature, message, seed, adrs, pk);
        Adrs.SetType(adrs, Adrs.TypeLTree);
        adrs[4] = (uint)leaf;
        LTree(s, pk, seed, adrs);
        Span<byte> node = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        pk[..n].CopyTo(node);
        Adrs.SetType(adrs, Adrs.TypeTree);
        ulong index = leaf;
        for (int k = 0; k < treeHeight; k++)
        {
            adrs[5] = (uint)k;
            ReadOnlySpan<byte> sibling = auth.Slice(k * n, n);
            if (((leaf >> k) & 1) == 0)
            {
                index /= 2;
                adrs[6] = (uint)index;
                XmssHash.RandHash(s, node[..n], sibling, seed, adrs, node);
            }
            else
            {
                index = (index - 1) / 2;
                adrs[6] = (uint)index;
                XmssHash.RandHash(s, sibling, node[..n], seed, adrs, node);
            }
        }

        node[..n].CopyTo(root);
    }
}

/// <summary>One XMSS tree of a key (RFC 8391 section 4.1.6): leaves are the L-tree-compressed WOTS+ public keys, nodes are RAND_HASH.</summary>
internal sealed class XmssTreeScheme : IMerkleScheme
{
    private readonly XmssSet _set;
    private readonly byte[] _seed;
    private readonly PinnedSecret _secretSeed;
    private readonly uint _layer;
    private readonly ulong _tree;

    public XmssTreeScheme(XmssSet set, byte[] seed, PinnedSecret secretSeed, uint layer, ulong tree)
    {
        _set = set;
        _seed = seed;
        _secretSeed = secretSeed;
        _layer = layer;
        _tree = tree;
    }

    public int N => _set.N;

    public void Leaf(ulong index, Span<byte> destination)
    {
        Span<uint> adrs = stackalloc uint[8]; // fixed small buffer
        Span<byte> pk = stackalloc byte[XmssSet.MaxLen * XmssSet.MaxN]; // bounded by the largest parameter set (8 KiB)
        pk = pk[..(_set.Len * _set.N)];
        Adrs.Reset(adrs, _layer, _tree);
        adrs[4] = (uint)index;
        Wots.PublicKey(_set, _secretSeed.ReadOnlySpan, _seed, adrs, pk);
        Adrs.SetType(adrs, Adrs.TypeLTree);
        adrs[4] = (uint)index;
        Wots.LTree(_set, pk, _seed, adrs);
        pk[..N].CopyTo(destination);
    }

    public void Node(int height, ulong index, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
    {
        Span<uint> adrs = stackalloc uint[8]; // fixed small buffer
        Adrs.Reset(adrs, _layer, _tree);
        Adrs.SetType(adrs, Adrs.TypeTree);
        adrs[5] = (uint)(height - 1);
        adrs[6] = (uint)index;
        Span<byte> node = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        XmssHash.RandHash(_set, left, right, _seed, adrs, node);
        node[..N].CopyTo(destination);
    }
}

internal static class XmssVerifier
{
    // RFC 8391 algorithms 14 and 20 (XMSS and XMSS^MT verification). The set decides the framing; the public key is OID || root || SEED.
    public static bool Verify(bool multiTree, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length < 4)
        {
            return false;
        }

        uint code = BinaryPrimitives.ReadUInt32BigEndian(publicKey);
        XmssSet s;
        if (multiTree ? !XmssSet.TryGetXmssMt(code, out s) : !XmssSet.TryGetXmss(code, out s))
        {
            return false;
        }

        if (publicKey.Length != s.PublicKeySize || signature.Length != s.SignatureSize)
        {
            return false;
        }

        int n = s.N;
        ReadOnlySpan<byte> root = publicKey.Slice(4, n);
        ReadOnlySpan<byte> seed = publicKey.Slice(4 + n, n);

        ulong idx = 0;
        for (int i = 0; i < s.IndexBytes; i++)
        {
            idx = (idx << 8) | signature[i];
        }

        // The index must name a leaf of the whole tree; a larger value has no meaning (RFC 8391 section 4.2.3).
        if (s.H < 64 && idx >= (1UL << s.H))
        {
            return false;
        }

        ReadOnlySpan<byte> r = signature.Slice(s.IndexBytes, n);

        // M' = H_msg(r || root || toByte(idx, n), M)
        Span<byte> key = stackalloc byte[3 * XmssSet.MaxN]; // fixed small buffer
        r.CopyTo(key);
        root.CopyTo(key[n..]);
        Span<byte> counter = key.Slice(2 * n, n);
        counter.Clear();
        for (int i = 0; i < 8 && i < n; i++)
        {
            counter[n - 1 - i] = (byte)(idx >> (8 * i));
        }

        Span<byte> node = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        XmssHash.HMsg(s, key[..(3 * n)], message, node);

        int treeHeight = s.TreeHeight;
        int reduced = (s.Len + treeHeight) * n;
        ulong leaf = idx & ((1UL << treeHeight) - 1);
        ulong tree = idx >> treeHeight;
        Span<uint> adrs = stackalloc uint[8]; // fixed small buffer
        int offset = s.IndexBytes + n;
        for (int layer = 0; layer < s.D; layer++)
        {
            ReadOnlySpan<byte> part = signature.Slice(offset, reduced);
            Adrs.Reset(adrs, (uint)layer, tree);
            Wots.RootFromSignature(s, treeHeight, leaf, part[..(s.Len * n)], part[(s.Len * n)..], node[..n], seed, adrs, node);
            offset += reduced;
            leaf = tree & ((1UL << treeHeight) - 1);
            tree >>= treeHeight;
        }

        return CryptographicOperations.FixedTimeEquals(node[..n], root);
    }
}

/// <summary>
/// XMSS (RFC 8391 section 4.1): sizes and signature verification for single-tree keys. To sign, use <see cref="XmssPrivateKey"/>; for the
/// multi-tree variant see <see cref="XmssMt"/>.
/// </summary>
/// <remarks>
/// Verification works on public data only and is variable time. Lengths, the parameter-set code and the leaf index are checked
/// before any hashing; anything malformed is a plain <c>false</c>.
/// </remarks>
public static class Xmss
{
    /// <summary>The size of an XMSS public key (OID || root || SEED) for a parameter set, or -1 if the code is not defined.</summary>
    /// <param name="type">The parameter set.</param>
    public static int GetPublicKeySize(XmssType type) => XmssSet.TryGetXmss((uint)type, out XmssSet s) ? s.PublicKeySize : -1;

    /// <summary>The size of a signature (idx || r || WOTS+ signature || authentication path) for a parameter set, or -1 if the code is not defined.</summary>
    /// <param name="type">The parameter set.</param>
    public static int GetSignatureSize(XmssType type) => XmssSet.TryGetXmss((uint)type, out XmssSet s) ? s.SignatureSize : -1;

    /// <summary>Verifies an XMSS signature (RFC 8391 algorithm 14).</summary>
    /// <param name="publicKey">The public key: the 4-byte parameter-set code, the root node (n bytes) and the public seed (n bytes).</param>
    /// <param name="message">The signed message, any length.</param>
    /// <param name="signature">The signature, of exactly the size the parameter set gives.</param>
    /// <returns><c>true</c> only when the signature is well formed and valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        XmssVerifier.Verify(false, publicKey, message, signature);
}

/// <summary>
/// XMSS^MT (RFC 8391 section 4.2): sizes and signature verification for multi-tree keys, in which each of d layers of trees signs the
/// roots of the layer below. To sign, use <see cref="XmssMtPrivateKey"/>.
/// </summary>
/// <remarks>Verification works on public data only and is variable time; malformed input is a plain <c>false</c>.</remarks>
public static class XmssMt
{
    /// <summary>The size of an XMSS^MT public key (OID || root || SEED) for a parameter set, or -1 if the code is not defined.</summary>
    /// <param name="type">The parameter set.</param>
    public static int GetPublicKeySize(XmssMtType type) => XmssSet.TryGetXmssMt((uint)type, out XmssSet s) ? s.PublicKeySize : -1;

    /// <summary>The size of a signature (idx || r || d reduced tree signatures) for a parameter set, or -1 if the code is not defined.</summary>
    /// <param name="type">The parameter set.</param>
    public static int GetSignatureSize(XmssMtType type) => XmssSet.TryGetXmssMt((uint)type, out XmssSet s) ? s.SignatureSize : -1;

    /// <summary>Verifies an XMSS^MT signature (RFC 8391 algorithm 20).</summary>
    /// <param name="publicKey">The public key: the 4-byte parameter-set code, the root node (n bytes) and the public seed (n bytes).</param>
    /// <param name="message">The signed message, any length.</param>
    /// <param name="signature">The signature, of exactly the size the parameter set gives.</param>
    /// <returns><c>true</c> only when the signature is well formed and valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        XmssVerifier.Verify(true, publicKey, message, signature);
}
