using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// The building blocks of SLH-DSA, written to follow FIPS 205 section by section: WOTS+ (section 5), the XMSS tree (6), the
/// hypertree (7), FORS (8) and the internal sign, verify and key generation algorithms (9). Which hashes run, and in what
/// order, depends only on public values (the message digest and the tree address); secret values flow only into hash inputs.
/// </summary>
internal static class SlhCore
{
    // ---- base_2^b (section 4.4, Algorithm 4) -------------------------------------------------------------------------

    /// <summary>cuts the bytes of <paramref name="x"/> into <paramref name="output"/>.Length digits of b bits, high bits first.</summary>
    internal static void Base2b(ReadOnlySpan<byte> x, int b, Span<uint> output)
    {
        int index = 0;
        int bits = 0;
        uint total = 0;
        uint mask = (1u << b) - 1;
        for (int o = 0; o < output.Length; o++)
        {
            while (bits < b)
            {
                total = (total << 8) + x[index];
                index++;
                bits += 8;
            }

            bits -= b;
            output[o] = (total >> bits) & mask;
        }
    }

    // ---- WOTS+ (section 5) -------------------------------------------------------------------------------------------

    /// <summary><paramref name="x"/> (n bytes, updated in place) advanced from step <paramref name="start"/> by <paramref name="steps"/> applications of F.</summary>
    private static void Chain(in SlhCtx c, Span<byte> x, int start, int steps, ref SlhAdrs adrs)
    {
        for (int j = start; j < start + steps; j++)
        {
            adrs.W3 = (uint)j;
            c.F(adrs, x, x);
        }
    }

    // The message digits of the WOTS+ signature: len1 base-16 digits of the message, then the base-16 checksum (section 5.2).
    private static void MessageDigits(SlhParams p, ReadOnlySpan<byte> m, Span<int> digits)
    {
        int len1 = 2 * p.N;
        int csum = 0;
        for (int i = 0; i < len1; i++)
        {
            int d = (m[i >> 1] >> (4 * (1 - (i & 1)))) & 15;
            digits[i] = d;
            csum += 15 - d;
        }

        // Algorithm 7 (section 5.2) checksum: shift left by (8 - (len2 * lg w) % 8) % 8 = 4 so the three checksum digits fill two bytes.
        csum <<= 4;
        digits[len1] = (csum >> 12) & 15;
        digits[len1 + 1] = (csum >> 8) & 15;
        digits[len1 + 2] = (csum >> 4) & 15;
    }

    /// <summary>the WOTS+ public key for the key pair addressed by <paramref name="adrs"/> (type WOTS_HASH, key pair set).</summary>
    private static void WotsPkGen(in SlhCtx c, ref SlhAdrs adrs, Span<byte> pk)
    {
        SlhParams p = c.P;
        int n = p.N;
        Span<byte> tmp = stackalloc byte[SlhParams.MaxLen * SlhParams.MaxN]; // fixed small buffer
        tmp = tmp[..(p.Len * n)];
        SlhAdrs skAdrs = adrs;
        skAdrs.SetType(SlhAdrs.WotsPrf);
        skAdrs.W1 = adrs.W1;
        for (int i = 0; i < p.Len; i++)
        {
            skAdrs.W2 = (uint)i;
            Span<byte> t = tmp.Slice(i * n, n);
            c.Prf(skAdrs, t);
            adrs.W2 = (uint)i;
            Chain(c, t, 0, 15, ref adrs);
        }

        SlhAdrs pkAdrs = adrs;
        pkAdrs.SetType(SlhAdrs.WotsPk);
        pkAdrs.W1 = adrs.W1;
        c.Tl(pkAdrs, tmp, pk);
        CryptographicOperations.ZeroMemory(tmp);
    }

    /// <summary>signs an n-byte message with the WOTS+ key pair addressed by <paramref name="adrs"/>.</summary>
    private static void WotsSign(in SlhCtx c, ReadOnlySpan<byte> m, ref SlhAdrs adrs, Span<byte> sig)
    {
        SlhParams p = c.P;
        int n = p.N;
        Span<int> digits = stackalloc int[SlhParams.MaxLen]; // fixed small buffer
        MessageDigits(p, m, digits);
        SlhAdrs skAdrs = adrs;
        skAdrs.SetType(SlhAdrs.WotsPrf);
        skAdrs.W1 = adrs.W1;
        for (int i = 0; i < p.Len; i++)
        {
            skAdrs.W2 = (uint)i;
            Span<byte> s = sig.Slice(i * n, n);
            c.Prf(skAdrs, s);
            adrs.W2 = (uint)i;
            Chain(c, s, 0, digits[i], ref adrs);
        }
    }

    /// <summary>the public key a WOTS+ signature implies for the message.</summary>
    private static void WotsPkFromSig(in SlhCtx c, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> m, ref SlhAdrs adrs, Span<byte> pk)
    {
        SlhParams p = c.P;
        int n = p.N;
        Span<int> digits = stackalloc int[SlhParams.MaxLen]; // fixed small buffer
        MessageDigits(p, m, digits);
        Span<byte> tmp = stackalloc byte[SlhParams.MaxLen * SlhParams.MaxN]; // fixed small buffer
        tmp = tmp[..(p.Len * n)];
        for (int i = 0; i < p.Len; i++)
        {
            adrs.W2 = (uint)i;
            Span<byte> t = tmp.Slice(i * n, n);
            sig.Slice(i * n, n).CopyTo(t);
            Chain(c, t, digits[i], 15 - digits[i], ref adrs);
        }

        SlhAdrs pkAdrs = adrs;
        pkAdrs.SetType(SlhAdrs.WotsPk);
        pkAdrs.W1 = adrs.W1;
        c.Tl(pkAdrs, tmp, pk);
    }

    // ---- XMSS (section 6) --------------------------------------------------------------------------------------------

    /// <summary>the node at height <paramref name="z"/>, index <paramref name="i"/> of the XMSS tree at the layer and tree in <paramref name="adrs"/>.</summary>
    private static void XmssNode(in SlhCtx c, uint i, int z, ref SlhAdrs adrs, Span<byte> node)
    {
        int n = c.P.N;
        if (z == 0)
        {
            adrs.SetType(SlhAdrs.WotsHash);
            adrs.W1 = i;
            WotsPkGen(c, ref adrs, node);
            return;
        }

        Span<byte> two = stackalloc byte[2 * SlhParams.MaxN]; // fixed small buffer
        XmssNode(c, 2 * i, z - 1, ref adrs, two[..n]);
        XmssNode(c, 2 * i + 1, z - 1, ref adrs, two.Slice(n, n));
        adrs.SetType(SlhAdrs.Tree);
        adrs.W2 = (uint)z;
        adrs.W3 = i;
        c.H(adrs, two[..n], two.Slice(n, n), node);
    }

    /// <summary>an XMSS signature (WOTS+ signature, then the authentication path) of an n-byte message by leaf <paramref name="idx"/>.</summary>
    private static void XmssSign(in SlhCtx c, ReadOnlySpan<byte> m, uint idx, ref SlhAdrs adrs, Span<byte> sig)
    {
        SlhParams p = c.P;
        int n = p.N;
        Span<byte> auth = sig[(p.Len * n)..];
        for (int j = 0; j < p.HPrime; j++)
        {
            XmssNode(c, (idx >> j) ^ 1, j, ref adrs, auth.Slice(j * n, n));
        }

        adrs.SetType(SlhAdrs.WotsHash);
        adrs.W1 = idx;
        WotsSign(c, m, ref adrs, sig[..(p.Len * n)]);
    }

    /// <summary>the XMSS root implied by a signature, leaf index and message.</summary>
    private static void XmssPkFromSig(in SlhCtx c, uint idx, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> m, ref SlhAdrs adrs, Span<byte> node)
    {
        SlhParams p = c.P;
        int n = p.N;
        adrs.SetType(SlhAdrs.WotsHash);
        adrs.W1 = idx;
        WotsPkFromSig(c, sig[..(p.Len * n)], m, ref adrs, node);
        ReadOnlySpan<byte> auth = sig[(p.Len * n)..];
        adrs.SetType(SlhAdrs.Tree);
        adrs.W3 = idx;
        for (int k = 0; k < p.HPrime; k++)
        {
            adrs.W2 = (uint)(k + 1);
            ReadOnlySpan<byte> sibling = auth.Slice(k * n, n);
            if (((idx >> k) & 1) == 0)
            {
                adrs.W3 /= 2;
                c.H(adrs, node, sibling, node);
            }
            else
            {
                adrs.W3 = (adrs.W3 - 1) / 2;
                c.H(adrs, sibling, node, node);
            }
        }
    }

    // ---- hypertree (section 7) ---------------------------------------------------------------------------------------

    /// <summary>PK.root, the root of the top-layer tree.</summary>
    internal static void HtPkGen(in SlhCtx c, Span<byte> root)
    {
        var adrs = default(SlhAdrs);
        adrs.Layer = (uint)(c.P.D - 1);
        XmssNode(c, 0, c.P.HPrime, ref adrs, root);
    }

    // Moves to the next layer up: the leaf is the low h' bits of the tree index, the tree index loses them.
    private static void NextLayer(SlhParams p, ref ulong idxTree, out uint idxLeaf)
    {
        idxLeaf = (uint)(idxTree & ((1UL << p.HPrime) - 1));
        idxTree >>= p.HPrime;
    }

    /// <summary>signs an n-byte message with the hypertree.</summary>
    private static void HtSign(in SlhCtx c, ReadOnlySpan<byte> m, ulong idxTree, uint idxLeaf, Span<byte> sig)
    {
        SlhParams p = c.P;
        int n = p.N;
        int xs = p.XmssSigSize;
        var adrs = default(SlhAdrs);
        adrs.TreeAddress = idxTree;
        XmssSign(c, m, idxLeaf, ref adrs, sig[..xs]);
        Span<byte> root = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        root = root[..n];
        XmssPkFromSig(c, idxLeaf, sig[..xs], m, ref adrs, root);
        for (int j = 1; j < p.D; j++)
        {
            NextLayer(p, ref idxTree, out idxLeaf);
            adrs.Layer = (uint)j;
            adrs.TreeAddress = idxTree;
            Span<byte> part = sig.Slice(j * xs, xs);
            XmssSign(c, root, idxLeaf, ref adrs, part);
            if (j < p.D - 1)
            {
                XmssPkFromSig(c, idxLeaf, part, root, ref adrs, root);
            }
        }
    }

    /// <summary>true if the hypertree signature leads from the n-byte message to <paramref name="pkRoot"/>.</summary>
    private static bool HtVerify(in SlhCtx c, ReadOnlySpan<byte> m, ReadOnlySpan<byte> sig, ulong idxTree, uint idxLeaf, ReadOnlySpan<byte> pkRoot)
    {
        SlhParams p = c.P;
        int n = p.N;
        int xs = p.XmssSigSize;
        var adrs = default(SlhAdrs);
        adrs.TreeAddress = idxTree;
        Span<byte> node = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        node = node[..n];
        XmssPkFromSig(c, idxLeaf, sig[..xs], m, ref adrs, node);
        for (int j = 1; j < p.D; j++)
        {
            NextLayer(p, ref idxTree, out idxLeaf);
            adrs.Layer = (uint)j;
            adrs.TreeAddress = idxTree;
            XmssPkFromSig(c, idxLeaf, sig.Slice(j * xs, xs), node, ref adrs, node);
        }

        return CryptographicOperations.FixedTimeEquals(node, pkRoot[..n]);
    }

    // ---- FORS (section 8) --------------------------------------------------------------------------------------------

    /// <summary>fors_SKgen: secret element <paramref name="idx"/> of the FORS forest at the key pair in <paramref name="adrs"/>.</summary>
    private static void ForsSkGen(in SlhCtx c, in SlhAdrs adrs, uint idx, Span<byte> sk)
    {
        SlhAdrs skAdrs = adrs;
        skAdrs.SetType(SlhAdrs.ForsPrf);
        skAdrs.W1 = adrs.W1;
        skAdrs.W2 = 0;
        skAdrs.W3 = idx;
        c.Prf(skAdrs, sk);
    }

    /// <summary>node (<paramref name="z"/>, <paramref name="i"/>) of the FORS forest.</summary>
    private static void ForsNode(in SlhCtx c, uint i, int z, ref SlhAdrs adrs, Span<byte> node)
    {
        int n = c.P.N;
        if (z == 0)
        {
            Span<byte> sk = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
            sk = sk[..n];
            ForsSkGen(c, adrs, i, sk);
            adrs.W2 = 0;
            adrs.W3 = i;
            c.F(adrs, sk, node);
            CryptographicOperations.ZeroMemory(sk);
            return;
        }

        Span<byte> two = stackalloc byte[2 * SlhParams.MaxN]; // fixed small buffer
        ForsNode(c, 2 * i, z - 1, ref adrs, two[..n]);
        ForsNode(c, 2 * i + 1, z - 1, ref adrs, two.Slice(n, n));
        adrs.W2 = (uint)z;
        adrs.W3 = i;
        c.H(adrs, two[..n], two.Slice(n, n), node);
    }

    /// <summary>the FORS signature (for each of the k trees: a secret element, then its authentication path).</summary>
    private static void ForsSign(in SlhCtx c, ReadOnlySpan<byte> md, ref SlhAdrs adrs, Span<byte> sig)
    {
        SlhParams p = c.P;
        int n = p.N;
        Span<uint> indices = stackalloc uint[35]; // k is at most 35; fixed small buffer
        indices = indices[..p.K];
        Base2b(md, p.A, indices);
        int per = (1 + p.A) * n;
        for (int i = 0; i < p.K; i++)
        {
            Span<byte> part = sig.Slice(i * per, per);
            ForsSkGen(c, adrs, ((uint)i << p.A) + indices[i], part[..n]);
            for (int j = 0; j < p.A; j++)
            {
                uint s = (indices[i] >> j) ^ 1;
                ForsNode(c, ((uint)i << (p.A - j)) + s, j, ref adrs, part.Slice(n + j * n, n));
            }
        }
    }

    /// <summary>the FORS public key a signature implies for the message digest.</summary>
    private static void ForsPkFromSig(in SlhCtx c, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> md, ref SlhAdrs adrs, Span<byte> pk)
    {
        SlhParams p = c.P;
        int n = p.N;
        Span<uint> indices = stackalloc uint[35]; // fixed small buffer
        indices = indices[..p.K];
        Base2b(md, p.A, indices);
        Span<byte> roots = stackalloc byte[35 * SlhParams.MaxN]; // fixed small buffer
        roots = roots[..(p.K * n)];
        int per = (1 + p.A) * n;
        for (int i = 0; i < p.K; i++)
        {
            ReadOnlySpan<byte> part = sig.Slice(i * per, per);
            Span<byte> node = roots.Slice(i * n, n);
            adrs.W2 = 0;
            adrs.W3 = ((uint)i << p.A) + indices[i];
            c.F(adrs, part[..n], node);
            for (int j = 0; j < p.A; j++)
            {
                adrs.W2 = (uint)(j + 1);
                ReadOnlySpan<byte> sibling = part.Slice(n + j * n, n);
                if (((indices[i] >> j) & 1) == 0)
                {
                    adrs.W3 /= 2;
                    c.H(adrs, node, sibling, node);
                }
                else
                {
                    adrs.W3 = (adrs.W3 - 1) / 2;
                    c.H(adrs, sibling, node, node);
                }
            }
        }

        SlhAdrs rootsAdrs = adrs;
        rootsAdrs.SetType(SlhAdrs.ForsRoots);
        rootsAdrs.W1 = adrs.W1;
        c.Tl(rootsAdrs, roots, pk);
    }

    // ---- the internal algorithms (section 9) -------------------------------------------------------------------------

    /// <summary>key generation from the three seeds; writes the n-byte PK.root.</summary>
    internal static void KeyGen(SlhParams p, ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> pkSeed, Span<byte> root) =>
        HtPkGen(new SlhCtx(p, pkSeed, skSeed), root);

    private static ulong ToInt(ReadOnlySpan<byte> x)
    {
        ulong v = 0;
        foreach (byte b in x)
        {
            v = (v << 8) | b;
        }

        return v;
    }

    // Splits the H_msg digest into the FORS message, the tree index and the leaf index (section 9.2 and 9.3).
    private static void SplitDigest(SlhParams p, ReadOnlySpan<byte> digest, out ReadOnlySpan<byte> md, out ulong idxTree, out uint idxLeaf)
    {
        md = digest[..p.ForsMdBytes];
        ulong tree = ToInt(digest.Slice(p.ForsMdBytes, p.TreeBytes));
        idxTree = p.TreeBits == 64 ? tree : tree & ((1UL << p.TreeBits) - 1);
        idxLeaf = (uint)(ToInt(digest.Slice(p.ForsMdBytes + p.TreeBytes, p.LeafBytes)) & ((1UL << p.HPrime) - 1));
    }

    /// <summary>
    /// slh_sign_internal: <paramref name="sk"/> is SK.seed, SK.prf, PK.seed, PK.root; the message is
    /// <paramref name="prefix"/> followed by <paramref name="message"/>; <paramref name="optRand"/> is n bytes.
    /// </summary>
    internal static void SignInternal(SlhParams p, ReadOnlySpan<byte> sk, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ReadOnlySpan<byte> optRand, Span<byte> sig)
    {
        int n = p.N;
        ReadOnlySpan<byte> skSeed = sk[..n];
        ReadOnlySpan<byte> skPrf = sk.Slice(n, n);
        ReadOnlySpan<byte> pkSeed = sk.Slice(2 * n, n);
        ReadOnlySpan<byte> pkRoot = sk.Slice(3 * n, n);
        var c = new SlhCtx(p, pkSeed, skSeed);
        Span<byte> r = sig[..n];
        c.PrfMsg(skPrf, optRand, prefix, message, r);
        Span<byte> digest = stackalloc byte[64]; // m is at most 49; fixed small buffer
        digest = digest[..p.M];
        c.HMsg(r, pkRoot, prefix, message, digest);
        SplitDigest(p, digest, out ReadOnlySpan<byte> md, out ulong idxTree, out uint idxLeaf);
        var adrs = default(SlhAdrs);
        adrs.TreeAddress = idxTree;
        adrs.SetType(SlhAdrs.ForsTree);
        adrs.W1 = idxLeaf;
        Span<byte> forsSig = sig.Slice(n, p.ForsSigSize);
        ForsSign(c, md, ref adrs, forsSig);
        Span<byte> forsPk = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        forsPk = forsPk[..n];
        ForsPkFromSig(c, forsSig, md, ref adrs, forsPk);
        HtSign(c, forsPk, idxTree, idxLeaf, sig[(n + p.ForsSigSize)..]);
    }

    /// <summary>slh_verify_internal; the signature must already be known to have the right length.</summary>
    internal static bool VerifyInternal(SlhParams p, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ReadOnlySpan<byte> sig)
    {
        int n = p.N;
        ReadOnlySpan<byte> pkSeed = pk[..n];
        ReadOnlySpan<byte> pkRoot = pk.Slice(n, n);
        var c = new SlhCtx(p, pkSeed, default);
        ReadOnlySpan<byte> r = sig[..n];
        Span<byte> digest = stackalloc byte[64]; // fixed small buffer
        digest = digest[..p.M];
        c.HMsg(r, pkRoot, prefix, message, digest);
        SplitDigest(p, digest, out ReadOnlySpan<byte> md, out ulong idxTree, out uint idxLeaf);
        var adrs = default(SlhAdrs);
        adrs.TreeAddress = idxTree;
        adrs.SetType(SlhAdrs.ForsTree);
        adrs.W1 = idxLeaf;
        Span<byte> forsPk = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        forsPk = forsPk[..n];
        ForsPkFromSig(c, sig.Slice(n, p.ForsSigSize), md, ref adrs, forsPk);
        return HtVerify(c, forsPk, sig[(n + p.ForsSigSize)..], idxTree, idxLeaf, pkRoot);
    }

    /// <summary>
    /// Test support for the timing harness: the total number of WOTS+ chain steps that signing <paramref name="message"/> took across the
    /// hypertree layers, counted from the signature the way verification retraces it. Each layer signs a value the signature reveals, and a
    /// layer's chain steps are the sum of that value's base-16 digits and checksum digits, so the count is public work, not secret work.
    /// </summary>
    internal static int PublicChainSteps(SlhParams p, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> message, ReadOnlySpan<byte> sig)
    {
        int n = p.N;
        ReadOnlySpan<byte> pkSeed = pk[..n];
        ReadOnlySpan<byte> pkRoot = pk.Slice(n, n);
        var c = new SlhCtx(p, pkSeed, default);
        Span<byte> digest = stackalloc byte[64]; // fixed small buffer
        digest = digest[..p.M];
        c.HMsg(sig[..n], pkRoot, prefix, message, digest);
        SplitDigest(p, digest, out ReadOnlySpan<byte> md, out ulong idxTree, out uint idxLeaf);
        var adrs = default(SlhAdrs);
        adrs.TreeAddress = idxTree;
        adrs.SetType(SlhAdrs.ForsTree);
        adrs.W1 = idxLeaf;
        Span<byte> node = stackalloc byte[SlhParams.MaxN]; // fixed small buffer
        node = node[..n];
        ForsPkFromSig(c, sig.Slice(n, p.ForsSigSize), md, ref adrs, node);
        ReadOnlySpan<byte> ht = sig[(n + p.ForsSigSize)..];
        int xs = p.XmssSigSize;
        Span<int> digits = stackalloc int[2 * SlhParams.MaxN + 3]; // fixed small buffer
        digits = digits[..p.Len];
        adrs = default;
        adrs.TreeAddress = idxTree;
        int steps = 0;
        for (int j = 0; j < p.D; j++)
        {
            if (j > 0)
            {
                NextLayer(p, ref idxTree, out idxLeaf);
                adrs.Layer = (uint)j;
                adrs.TreeAddress = idxTree;
            }

            MessageDigits(p, node, digits);
            foreach (int d in digits)
            {
                steps += d;
            }

            XmssPkFromSig(c, idxLeaf, ht.Slice(j * xs, xs), node, ref adrs, node);
        }

        return steps;
    }
}
