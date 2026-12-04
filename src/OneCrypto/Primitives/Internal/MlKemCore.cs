using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Primitives.Internal;

/// <summary>
/// ML-KEM (FIPS 203) algorithms on spans. A polynomial is 256 <c>ushort</c> coefficients, each below q = 3329.
/// Secret-handling rules used throughout: coefficients are combined with additions, subtractions and multiplications only;
/// a reduction is a multiply-and-shift followed by a mask (never <c>%</c> or <c>/</c> on a variable), so the KyberSlash class of
/// division-time leaks does not arise; selections use masks; the loops run over public sizes. The only data-dependent loop is the
/// rejection sampling of the public matrix from the public seed rho (FIPS 203 Algorithm 7).
/// </summary>
internal static class MlKemCore
{
    internal const int N = 256;
    internal const int Q = 3329;
    internal const int PolyBytes = 384; // ByteEncode12 of one polynomial

    // Exact floor(n / Q) for every n up to 22,157,056 as (n * DivMul) >> DivShift. The largest numerator used is
    // 2 * (Q - 1)^2 + Q - 1 for a product-and-sum, and (Q - 1) * 2^11 + Q / 2 for a compression; both are far below the bound.
    // The whole input range is checked against real division in the tests.
    private const ulong DivMul = 20642679UL;
    private const int DivShift = 36;

    // zeta^BitRev7(i) mod Q for the NTT (FIPS 203 Appendix A), and zeta^(2 BitRev7(i) + 1) for the base-case products.
    private static readonly ushort[] s_zetas = BuildZetas(false);
    private static readonly ushort[] s_gammas = BuildZetas(true);

    private static ushort[] BuildZetas(bool gamma)
    {
        var table = new ushort[128];
        for (int i = 0; i < 128; i++)
        {
            int rev = 0;
            for (int b = 0; b < 7; b++)
            {
                rev |= ((i >> b) & 1) << (6 - b);
            }

            int e = gamma ? (2 * rev) + 1 : rev;
            long r = 1;
            for (int k = 0; k < e; k++)
            {
                r = (r * 17) % Q; // public constants only
            }

            table[i] = (ushort)r;
        }

        return table;
    }

    /// <summary>The parameter set of FIPS 203 Table 2.</summary>
    internal readonly struct Params
    {
        public Params(int k, int eta1, int du, int dv)
        {
            K = k;
            Eta1 = eta1;
            Du = du;
            Dv = dv;
        }

        public int K { get; }

        public int Eta1 { get; }

        public int Du { get; }

        public int Dv { get; }

        public int EncapsulationKeySize => (PolyBytes * K) + 32;

        public int DecapsulationKeySize => (768 * K) + 96;

        public int CiphertextSize => 32 * ((Du * K) + Dv);
    }

    internal static readonly Params P512 = new(2, 3, 10, 4);
    internal static readonly Params P768 = new(3, 2, 10, 4);
    internal static readonly Params P1024 = new(4, 2, 11, 5);

    /// <summary>Returns the parameters for a set, or false for an undefined value.</summary>
    internal static bool TryGetParams(MlKemSet set, out Params p)
    {
        switch (set)
        {
            case MlKemSet.MlKem512:
                p = P512;
                return true;
            case MlKemSet.MlKem768:
                p = P768;
                return true;
            case MlKemSet.MlKem1024:
                p = P1024;
                return true;
            default:
                p = default;
                return false;
        }
    }

    // ---- field arithmetic ----

    /// <summary>floor(n / Q) without a divide instruction (exact over the range stated at <see cref="DivMul"/>).</summary>
    internal static uint Div(uint n) => (uint)((n * DivMul) >> DivShift);

    /// <summary>n mod Q for n up to the range of <see cref="Div"/>; result in [0, Q).</summary>
    internal static uint Reduce(uint n) => n - (Div(n) * Q);

    private static ushort AddMod(uint a, uint b)
    {
        int x = (int)(a + b) - Q;
        x += (x >> 31) & Q;
        return (ushort)x;
    }

    private static ushort SubMod(uint a, uint b)
    {
        int x = (int)a - (int)b;
        x += (x >> 31) & Q;
        return (ushort)x;
    }

    // ---- NTT (FIPS 203 Algorithms 9, 10, 11) ----

    /// <summary>Algorithm 9: the forward NTT, in place.</summary>
    internal static void Ntt(Span<ushort> f)
    {
        int k = 1;
        for (int len = 128; len >= 2; len >>= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                uint zeta = s_zetas[k++];
                for (int j = start; j < start + len; j++)
                {
                    uint t = Reduce(zeta * f[j + len]);
                    uint a = f[j];
                    f[j + len] = SubMod(a, t);
                    f[j] = AddMod(a, t);
                }
            }
        }
    }

    /// <summary>Algorithm 10: the inverse NTT, in place, including the final multiplication by 128^-1 = 3303.</summary>
    internal static void InvNtt(Span<ushort> f)
    {
        int k = 127;
        for (int len = 2; len <= 128; len <<= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                uint zeta = s_zetas[k--];
                for (int j = start; j < start + len; j++)
                {
                    uint t = f[j];
                    f[j] = AddMod(t, f[j + len]);
                    f[j + len] = (ushort)Reduce(zeta * SubMod(f[j + len], t));
                }
            }
        }

        for (int i = 0; i < N; i++)
        {
            f[i] = (ushort)Reduce(f[i] * 3303u);
        }
    }

    /// <summary>Algorithms 11 and 12: acc = acc + f * g in the NTT domain (BaseCaseMultiply on each coefficient pair).</summary>
    internal static void MultiplyAccumulate(Span<ushort> acc, ReadOnlySpan<ushort> f, ReadOnlySpan<ushort> g)
    {
        for (int i = 0; i < 128; i++)
        {
            uint a0 = f[2 * i];
            uint a1 = f[(2 * i) + 1];
            uint b0 = g[2 * i];
            uint b1 = g[(2 * i) + 1];
            uint c0 = Reduce((Reduce(a1 * b1) * s_gammas[i]) + (a0 * b0));
            uint c1 = Reduce((a0 * b1) + (a1 * b0));
            acc[2 * i] = AddMod(acc[2 * i], c0);
            acc[(2 * i) + 1] = AddMod(acc[(2 * i) + 1], c1);
        }
    }

    // ---- encoding (FIPS 203 Algorithms 5, 6) and compression (section 4.2.1) ----

    /// <summary>Algorithm 5: packs d bits per coefficient, little-endian.</summary>
    internal static void ByteEncode(ReadOnlySpan<ushort> f, int d, Span<byte> dst)
    {
        ulong acc = 0;
        int bits = 0;
        int o = 0;
        for (int i = 0; i < N; i++)
        {
            acc |= (ulong)f[i] << bits;
            bits += d;
            while (bits >= 8)
            {
                dst[o++] = (byte)acc;
                acc >>= 8;
                bits -= 8;
            }
        }
    }

    /// <summary>Algorithm 6: unpacks d bits per coefficient. For d = 12 the value is reduced mod Q, as the algorithm says.</summary>
    internal static void ByteDecode(ReadOnlySpan<byte> src, int d, Span<ushort> f)
    {
        ulong acc = 0;
        int bits = 0;
        int o = 0;
        ulong mask = (1UL << d) - 1;
        for (int i = 0; i < N; i++)
        {
            while (bits < d)
            {
                acc |= (ulong)src[o++] << bits;
                bits += 8;
            }

            uint v = (uint)(acc & mask);
            acc >>= d;
            bits -= d;
            f[i] = d == 12 ? (ushort)Reduce(v) : (ushort)v; // d is a public parameter
        }
    }

    /// <summary>Compress_d: round(2^d / Q * x) mod 2^d, as a multiply and shift (no division by a variable).</summary>
    internal static uint Compress(uint x, int d) => Div((x << d) + ((Q - 1) / 2)) & ((1u << d) - 1);

    /// <summary>Decompress_d: round(Q / 2^d * y).</summary>
    internal static uint Decompress(uint y, int d) => ((y * Q) + (1u << (d - 1))) >> d;

    // ---- sampling (Algorithms 7, 8) ----

    /// <summary>Algorithm 7: the uniform polynomial for (rho, col, row), by rejection sampling from SHAKE128. Public data only.</summary>
    internal static void SampleNtt(Span<ushort> a, ReadOnlySpan<byte> rho, byte col, byte row)
    {
        var xof = new KeccakXof(Keccak.RateShake128, Keccak.SuffixShake);
        Span<byte> tail = stackalloc byte[2];
        tail[0] = col;
        tail[1] = row;
        xof.Absorb(rho);
        xof.Absorb(tail);
        Span<byte> buf = stackalloc byte[Keccak.RateShake128]; // a multiple of 3
        int j = 0;
        while (j < N)
        {
            xof.Squeeze(buf);
            ParseBlock(buf, a, ref j);
        }
    }

    /// <summary>The rejection step of Algorithm 7 on one squeezed block (168 bytes, a multiple of 3): two 12-bit candidates per 3 bytes.</summary>
    private static void ParseBlock(ReadOnlySpan<byte> buf, Span<ushort> a, ref int j)
    {
        for (int i = 0; i + 3 <= buf.Length && j < N; i += 3)
        {
            uint d1 = buf[i] + (256u * (buf[i + 1] & 15u));
            uint d2 = (uint)(buf[i + 1] >> 4) + (16u * buf[i + 2]);
            if (d1 < Q)
            {
                a[j++] = (ushort)d1;
            }

            if (d2 < Q && j < N)
            {
                a[j++] = (ushort)d2;
            }
        }
    }

    /// <summary>
    /// Four calls of <see cref="SampleNtt"/> at once on the four-way permutation: entry e uses (rho, cols[e], rows[e]) and fills
    /// <c>polys[e * 256 ..]</c>. Each stream is squeezed block by block exactly as the single version does, so the output is the same.
    /// </summary>
    private static void SampleNtt4(Span<ushort> polys, ReadOnlySpan<byte> rho, ReadOnlySpan<byte> cols, ReadOnlySpan<byte> rows)
    {
        Span<ulong> st = stackalloc ulong[100];
        for (int e = 0; e < 4; e++)
        {
            for (int w = 0; w < 4; w++)
            {
                st[(4 * w) + e] = BinaryPrimitives.ReadUInt64LittleEndian(rho[(8 * w)..]);
            }

            // bytes 32 and 33 are the indices, byte 34 the SHAKE domain bits; the last rate byte (167) carries the final padding bit
            st[16 + e] = cols[e] | ((ulong)rows[e] << 8) | ((ulong)Keccak.SuffixShake << 16);
            st[80 + e] = 0x80UL << 56;
        }

        Span<int> count = stackalloc int[4];
        Span<byte> buf = stackalloc byte[Keccak.RateShake128];
        while (count[0] < N || count[1] < N || count[2] < N || count[3] < N)
        {
            Keccak4.Permute(st);
            for (int e = 0; e < 4; e++)
            {
                if (count[e] >= N)
                {
                    continue; // this stream is complete (the matrix seed is public)
                }

                for (int w = 0; w < Keccak.RateShake128 / 8; w++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(buf[(8 * w)..], st[(4 * w) + e]);
                }

                int j = count[e];
                ParseBlock(buf, polys.Slice(e * N, N), ref j);
                count[e] = j;
            }
        }
    }

    /// <summary>
    /// Fills <c>matrix[(i * k + j) * 256 ..]</c> with the NTT-domain matrix entry A[i, j] (or A[j, i] when <paramref name="transposed"/>),
    /// which is SampleNTT(rho || column || row) (Algorithms 13 and 14). Four at a time where the four-way permutation is vectorised.
    /// </summary>
    internal static void GenerateMatrix(Span<ushort> matrix, ReadOnlySpan<byte> rho, int k, bool transposed)
    {
        int total = k * k;
        if (!Keccak4.IsVectorised)
        {
            for (int e = 0; e < total; e++)
            {
                int i = e / k;
                int j = e % k;
                SampleNtt(matrix.Slice(e * N, N), rho, (byte)(transposed ? i : j), (byte)(transposed ? j : i));
            }

            return;
        }

        Span<byte> cols = stackalloc byte[4];
        Span<byte> rows = stackalloc byte[4];
        Span<ushort> batch = stackalloc ushort[4 * N];
        for (int e = 0; e < total; e += 4)
        {
            for (int b = 0; b < 4; b++)
            {
                int idx = Math.Min(e + b, total - 1); // a short last batch repeats the final entry; its copies are discarded
                int i = idx / k;
                int j = idx % k;
                cols[b] = (byte)(transposed ? i : j);
                rows[b] = (byte)(transposed ? j : i);
            }

            SampleNtt4(batch, rho, cols, rows);
            for (int b = 0; b < 4 && e + b < total; b++)
            {
                batch.Slice(b * N, N).CopyTo(matrix.Slice((e + b) * N, N));
            }
        }
    }

    /// <summary>Algorithm 8: SamplePolyCBD_eta over 64 * eta bytes. Arithmetic only; the secret never selects a branch or index.</summary>
    internal static void SamplePolyCbd(ReadOnlySpan<byte> b, int eta, Span<ushort> f)
    {
        if (eta == 2)
        {
            for (int i = 0; i < 32; i++)
            {
                uint t = BinaryPrimitives.ReadUInt32LittleEndian(b[(4 * i)..]);
                uint d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
                for (int j = 0; j < 8; j++)
                {
                    int x = (int)((d >> (4 * j)) & 3);
                    int y = (int)((d >> ((4 * j) + 2)) & 3);
                    int v = x - y;
                    f[(8 * i) + j] = (ushort)(v + (Q & (v >> 31)));
                }
            }
        }
        else
        {
            for (int i = 0; i < 64; i++)
            {
                uint t = b[3 * i] | ((uint)b[(3 * i) + 1] << 8) | ((uint)b[(3 * i) + 2] << 16);
                uint d = (t & 0x249249u) + ((t >> 1) & 0x249249u) + ((t >> 2) & 0x249249u);
                for (int j = 0; j < 4; j++)
                {
                    int x = (int)((d >> (6 * j)) & 7);
                    int y = (int)((d >> ((6 * j) + 3)) & 7);
                    int v = x - y;
                    f[(4 * i) + j] = (ushort)(v + (Q & (v >> 31)));
                }
            }
        }
    }

    private static void Prf(int eta, ReadOnlySpan<byte> s, byte counter, Span<byte> buf)
    {
        Span<byte> n = stackalloc byte[1];
        n[0] = counter;
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, buf[..(64 * eta)], s, n);
    }

    private static void Wipe(Span<ushort> s) => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(s)); // zeroing only

    // ---- K-PKE (Algorithms 13, 14, 15) ----

    /// <summary>Algorithm 13 (K-PKE.KeyGen): writes ekPke = ByteEncode12(t) || rho and dkPke = ByteEncode12(s).</summary>
    internal static void KPkeKeyGen(in Params p, ReadOnlySpan<byte> d, Span<byte> ekPke, Span<byte> dkPke, bool appendParameterByte = true)
    {
        int k = p.K;
        Span<byte> g = stackalloc byte[64];
        Span<byte> kb = stackalloc byte[1];
        kb[0] = (byte)k;
        // FIPS 203 section 5.1: G(d || k). Without the k byte the draft standard's key generation is reproduced, which some of the
        // published intermediate-value vectors still use; only the tests ask for that.
        Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, g, d, appendParameterByte ? kb : default);
        ReadOnlySpan<byte> rho = g[..32];
        Span<ushort> matrix = stackalloc ushort[k * k * N];
        GenerateMatrix(matrix, rho, k, transposed: false); // A[i, j] = SampleNTT(rho || j || i)
        KPkeKeyGenCore(p, rho, g[32..], matrix, ekPke, dkPke);
        CryptographicOperations.ZeroMemory(g);
    }

    /// <summary>
    /// The secret-dependent part of Algorithm 13: sampling s and e from sigma, the NTTs, t = A s + e and the encodings, given the
    /// matrix. Split out so that its timing can be measured apart from the matrix sampling, whose duration depends only on the public rho.
    /// </summary>
    internal static void KPkeKeyGenCore(in Params p, ReadOnlySpan<byte> rho, ReadOnlySpan<byte> sigma, ReadOnlySpan<ushort> matrix, Span<byte> ekPke, Span<byte> dkPke)
    {
        int k = p.K;
        Span<ushort> s = stackalloc ushort[k * N];
        Span<ushort> e = stackalloc ushort[k * N];
        Span<ushort> t = stackalloc ushort[k * N];
        t.Clear(); // accumulators start at zero whatever the stackalloc policy
        Span<byte> prf = stackalloc byte[64 * 3];
        byte ctr = 0;
        for (int i = 0; i < k; i++)
        {
            Prf(p.Eta1, sigma, ctr++, prf);
            SamplePolyCbd(prf, p.Eta1, s.Slice(i * N, N));
        }

        for (int i = 0; i < k; i++)
        {
            Prf(p.Eta1, sigma, ctr++, prf);
            SamplePolyCbd(prf, p.Eta1, e.Slice(i * N, N));
        }

        for (int i = 0; i < k; i++)
        {
            Ntt(s.Slice(i * N, N));
            Ntt(e.Slice(i * N, N));
        }

        for (int i = 0; i < k; i++)
        {
            Span<ushort> ti = t.Slice(i * N, N);
            for (int j = 0; j < k; j++)
            {
                MultiplyAccumulate(ti, matrix.Slice(((i * k) + j) * N, N), s.Slice(j * N, N));
            }

            for (int c = 0; c < N; c++)
            {
                ti[c] = AddMod(ti[c], e[(i * N) + c]);
            }

            ByteEncode(ti, 12, ekPke.Slice(i * PolyBytes, PolyBytes));
            ByteEncode(s.Slice(i * N, N), 12, dkPke.Slice(i * PolyBytes, PolyBytes));
        }

        rho.CopyTo(ekPke[(k * PolyBytes)..]);
        CryptographicOperations.ZeroMemory(prf);
        Wipe(s);
        Wipe(e);
    }

    /// <summary>Algorithm 14 (K-PKE.Encrypt).</summary>
    internal static void KPkeEncrypt(in Params p, ReadOnlySpan<byte> ekPke, ReadOnlySpan<byte> m, ReadOnlySpan<byte> r, Span<byte> c)
    {
        int k = p.K;
        ReadOnlySpan<byte> rho = ekPke[(k * PolyBytes)..];
        Span<ushort> y = stackalloc ushort[k * N];
        Span<ushort> e1 = stackalloc ushort[k * N];
        Span<ushort> u = stackalloc ushort[k * N];
        Span<ushort> that = stackalloc ushort[N];
        Span<ushort> matrix = stackalloc ushort[k * k * N];
        Span<ushort> v = stackalloc ushort[N];
        Span<ushort> e2 = stackalloc ushort[N];
        u.Clear();
        v.Clear();
        Span<byte> prf = stackalloc byte[64 * 3];
        GenerateMatrix(matrix, rho, k, transposed: true); // the transpose: A[j, i] = SampleNTT(rho || i || j)
        byte ctr = 0;
        for (int i = 0; i < k; i++)
        {
            Prf(p.Eta1, r, ctr++, prf);
            SamplePolyCbd(prf, p.Eta1, y.Slice(i * N, N));
        }

        for (int i = 0; i < k; i++)
        {
            Prf(2, r, ctr++, prf);
            SamplePolyCbd(prf, 2, e1.Slice(i * N, N));
        }

        Prf(2, r, ctr, prf);
        SamplePolyCbd(prf, 2, e2);
        for (int i = 0; i < k; i++)
        {
            Ntt(y.Slice(i * N, N));
        }

        for (int i = 0; i < k; i++)
        {
            Span<ushort> ui = u.Slice(i * N, N);
            for (int j = 0; j < k; j++)
            {
                MultiplyAccumulate(ui, matrix.Slice(((i * k) + j) * N, N), y.Slice(j * N, N));
            }

            InvNtt(ui);
            for (int cI = 0; cI < N; cI++)
            {
                ui[cI] = AddMod(ui[cI], e1[(i * N) + cI]);
            }

            for (int cI = 0; cI < N; cI++)
            {
                ui[cI] = (ushort)Compress(ui[cI], p.Du);
            }

            ByteEncode(ui, p.Du, c.Slice(32 * p.Du * i, 32 * p.Du));

            ByteDecode(ekPke.Slice(i * PolyBytes, PolyBytes), 12, that);
            MultiplyAccumulate(v, that, y.Slice(i * N, N));
        }

        InvNtt(v);
        for (int i = 0; i < N; i++)
        {
            // Decompress_1 of the message bit: 0 or 1665, selected with a mask.
            uint bit = (uint)((m[i >> 3] >> (i & 7)) & 1);
            uint mu = 1665u & (0u - bit);
            v[i] = AddMod(AddMod(v[i], e2[i]), mu);
            v[i] = (ushort)Compress(v[i], p.Dv);
        }

        ByteEncode(v, p.Dv, c.Slice(32 * p.Du * k, 32 * p.Dv));
        Wipe(y);
        Wipe(e1);
        Wipe(e2);
        Wipe(v);
        CryptographicOperations.ZeroMemory(prf);
    }

    /// <summary>Algorithm 15 (K-PKE.Decrypt): recovers the 32-byte message.</summary>
    internal static void KPkeDecrypt(in Params p, ReadOnlySpan<byte> dkPke, ReadOnlySpan<byte> c, Span<byte> m)
    {
        int k = p.K;
        Span<ushort> w = stackalloc ushort[N];
        Span<ushort> uPrime = stackalloc ushort[N];
        Span<ushort> sHat = stackalloc ushort[N];
        Span<ushort> inner = stackalloc ushort[N];
        inner.Clear();
        for (int i = 0; i < k; i++)
        {
            ByteDecode(c.Slice(32 * p.Du * i, 32 * p.Du), p.Du, uPrime);
            for (int j = 0; j < N; j++)
            {
                uPrime[j] = (ushort)Decompress(uPrime[j], p.Du);
            }

            Ntt(uPrime);
            ByteDecode(dkPke.Slice(i * PolyBytes, PolyBytes), 12, sHat);
            MultiplyAccumulate(inner, sHat, uPrime);
        }

        InvNtt(inner);
        ByteDecode(c.Slice(32 * p.Du * k, 32 * p.Dv), p.Dv, w);
        m[..32].Clear();
        for (int i = 0; i < N; i++)
        {
            uint vv = Decompress(w[i], p.Dv);
            uint diff = SubMod(vv, inner[i]);
            m[i >> 3] |= (byte)(Compress(diff, 1) << (i & 7));
        }

        Wipe(inner);
        Wipe(sHat);
        Wipe(uPrime);
        Wipe(w);
    }

    // ---- ML-KEM (Algorithms 16, 17, 18) ----

    /// <summary>Algorithm 16 (ML-KEM.KeyGen_internal): ek and the expanded dk = dkPke || ek || H(ek) || z.</summary>
    internal static void KeyGen(in Params p, ReadOnlySpan<byte> d, ReadOnlySpan<byte> z, Span<byte> ek, Span<byte> dk, bool appendParameterByte = true)
    {
        int ekSize = p.EncapsulationKeySize;
        KPkeKeyGen(p, d, ek[..ekSize], dk[..(p.K * PolyBytes)], appendParameterByte);
        int o = p.K * PolyBytes;
        ek[..ekSize].CopyTo(dk[o..]);
        o += ekSize;
        Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, dk.Slice(o, 32), ek[..ekSize]);
        z[..32].CopyTo(dk[(o + 32)..]);
    }

    /// <summary>Algorithm 17 (ML-KEM.Encaps_internal) with the message m supplied.</summary>
    internal static void Encaps(in Params p, ReadOnlySpan<byte> ek, ReadOnlySpan<byte> m, Span<byte> c, Span<byte> sharedSecret)
    {
        Span<byte> h = stackalloc byte[32];
        Span<byte> g = stackalloc byte[64];
        Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, h, ek);
        Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, g, m, h);
        g[..32].CopyTo(sharedSecret);
        KPkeEncrypt(p, ek, m, g[32..], c);
        CryptographicOperations.ZeroMemory(g);
    }

    /// <summary>Algorithm 18 (ML-KEM.Decaps_internal), with implicit rejection selected by a mask.</summary>
    internal static void Decaps(in Params p, ReadOnlySpan<byte> dk, ReadOnlySpan<byte> c, Span<byte> sharedSecret)
    {
        int k = p.K;
        ReadOnlySpan<byte> dkPke = dk[..(k * PolyBytes)];
        ReadOnlySpan<byte> ek = dk.Slice(k * PolyBytes, p.EncapsulationKeySize);
        ReadOnlySpan<byte> h = dk.Slice((k * PolyBytes) + p.EncapsulationKeySize, 32);
        ReadOnlySpan<byte> z = dk.Slice((k * PolyBytes) + p.EncapsulationKeySize + 32, 32);
        Span<byte> mPrime = stackalloc byte[32];
        Span<byte> g = stackalloc byte[64];
        Span<byte> kBar = stackalloc byte[32];
        Span<byte> cPrime = stackalloc byte[p.CiphertextSize];
        KPkeDecrypt(p, dkPke, c, mPrime);
        Keccak.Hash(Keccak.RateSha3_512, Keccak.SuffixSha3, g, mPrime, h);
        Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, kBar, z, c); // J(z || c)
        KPkeEncrypt(p, ek, mPrime, g[32..], cPrime);
        // Compare in full, then select by mask: 0xFF where the re-encryption matches, 0x00 where it does not.
        uint diff = 0;
        for (int i = 0; i < cPrime.Length; i++)
        {
            diff |= (uint)(c[i] ^ cPrime[i]);
        }

        byte same = (byte)(((diff | (0u - diff)) >> 31) - 1u);
        for (int i = 0; i < 32; i++)
        {
            sharedSecret[i] = (byte)((g[i] & same) | (kBar[i] & ~same));
        }

        CryptographicOperations.ZeroMemory(mPrime);
        CryptographicOperations.ZeroMemory(g);
        CryptographicOperations.ZeroMemory(kBar);
    }

    // ---- input checks (sections 7.2, 7.3) ----

    /// <summary>Section 7.2 type check and modulus check: the key has the right length and every 12-bit coefficient is below Q.</summary>
    internal static bool CheckEncapsulationKey(in Params p, ReadOnlySpan<byte> ek)
    {
        if (ek.Length != p.EncapsulationKeySize)
        {
            return false;
        }

        Span<ushort> f = stackalloc ushort[N];
        Span<byte> again = stackalloc byte[PolyBytes];
        uint bad = 0;
        for (int i = 0; i < p.K; i++)
        {
            ReadOnlySpan<byte> part = ek.Slice(i * PolyBytes, PolyBytes);
            ByteDecode(part, 12, f);
            ByteEncode(f, 12, again);
            bad |= CryptographicOperations.FixedTimeEquals(part, again) ? 0u : 1u;
        }

        return bad == 0;
    }

    /// <summary>Section 7.3 checks: the length (type check) and the hash check H(ek) = h. The embedded key is not modulus-checked: the
    /// section does not ask for it, and decapsulation reduces its coefficients as ByteDecode12 says.</summary>
    internal static bool CheckDecapsulationKey(in Params p, ReadOnlySpan<byte> dk)
    {
        if (dk.Length != p.DecapsulationKeySize)
        {
            return false;
        }

        int o = p.K * PolyBytes;
        ReadOnlySpan<byte> ek = dk.Slice(o, p.EncapsulationKeySize);
        Span<byte> h = stackalloc byte[32];
        Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, h, ek);
        return CryptographicOperations.FixedTimeEquals(h, dk.Slice(o + p.EncapsulationKeySize, 32));
    }
}
