using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// LM-OTS parameter sets by their registered type code: RFC 8554 section 4.1 (SHA-256 with n = 32) and NIST SP 800-208 section 4
/// (SHA-256/192, SHAKE256/256 and SHAKE256/192). The name gives the hash, n in bytes and the Winternitz width w in bits.
/// </summary>
public enum LmotsType : uint
{
    /// <summary>LMOTS_SHA256_N32_W1.</summary>
    Sha256N32W1 = 1,

    /// <summary>LMOTS_SHA256_N32_W2.</summary>
    Sha256N32W2 = 2,

    /// <summary>LMOTS_SHA256_N32_W4.</summary>
    Sha256N32W4 = 3,

    /// <summary>LMOTS_SHA256_N32_W8.</summary>
    Sha256N32W8 = 4,

    /// <summary>LMOTS_SHA256_N24_W1.</summary>
    Sha256N24W1 = 5,

    /// <summary>LMOTS_SHA256_N24_W2.</summary>
    Sha256N24W2 = 6,

    /// <summary>LMOTS_SHA256_N24_W4.</summary>
    Sha256N24W4 = 7,

    /// <summary>LMOTS_SHA256_N24_W8.</summary>
    Sha256N24W8 = 8,

    /// <summary>LMOTS_SHAKE_N32_W1.</summary>
    Shake256N32W1 = 9,

    /// <summary>LMOTS_SHAKE_N32_W2.</summary>
    Shake256N32W2 = 10,

    /// <summary>LMOTS_SHAKE_N32_W4.</summary>
    Shake256N32W4 = 11,

    /// <summary>LMOTS_SHAKE_N32_W8.</summary>
    Shake256N32W8 = 12,

    /// <summary>LMOTS_SHAKE_N24_W1.</summary>
    Shake256N24W1 = 13,

    /// <summary>LMOTS_SHAKE_N24_W2.</summary>
    Shake256N24W2 = 14,

    /// <summary>LMOTS_SHAKE_N24_W4.</summary>
    Shake256N24W4 = 15,

    /// <summary>LMOTS_SHAKE_N24_W8.</summary>
    Shake256N24W8 = 16,
}

/// <summary>
/// LMS parameter sets by their registered type code: RFC 8554 section 5.1 and NIST SP 800-208 section 4. The name gives the hash,
/// the node size m in bytes and the tree height h.
/// </summary>
public enum LmsType : uint
{
    /// <summary>LMS_SHA256_M32_H5.</summary>
    Sha256M32H5 = 5,

    /// <summary>LMS_SHA256_M32_H10.</summary>
    Sha256M32H10 = 6,

    /// <summary>LMS_SHA256_M32_H15.</summary>
    Sha256M32H15 = 7,

    /// <summary>LMS_SHA256_M32_H20.</summary>
    Sha256M32H20 = 8,

    /// <summary>LMS_SHA256_M32_H25.</summary>
    Sha256M32H25 = 9,

    /// <summary>LMS_SHA256_M24_H5.</summary>
    Sha256M24H5 = 10,

    /// <summary>LMS_SHA256_M24_H10.</summary>
    Sha256M24H10 = 11,

    /// <summary>LMS_SHA256_M24_H15.</summary>
    Sha256M24H15 = 12,

    /// <summary>LMS_SHA256_M24_H20.</summary>
    Sha256M24H20 = 13,

    /// <summary>LMS_SHA256_M24_H25.</summary>
    Sha256M24H25 = 14,

    /// <summary>LMS_SHAKE_M32_H5.</summary>
    Shake256M32H5 = 15,

    /// <summary>LMS_SHAKE_M32_H10.</summary>
    Shake256M32H10 = 16,

    /// <summary>LMS_SHAKE_M32_H15.</summary>
    Shake256M32H15 = 17,

    /// <summary>LMS_SHAKE_M32_H20.</summary>
    Shake256M32H20 = 18,

    /// <summary>LMS_SHAKE_M32_H25.</summary>
    Shake256M32H25 = 19,

    /// <summary>LMS_SHAKE_M24_H5.</summary>
    Shake256M24H5 = 20,

    /// <summary>LMS_SHAKE_M24_H10.</summary>
    Shake256M24H10 = 21,

    /// <summary>LMS_SHAKE_M24_H15.</summary>
    Shake256M24H15 = 22,

    /// <summary>LMS_SHAKE_M24_H20.</summary>
    Shake256M24H20 = 23,

    /// <summary>LMS_SHAKE_M24_H25.</summary>
    Shake256M24H25 = 24,
}

/// <summary>The two parameter sets of one LMS tree: the tree (<see cref="LmsType"/>) and its one-time signature (<see cref="LmotsType"/>).</summary>
/// <param name="Lms">The tree parameter set.</param>
/// <param name="Lmots">The LM-OTS parameter set of its leaves. It must use the same hash and output size as the tree.</param>
public readonly record struct LmsParameters(LmsType Lms, LmotsType Lmots);

/// <summary>An LM-OTS parameter set in the form the algorithms use.</summary>
internal readonly struct LmotsSet
{
    public uint Code { get; init; }

    /// <summary>The hash output size n in bytes.</summary>
    public int N { get; init; }

    /// <summary>The Winternitz width w in bits.</summary>
    public int W { get; init; }

    /// <summary>The number of hash chains p (RFC 8554 appendix B).</summary>
    public int P { get; init; }

    /// <summary>The checksum left shift ls.</summary>
    public int Ls { get; init; }

    public HbsHash.Kind Kind { get; init; }

    public HbsHash Hash => new(Kind, N);

    public int SignatureSize => 4 + N + (P * N);

    public static bool TryGet(uint code, out LmotsSet set)
    {
        set = default;
        if (code is < 1 or > 16)
        {
            return false;
        }

        int group = (int)(code - 1) / 4;
        int w = 1 << (int)((code - 1) % 4);
        int n = (group & 1) == 0 ? 32 : 24;

        // RFC 8554 appendix B: u = ceil(8n / w) chains for the hash, v = ceil((floor(lg((2^w - 1) * u)) + 1) / w) for the checksum.
        int u = ((8 * n) + w - 1) / w;
        int max = ((1 << w) - 1) * u;
        int bits = 32 - System.Numerics.BitOperations.LeadingZeroCount((uint)max);
        int v = (bits + w - 1) / w;
        set = new LmotsSet
        {
            Code = code,
            N = n,
            W = w,
            P = u + v,
            Ls = 16 - (v * w),
            Kind = group < 2 ? HbsHash.Kind.Sha256 : HbsHash.Kind.Shake256,
        };
        return true;
    }
}

/// <summary>An LMS tree parameter set in the form the algorithms use.</summary>
internal readonly struct LmsSet
{
    public uint Code { get; init; }

    /// <summary>The node size m in bytes.</summary>
    public int M { get; init; }

    /// <summary>The tree height h.</summary>
    public int H { get; init; }

    public HbsHash.Kind Kind { get; init; }

    public HbsHash Hash => new(Kind, M);

    public int PublicKeySize => 24 + M;

    public static bool TryGet(uint code, out LmsSet set)
    {
        set = default;
        if (code is < 5 or > 24)
        {
            return false;
        }

        int group = (int)(code - 5) / 5;
        set = new LmsSet
        {
            Code = code,
            M = (group & 1) == 0 ? 32 : 24,
            H = 5 * ((int)((code - 5) % 5) + 1),
            Kind = group < 2 ? HbsHash.Kind.Sha256 : HbsHash.Kind.Shake256,
        };
        return true;
    }

    /// <summary>The LM-OTS set must use the same hash and output size as the tree (SP 800-208 section 4).</summary>
    public bool Matches(in LmotsSet ots) => ots.N == M && ots.Kind == Kind;
}

/// <summary>LM-OTS (RFC 8554 section 4): the one-time signature under each LMS leaf.</summary>
internal static class Lmots
{
    public const ushort DPblc = 0x8080;
    public const ushort DMesg = 0x8181;
    public const ushort DLeaf = 0x8282;
    public const ushort DIntr = 0x8383;
    public const int MaxN = 32;
    public const int MaxP = 265;

    // The chain-step buffer: I (16) || u32str(q) || u16str(i) || u8str(j) || value (n)  (RFC 8554 section 4.3).
    private const int StepPrefix = 23;

    // RFC 8554 section 3.1.3: coef(S, i, w) reads the i-th w-bit field of S, most significant bits first.
    private static int Coef(ReadOnlySpan<byte> s, int i, int w) =>
        (s[(i * w) / 8] >> (8 - ((w * (i % (8 / w))) + w))) & ((1 << w) - 1);

    // RFC 8554 section 4.4: Cksm(S) sums (2^w - 1 - coef) over the n*8/w fields of S and shifts by ls.
    private static ushort Checksum(in LmotsSet s, ReadOnlySpan<byte> q)
    {
        int sum = 0;
        int fields = 8 * s.N / s.W;
        for (int i = 0; i < fields; i++)
        {
            sum += ((1 << s.W) - 1) - Coef(q, i, s.W);
        }

        return (ushort)(sum << s.Ls);
    }

    // The p digits a_i of Q || Cksm(Q); they depend only on the public message hash.
    private static void Digits(in LmotsSet s, ReadOnlySpan<byte> q, Span<byte> a)
    {
        Span<byte> qc = stackalloc byte[MaxN + 2]; // fixed small buffer
        q[..s.N].CopyTo(qc);
        ushort ck = Checksum(s, q);
        qc[s.N] = (byte)(ck >> 8);
        qc[s.N + 1] = (byte)ck;
        for (int i = 0; i < s.P; i++)
        {
            a[i] = (byte)Coef(qc, i, s.W);
        }
    }

    // Q = H(I || u32str(q) || u16str(D_MESG) || C || message)   (RFC 8554 section 4.5)
    private static void MessageHash(in LmotsSet s, ReadOnlySpan<byte> id, uint q, ReadOnlySpan<byte> c, ReadOnlySpan<byte> message, Span<byte> result)
    {
        Span<byte> prefix = stackalloc byte[22 + MaxN]; // fixed small buffer
        id[..16].CopyTo(prefix);
        BinaryPrimitives.WriteUInt32BigEndian(prefix[16..], q);
        BinaryPrimitives.WriteUInt16BigEndian(prefix[20..], DMesg);
        c[..s.N].CopyTo(prefix[22..]);
        s.Hash.Hash(prefix[..(22 + s.N)], message, result);
    }

    private static void InitStep(Span<byte> buf, ReadOnlySpan<byte> id, uint q, int i)
    {
        id[..16].CopyTo(buf);
        BinaryPrimitives.WriteUInt32BigEndian(buf[16..], q);
        BinaryPrimitives.WriteUInt16BigEndian(buf[20..], (ushort)i);
    }

    // Applies the chain function for steps from (inclusive) up to to (exclusive) to the value in buf[StepPrefix..] (RFC 8554 section 4.2).
    [MethodImpl(MethodImplOptions.NoInlining)] // kept separate so the compiled code can be inspected for secret-dependent branches
    private static void Chain(in LmotsSet s, Span<byte> buf, int from, int to)
    {
        Span<byte> t = stackalloc byte[32]; // fixed small buffer
        HbsHash h = s.Hash;
        for (int j = from; j < to; j++)
        {
            buf[22] = (byte)j;
            h.Hash(buf[..(StepPrefix + s.N)], t);
            t[..s.N].CopyTo(buf[StepPrefix..]);
        }
    }

    // x[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)   (RFC 8554 appendix A)
    [MethodImpl(MethodImplOptions.NoInlining)] // kept separate so the compiled code can be inspected for secret-dependent branches
    private static void PrivateElement(in LmotsSet s, ReadOnlySpan<byte> id, uint q, int i, ReadOnlySpan<byte> seed, Span<byte> buf)
    {
        Span<byte> input = stackalloc byte[23 + MaxN]; // fixed small buffer
        InitStep(input, id, q, i);
        input[22] = 0xFF;
        seed[..s.N].CopyTo(input[23..]);
        s.Hash.Hash(input[..(23 + s.N)], buf[StepPrefix..]);
        CryptographicOperations.ZeroMemory(input);
    }

    private static int Top(in LmotsSet s) => (1 << s.W) - 1;

    /// <summary>The LM-OTS public key K of leaf q (RFC 8554 algorithm 1).</summary>
    public static void PublicKey(in LmotsSet s, ReadOnlySpan<byte> id, uint q, ReadOnlySpan<byte> seed, Span<byte> k)
    {
        Span<byte> kInput = stackalloc byte[22 + (MaxP * MaxN)]; // bounded by the largest parameter set
        kInput = kInput[..(22 + (s.P * s.N))];
        id[..16].CopyTo(kInput);
        BinaryPrimitives.WriteUInt32BigEndian(kInput[16..], q);
        BinaryPrimitives.WriteUInt16BigEndian(kInput[20..], DPblc);
        Span<byte> buf = stackalloc byte[StepPrefix + MaxN]; // fixed small buffer
        for (int i = 0; i < s.P; i++)
        {
            InitStep(buf, id, q, i);
            PrivateElement(s, id, q, i, seed, buf);
            Chain(s, buf, 0, Top(s));
            buf.Slice(StepPrefix, s.N).CopyTo(kInput[(22 + (i * s.N))..]);
        }

        s.Hash.Hash(kInput, k);
        CryptographicOperations.ZeroMemory(buf);
    }

    /// <summary>Signs <paramref name="message"/> with leaf q (RFC 8554 algorithm 3). The output is type || C || y[0..p-1].</summary>
    public static void Sign(in LmotsSet s, ReadOnlySpan<byte> id, uint q, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> c, ReadOnlySpan<byte> message, Span<byte> signature)
    {
        BinaryPrimitives.WriteUInt32BigEndian(signature, s.Code);
        c[..s.N].CopyTo(signature[4..]);
        Span<byte> hash = stackalloc byte[MaxN]; // fixed small buffer
        MessageHash(s, id, q, c, message, hash);
        Span<byte> a = stackalloc byte[MaxP]; // fixed small buffer
        Digits(s, hash, a);
        Span<byte> buf = stackalloc byte[StepPrefix + MaxN]; // fixed small buffer
        for (int i = 0; i < s.P; i++)
        {
            InitStep(buf, id, q, i);
            PrivateElement(s, id, q, i, seed, buf);
            Chain(s, buf, 0, a[i]);
            buf.Slice(StepPrefix, s.N).CopyTo(signature[(4 + s.N + (i * s.N))..]);
        }

        CryptographicOperations.ZeroMemory(buf);
    }

    /// <summary>
    /// The candidate public key Kc of a signature (RFC 8554 algorithm 4b). <paramref name="signature"/> is the whole LM-OTS signature,
    /// whose type and length the caller has checked.
    /// </summary>
    public static void CandidateKey(in LmotsSet s, ReadOnlySpan<byte> id, uint q, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, Span<byte> kc)
    {
        ReadOnlySpan<byte> c = signature.Slice(4, s.N);
        Span<byte> hash = stackalloc byte[MaxN]; // fixed small buffer
        MessageHash(s, id, q, c, message, hash);
        Span<byte> a = stackalloc byte[MaxP]; // fixed small buffer
        Digits(s, hash, a);
        Span<byte> kInput = stackalloc byte[22 + (MaxP * MaxN)]; // bounded by the largest parameter set
        kInput = kInput[..(22 + (s.P * s.N))];
        id[..16].CopyTo(kInput);
        BinaryPrimitives.WriteUInt32BigEndian(kInput[16..], q);
        BinaryPrimitives.WriteUInt16BigEndian(kInput[20..], DPblc);
        Span<byte> buf = stackalloc byte[StepPrefix + MaxN]; // fixed small buffer
        for (int i = 0; i < s.P; i++)
        {
            InitStep(buf, id, q, i);
            signature.Slice(4 + s.N + (i * s.N), s.N).CopyTo(buf[StepPrefix..]);
            Chain(s, buf, a[i], Top(s));
            buf.Slice(StepPrefix, s.N).CopyTo(kInput[(22 + (i * s.N))..]);
        }

        s.Hash.Hash(kInput, kc);
    }
}

/// <summary>
/// One LMS tree with its secret seed (RFC 8554 section 5): builds the Merkle tree from the leaves' LM-OTS public keys, signs with a
/// leaf and returns the public key.
/// </summary>
internal sealed class LmsTree : IMerkleScheme, IDisposable
{
    private readonly LmsSet _lms;
    private readonly LmotsSet _ots;
    private readonly PinnedSecret _seed;
    private MerkleTree? _tree;

    private LmsTree(LmsSet lms, LmotsSet ots, byte[] id, PinnedSecret seed)
    {
        _lms = lms;
        _ots = ots;
        Id = id;
        _seed = seed;
    }

    public int N => _lms.M;

    public byte[] Id { get; }

    /// <summary>The LMS public key: lms type || LM-OTS type || I || T[1] (RFC 8554 section 5.3).</summary>
    public byte[] PublicKey { get; private set; } = [];

    /// <summary>Builds the tree, computing all 2^h leaves.</summary>
    public static LmsTree Build(LmsSet lms, LmotsSet ots, ReadOnlySpan<byte> id, ReadOnlySpan<byte> seed)
    {
        var tree = new LmsTree(lms, ots, id[..16].ToArray(), new PinnedSecret(seed[..lms.M]));
        tree._tree = MerkleTree.Build(tree, lms.H);
        byte[] pub = new byte[lms.PublicKeySize];
        BinaryPrimitives.WriteUInt32BigEndian(pub, lms.Code);
        BinaryPrimitives.WriteUInt32BigEndian(pub.AsSpan(4), ots.Code);
        tree.Id.CopyTo(pub.AsSpan(8));
        tree._tree.Root.CopyTo(pub.AsSpan(24));
        tree.PublicKey = pub;
        return tree;
    }

    // T[r] for a leaf: H(I || u32str(r) || u16str(D_LEAF) || K), r = 2^h + q   (RFC 8554 section 5.3)
    public void Leaf(ulong index, Span<byte> destination)
    {
        Span<byte> k = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        Lmots.PublicKey(_ots, Id, (uint)index, _seed.ReadOnlySpan, k);
        Span<byte> input = stackalloc byte[22 + Lmots.MaxN]; // fixed small buffer
        Id.CopyTo(input);
        BinaryPrimitives.WriteUInt32BigEndian(input[16..], (uint)((1UL << _lms.H) + index));
        BinaryPrimitives.WriteUInt16BigEndian(input[20..], Lmots.DLeaf);
        k[.._lms.M].CopyTo(input[22..]);
        _lms.Hash.Hash(input[..(22 + _lms.M)], destination);
    }

    // T[r] = H(I || u32str(r) || u16str(D_INTR) || T[2r] || T[2r+1])   (RFC 8554 section 5.3)
    public void Node(int height, ulong index, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
    {
        int m = _lms.M;
        Span<byte> input = stackalloc byte[22 + (2 * Lmots.MaxN)]; // fixed small buffer
        Id.CopyTo(input);
        BinaryPrimitives.WriteUInt32BigEndian(input[16..], (uint)((1UL << (_lms.H - height)) + index));
        BinaryPrimitives.WriteUInt16BigEndian(input[20..], Lmots.DIntr);
        left[..m].CopyTo(input[22..]);
        right[..m].CopyTo(input[(22 + m)..]);
        _lms.Hash.Hash(input[..(22 + (2 * m))], destination);
    }

    /// <summary>The size of a signature of this tree.</summary>
    public int SignatureSize => Lms.SignatureSize(_lms, _ots);

    /// <summary>The randomiser RFC 8554 appendix A derives for a leaf: C = H(I || u32str(q) || u16str(0xFFFE) || SEED).</summary>
    public void DerivedRandomizer(uint q, Span<byte> c)
    {
        Span<byte> input = stackalloc byte[22 + Lmots.MaxN]; // fixed small buffer
        Id.CopyTo(input);
        BinaryPrimitives.WriteUInt32BigEndian(input[16..], q);
        BinaryPrimitives.WriteUInt16BigEndian(input[20..], 0xFFFE);
        _seed.ReadOnlySpan[.._lms.M].CopyTo(input[22..]);
        _lms.Hash.Hash(input[..(22 + _lms.M)], c);
        CryptographicOperations.ZeroMemory(input);
    }

    /// <summary>Signs with leaf <paramref name="q"/> (RFC 8554 algorithm 5): q || LM-OTS signature || lms type || path.</summary>
    public void Sign(uint q, ReadOnlySpan<byte> message, ReadOnlySpan<byte> randomizer, Span<byte> signature)
    {
        BinaryPrimitives.WriteUInt32BigEndian(signature, q);
        Lmots.Sign(_ots, Id, q, _seed.ReadOnlySpan, randomizer, message, signature[4..]);
        int at = 4 + _ots.SignatureSize;
        BinaryPrimitives.WriteUInt32BigEndian(signature[at..], _lms.Code);
        _tree!.AuthPath(q, signature.Slice(at + 4, _lms.H * _lms.M));
    }

    public void Dispose() => _seed.Dispose();
}

/// <summary>
/// LMS (RFC 8554 section 5): span one-shots for the sizes and for verifying a signature under a single LMS tree. To sign, use
/// <see cref="LmsPrivateKey"/>; for several tree levels use <see cref="Hss"/>.
/// </summary>
/// <remarks>
/// Verification works on public data only and is variable time. Every length, type code and index is checked before any hashing;
/// anything malformed is a plain <c>false</c>.
/// </remarks>
public static class Lms
{
    /// <summary>The size of the identifier I in bytes.</summary>
    public const int IdentifierSize = 16;

    /// <summary>The size of a public key (type codes, I and T[1]) for a parameter set, or -1 if the type is not defined.</summary>
    /// <param name="type">The LMS parameter set.</param>
    public static int GetPublicKeySize(LmsType type) => LmsSet.TryGet((uint)type, out LmsSet s) ? s.PublicKeySize : -1;

    /// <summary>The size of a signature for a parameter pair, or -1 if either type is not defined or they do not match.</summary>
    /// <param name="parameters">The tree and one-time-signature parameter sets.</param>
    public static int GetSignatureSize(LmsParameters parameters) =>
        LmsSet.TryGet((uint)parameters.Lms, out LmsSet l) && LmotsSet.TryGet((uint)parameters.Lmots, out LmotsSet o) && l.Matches(o)
            ? SignatureSize(l, o)
            : -1;

    internal static int SignatureSize(in LmsSet lms, in LmotsSet ots) => 4 + ots.SignatureSize + 4 + (lms.H * lms.M);

    /// <summary>Verifies an LMS signature (RFC 8554 algorithm 6a).</summary>
    /// <param name="publicKey">The LMS public key: lms type (4 bytes) || LM-OTS type (4) || I (16) || T[1] (m), without the HSS level count.</param>
    /// <param name="message">The signed message, any length.</param>
    /// <param name="signature">The signature: q (4) || LM-OTS signature || lms type (4) || path (h * m).</param>
    /// <returns><c>true</c> only when the signature is well formed and valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length < 24
            || !LmsSet.TryGet(BinaryPrimitives.ReadUInt32BigEndian(publicKey), out LmsSet lms)
            || !LmotsSet.TryGet(BinaryPrimitives.ReadUInt32BigEndian(publicKey[4..]), out LmotsSet ots)
            || !lms.Matches(ots)
            || publicKey.Length != lms.PublicKeySize
            || signature.Length != SignatureSize(lms, ots))
        {
            return false;
        }

        // RFC 8554 section 5.4.2: the signature repeats the types; q must address a leaf of this tree.
        uint q = BinaryPrimitives.ReadUInt32BigEndian(signature);
        int otsLength = ots.SignatureSize;
        if (BinaryPrimitives.ReadUInt32BigEndian(signature[4..]) != ots.Code
            || BinaryPrimitives.ReadUInt32BigEndian(signature[(4 + otsLength)..]) != lms.Code
            || q >= (1UL << lms.H))
        {
            return false;
        }

        ReadOnlySpan<byte> id = publicKey.Slice(8, 16);
        Span<byte> kc = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        Lmots.CandidateKey(ots, id, q, message, signature.Slice(4, otsLength), kc);

        // Walk from the leaf to the root along the authentication path.
        ulong node = (1UL << lms.H) + q;
        Span<byte> input = stackalloc byte[22 + (2 * Lmots.MaxN)]; // fixed small buffer
        Span<byte> tmp = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        id.CopyTo(input);
        BinaryPrimitives.WriteUInt32BigEndian(input[16..], (uint)node);
        BinaryPrimitives.WriteUInt16BigEndian(input[20..], Lmots.DLeaf);
        kc[..lms.M].CopyTo(input[22..]);
        lms.Hash.Hash(input[..(22 + lms.M)], tmp);
        ReadOnlySpan<byte> path = signature[(4 + otsLength + 4)..];
        for (int i = 0; i < lms.H; i++)
        {
            ReadOnlySpan<byte> sibling = path.Slice(i * lms.M, lms.M);
            BinaryPrimitives.WriteUInt32BigEndian(input[16..], (uint)(node / 2));
            BinaryPrimitives.WriteUInt16BigEndian(input[20..], Lmots.DIntr);
            if ((node & 1) == 1)
            {
                sibling.CopyTo(input[22..]);
                tmp[..lms.M].CopyTo(input[(22 + lms.M)..]);
            }
            else
            {
                tmp[..lms.M].CopyTo(input[22..]);
                sibling.CopyTo(input[(22 + lms.M)..]);
            }

            lms.Hash.Hash(input[..(22 + (2 * lms.M))], tmp);
            node /= 2;
        }

        return CryptographicOperations.FixedTimeEquals(tmp[..lms.M], publicKey[24..]);
    }
}
