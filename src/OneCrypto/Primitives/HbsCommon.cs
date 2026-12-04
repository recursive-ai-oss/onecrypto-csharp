using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The hash function of a stateful hash-based parameter set, truncated or extended to the set's output size n: SHA-256 (truncated
/// to 24 bytes for the 192-bit sets), SHA-512, SHAKE128 or SHAKE256. SHA-2 comes from the platform, SHAKE from the library's Keccak.
/// </summary>
internal readonly struct HbsHash
{
    public enum Kind : byte
    {
        Sha256,
        Sha512,
        Shake128,
        Shake256,
    }

    private readonly Kind _kind;

    public HbsHash(Kind kind, int n)
    {
        _kind = kind;
        N = n;
    }

    /// <summary>The output size in bytes.</summary>
    public int N { get; }

    /// <summary>Hashes <paramref name="input"/> into the first N bytes of <paramref name="output"/>.</summary>
    public void Hash(ReadOnlySpan<byte> input, Span<byte> output)
    {
        switch (_kind)
        {
            case Kind.Sha256:
            {
                Span<byte> full = stackalloc byte[32]; // fixed small buffer
                SHA256.HashData(input, full);
                full[..N].CopyTo(output);
                break;
            }

            case Kind.Sha512:
            {
                Span<byte> full = stackalloc byte[64]; // fixed small buffer
                SHA512.HashData(input, full);
                full[..N].CopyTo(output);
                break;
            }

            case Kind.Shake128:
                Keccak.Hash(Keccak.RateShake128, Keccak.SuffixShake, output[..N], input);
                break;
            default:
                Keccak.Hash(Keccak.RateShake256, Keccak.SuffixShake, output[..N], input);
                break;
        }
    }

    /// <summary>Hashes the concatenation of two pieces; a contiguous copy is made for SHA-2 unless the total is large.</summary>
    public void Hash(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, Span<byte> output)
    {
        if (_kind is Kind.Shake128 or Kind.Shake256)
        {
            Keccak.Hash(_kind == Kind.Shake128 ? Keccak.RateShake128 : Keccak.RateShake256, Keccak.SuffixShake, output[..N], first, second);
            return;
        }

        int total = first.Length + second.Length;
        if (total <= 1024)
        {
            Span<byte> joined = stackalloc byte[1024]; // fixed small buffer, bounded by the check above
            first.CopyTo(joined);
            second.CopyTo(joined[first.Length..]);
            Hash(joined[..total], output);
            return;
        }

        using IncrementalHash h = IncrementalHash.CreateHash(_kind == Kind.Sha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512);
        h.AppendData(first);
        h.AppendData(second);
        Span<byte> full = stackalloc byte[64]; // fixed small buffer
        int written = h.GetHashAndReset(full);
        full[..N].CopyTo(output);
        _ = written;
    }
}

/// <summary>What a Merkle tree needs from its scheme: how to compute a leaf and how to combine two children.</summary>
internal interface IMerkleScheme
{
    /// <summary>The size of a node in bytes.</summary>
    int N { get; }

    /// <summary>Computes leaf <paramref name="index"/> (height 0).</summary>
    void Leaf(ulong index, Span<byte> destination);

    /// <summary>
    /// Computes the node at <paramref name="height"/> (at least 1) and <paramref name="index"/> from its two children at height - 1.
    /// </summary>
    void Node(int height, ulong index, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination);
}

/// <summary>
/// A Merkle tree of up to 2^60 leaves that keeps the nodes at and above a cut height and recomputes the rest when an authentication
/// path asks for it. Building visits every leaf once (keygen cost); reading a path recomputes at most the 2^cut leaves under the
/// cut. The cut is chosen so the kept nodes stay under 2^15.
/// </summary>
internal sealed class MerkleTree
{
    private readonly IMerkleScheme _scheme;
    private readonly int _height;
    private readonly int _cut;
    private readonly byte[] _kept;
    private readonly int[] _offsets; // node offset (in nodes) of each kept level

    private MerkleTree(IMerkleScheme scheme, int height)
    {
        _scheme = scheme;
        _height = height;
        _cut = Math.Max(0, height - 14);
        _offsets = new int[height + 2];
        int total = 0;
        for (int level = _cut; level <= height; level++)
        {
            _offsets[level] = total;
            total += 1 << (height - level);
        }

        _kept = new byte[total * scheme.N];
    }

    /// <summary>The root node.</summary>
    public byte[] Root { get; private set; } = [];

    /// <summary>Builds the tree: computes every leaf and keeps the nodes at and above the cut.</summary>
    public static MerkleTree Build(IMerkleScheme scheme, int height)
    {
        var tree = new MerkleTree(scheme, height);
        tree.Root = tree.Compute(0, height, keep: true);
        return tree;
    }

    /// <summary>
    /// Writes the authentication path of <paramref name="leaf"/>: the sibling at each height from 0 up to the root's children
    /// (RFC 8554 section 5.3, RFC 8391 section 4.1.8).
    /// </summary>
    public void AuthPath(ulong leaf, Span<byte> destination)
    {
        int n = _scheme.N;
        for (int j = 0; j < _height; j++)
        {
            ulong sibling = (leaf >> j) ^ 1;
            Span<byte> slot = destination.Slice(j * n, n);
            if (j >= _cut)
            {
                _kept.AsSpan((_offsets[j] + (int)sibling) * n, n).CopyTo(slot);
            }
            else
            {
                Compute(sibling << j, j, keep: false).CopyTo(slot);
            }
        }
    }

    // The standard stack-based tree hash: the root of the subtree of the given height whose leftmost leaf is `start`.
    private byte[] Compute(ulong start, int height, bool keep)
    {
        int n = _scheme.N;
        var stack = new byte[(height + 2) * n];
        var stackHeights = new int[height + 2];
        int top = 0;
        Span<byte> node = stackalloc byte[64]; // fixed small buffer: n is at most 64
        node = node[..n];
        ulong count = 1UL << height;
        for (ulong i = 0; i < count; i++)
        {
            _scheme.Leaf(start + i, node);
            int h = 0;
            ulong index = start + i;
            Store(node, h, index, keep);
            while (top > 0 && stackHeights[top - 1] == h)
            {
                top--;
                h++;
                index >>= 1;
                _scheme.Node(h, index, stack.AsSpan(top * n, n), node, node);
                Store(node, h, index, keep);
            }

            node.CopyTo(stack.AsSpan(top * n, n));
            stackHeights[top] = h;
            top++;
        }

        return stack.AsSpan(0, n).ToArray();
    }

    private void Store(ReadOnlySpan<byte> node, int height, ulong index, bool keep)
    {
        if (keep && height >= _cut)
        {
            node.CopyTo(_kept.AsSpan((_offsets[height] + (int)index) * _scheme.N, _scheme.N));
        }
    }
}
