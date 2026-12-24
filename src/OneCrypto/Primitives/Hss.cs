using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// HSS (RFC 8554 section 6): the hierarchical signature scheme, a chain of up to eight LMS trees in which each tree signs the public
/// key of the next. This class sizes and verifies; <see cref="HssPrivateKey"/> signs.
/// </summary>
public static class Hss
{
    /// <summary>The most tree levels RFC 8554 allows.</summary>
    public const int MaxLevels = 8;

    /// <summary>The size of an HSS signature for the given levels, or -1 if the list is empty, too long or has a type that is not defined.</summary>
    /// <param name="levels">The parameters of each level, from the root tree down.</param>
    public static int GetSignatureSize(ReadOnlySpan<LmsParameters> levels)
    {
        if (levels.Length is < 1 or > MaxLevels)
        {
            return -1;
        }

        int total = 4;
        for (int i = 0; i < levels.Length; i++)
        {
            int one = Lms.GetSignatureSize(levels[i]);
            if (one < 0)
            {
                return -1;
            }

            total += one;
            if (i < levels.Length - 1)
            {
                total += Lms.GetPublicKeySize(levels[i + 1].Lms);
            }
        }

        return total;
    }

    /// <summary>Verifies an HSS signature (RFC 8554 algorithm 6).</summary>
    /// <param name="publicKey">The HSS public key: level count L (4 bytes) || the root tree's LMS public key.</param>
    /// <param name="message">The signed message, any length.</param>
    /// <param name="signature">The signature: Nspk (4 bytes, L - 1) || for each of the upper levels the LMS signature and the next tree's public key
    /// || the bottom tree's LMS signature on the message.</param>
    /// <returns><c>true</c> only when the signature is well formed and valid at every level.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length < 8 || signature.Length < 4)
        {
            return false;
        }

        uint levels = BinaryPrimitives.ReadUInt32BigEndian(publicKey);
        uint upper = BinaryPrimitives.ReadUInt32BigEndian(signature);
        if (levels is < 1 or > MaxLevels || upper != levels - 1)
        {
            return false;
        }

        ReadOnlySpan<byte> key = publicKey[4..];
        int offset = 4;
        for (uint i = 0; i < upper; i++)
        {
            if (!TryLmsSignatureLength(signature[offset..], out int length))
            {
                return false;
            }

            ReadOnlySpan<byte> lmsSignature = signature.Slice(offset, length);
            offset += length;
            if (signature.Length - offset < 4
                || !LmsSet.TryGet(BinaryPrimitives.ReadUInt32BigEndian(signature[offset..]), out LmsSet next)
                || signature.Length - offset < next.PublicKeySize)
            {
                return false;
            }

            // RFC 8554 algorithm 6: each upper signature signs the encoded public key of the tree below it.
            ReadOnlySpan<byte> nextKey = signature.Slice(offset, next.PublicKeySize);
            offset += next.PublicKeySize;
            if (!Lms.Verify(key, nextKey, lmsSignature))
            {
                return false;
            }

            key = nextKey;
        }

        if (!TryLmsSignatureLength(signature[offset..], out int lastLength) || offset + lastLength != signature.Length)
        {
            return false;
        }

        return Lms.Verify(key, message, signature[offset..]);
    }

    // The length of the LMS signature at the start of the span, read from its two type codes.
    private static bool TryLmsSignatureLength(ReadOnlySpan<byte> signature, out int length)
    {
        length = 0;
        if (signature.Length < 8 || !LmotsSet.TryGet(BinaryPrimitives.ReadUInt32BigEndian(signature[4..]), out LmotsSet ots))
        {
            return false;
        }

        int typeAt = 4 + ots.SignatureSize;
        if (signature.Length < typeAt + 4 || !LmsSet.TryGet(BinaryPrimitives.ReadUInt32BigEndian(signature[typeAt..]), out LmsSet lms))
        {
            return false;
        }

        length = Lms.SignatureSize(lms, ots);
        return signature.Length >= length;
    }
}

/// <summary>
/// The signing engine behind <see cref="HssPrivateKey"/> and <see cref="LmsPrivateKey"/>. The whole secret state besides the leaf
/// counter is two byte strings (a master seed and identifier); every lower tree's identifier and seed are derived from them and the
/// tree's position, so the leaf counter held by the <see cref="ISignatureStateStore"/> fully describes where the key is.
/// </summary>
internal sealed class HssSigner : IDisposable
{
    private const int ExportVersion = 1;
    private readonly LmsParameters[] _levels;
    private readonly LmsSet[] _lms;
    private readonly LmotsSet[] _ots;
    private readonly PinnedSecret _seed;
    private readonly byte[] _id;
    private readonly ISignatureStateStore _store;
    private readonly int _batch;
    private readonly ulong _capacity;
    private readonly object _lock = new();
    private readonly LevelState[] _state;
    private ulong _leaseNext;
    private ulong _leaseEnd;
    private bool _disposed;

    private HssSigner(LmsParameters[] levels, LmsSet[] lms, LmotsSet[] ots, PinnedSecret seed, byte[] id, ISignatureStateStore store, int batch, ulong capacity, byte[]? publicKey)
    {
        _levels = levels;
        _lms = lms;
        _ots = ots;
        _seed = seed;
        _id = id;
        _store = store;
        _batch = batch;
        _capacity = capacity;
        _state = new LevelState[levels.Length];
        for (int i = 0; i < _state.Length; i++)
        {
            _state[i] = new LevelState();
        }

        PublicKey = publicKey ?? [];
    }

    private sealed class LevelState
    {
        public ulong TreeIndex = ulong.MaxValue;
        public LmsTree? Tree;
        public ulong SignedLeaf = ulong.MaxValue;
        public byte[]? ChildSignature;
    }

    /// <summary>The HSS public key: L || the root tree's LMS public key.</summary>
    public byte[] PublicKey { get; private set; }

    public int Levels => _levels.Length;

    public ulong Capacity => _capacity;

    public int SignatureSize => Hss.GetSignatureSize(_levels);

    public ulong Remaining
    {
        get
        {
            lock (_lock)
            {
                ThrowIfDisposed();
                ulong unreserved = _capacity - _store.NextUnreserved(_capacity);
                return unreserved + (_leaseEnd - _leaseNext);
            }
        }
    }

    /// <summary>Checks the levels and returns their sets; the key supports one hash and node size across all levels.</summary>
    private static void Resolve(ReadOnlySpan<LmsParameters> levels, out LmsSet[] lms, out LmotsSet[] ots, out ulong capacity)
    {
        if (levels.Length is < 1 or > Hss.MaxLevels)
        {
            throw new ArgumentException("An HSS key has between 1 and 8 levels.", nameof(levels));
        }

        lms = new LmsSet[levels.Length];
        ots = new LmotsSet[levels.Length];
        int totalHeight = 0;
        for (int i = 0; i < levels.Length; i++)
        {
            if (!LmsSet.TryGet((uint)levels[i].Lms, out lms[i]) || !LmotsSet.TryGet((uint)levels[i].Lmots, out ots[i]))
            {
                throw new ArgumentException("A parameter set is not defined.", nameof(levels));
            }

            if (!lms[i].Matches(ots[i]))
            {
                throw new ArgumentException("The LM-OTS parameter set must use the same hash and output size as its LMS tree.", nameof(levels));
            }

            if (lms[i].Kind != lms[0].Kind || lms[i].M != lms[0].M)
            {
                throw new ArgumentException("All levels of a key to be signed with must use the same hash and output size.", nameof(levels));
            }

            totalHeight += lms[i].H;
        }

        if (totalHeight > 63)
        {
            throw new ArgumentException("The levels' heights add up to more than 63; a key must have at most 2^63 signatures.", nameof(levels));
        }

        capacity = 1UL << totalHeight;
    }

    /// <summary>Creates a key from its master seed and identifier, and builds its root tree.</summary>
    public static HssSigner Create(ReadOnlySpan<LmsParameters> levels, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> id, ISignatureStateStore store, int reservationSize)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentOutOfRangeException.ThrowIfLessThan(reservationSize, 1);
        Resolve(levels, out LmsSet[] lms, out LmotsSet[] ots, out ulong capacity);
        if (seed.Length != lms[0].M)
        {
            throw new ArgumentException($"The seed must be {lms[0].M} bytes for this parameter set.", nameof(seed));
        }

        if (id.Length != Lms.IdentifierSize)
        {
            throw new ArgumentException("The identifier must be 16 bytes.", nameof(id));
        }

        var signer = new HssSigner(levels.ToArray(), lms, ots, new PinnedSecret(seed), id.ToArray(), store, reservationSize, capacity, null);
        try
        {
            LmsTree root = LmsTree.Build(lms[0], ots[0], id, seed);
            signer._state[0].Tree = root;
            signer._state[0].TreeIndex = 0;
            byte[] pub = new byte[4 + root.PublicKey.Length];
            BinaryPrimitives.WriteUInt32BigEndian(pub, (uint)levels.Length);
            root.PublicKey.CopyTo(pub, 4);
            signer.PublicKey = pub;
            store.AdvanceTo(capacity, 0); // binds the store to this key's capacity
            return signer;
        }
        catch
        {
            signer.Dispose();
            throw;
        }
    }

    /// <summary>Restores a key from <see cref="Export"/>; the store is moved forward to the exported counter if it is behind.</summary>
    public static HssSigner Import(ReadOnlySpan<byte> blob, ISignatureStateStore store, int reservationSize)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentOutOfRangeException.ThrowIfLessThan(reservationSize, 1);
        if (blob.Length < 3 || blob[0] != ExportVersion || blob[1] == 0 || blob[1] > Hss.MaxLevels)
        {
            throw new CryptographicException("The serialised key is not an HSS or LMS private key.");
        }

        int count = blob[1];
        if (blob.Length < 2 + (count * 8))
        {
            throw new CryptographicException("The serialised key is truncated.");
        }

        var levels = new LmsParameters[count];
        for (int i = 0; i < count; i++)
        {
            levels[i] = new LmsParameters(
                (LmsType)BinaryPrimitives.ReadUInt32BigEndian(blob[(2 + (i * 8))..]),
                (LmotsType)BinaryPrimitives.ReadUInt32BigEndian(blob[(6 + (i * 8))..]));
        }

        try
        {
            Resolve(levels, out LmsSet[] lms, out LmotsSet[] ots, out ulong capacity);
            int at = 2 + (count * 8);
            int pubLength = 4 + lms[0].PublicKeySize;
            int expected = at + lms[0].M + 16 + 8 + pubLength + 8;
            if (blob.Length != expected)
            {
                throw new CryptographicException("The serialised key has the wrong length.");
            }

            Span<byte> check = stackalloc byte[32]; // fixed small buffer
            SHA256.HashData(blob[..(expected - 8)], check);
            if (!CryptographicOperations.FixedTimeEquals(check[..8], blob[(expected - 8)..]))
            {
                throw new CryptographicException("The serialised key is damaged (check value mismatch).");
            }

            ReadOnlySpan<byte> seed = blob.Slice(at, lms[0].M);
            ReadOnlySpan<byte> id = blob.Slice(at + lms[0].M, 16);
            ulong counter = BinaryPrimitives.ReadUInt64BigEndian(blob[(at + lms[0].M + 16)..]);
            ReadOnlySpan<byte> pub = blob.Slice(at + lms[0].M + 24, pubLength);
            if (BinaryPrimitives.ReadUInt32BigEndian(pub) != (uint)count || counter > capacity)
            {
                throw new CryptographicException("The serialised key is inconsistent.");
            }

            // The counter in the file can only move the store forward: a store that has already handed out more is never wound back.
            store.AdvanceTo(capacity, counter);
            return new HssSigner(levels, lms, ots, new PinnedSecret(seed), id.ToArray(), store, reservationSize, capacity, pub.ToArray());
        }
        catch (ArgumentException e)
        {
            throw new CryptographicException("The serialised key has an unusable parameter set.", e);
        }
    }

    /// <summary>Serialises the secret key: version, level count, types, seed, I, the counter, the public key, a check value.</summary>
    public byte[] Export()
    {
        lock (_lock)
        {
            ThrowIfDisposed();
            int n = _lms[0].M;
            byte[] blob = new byte[2 + (_levels.Length * 8) + n + 16 + 8 + PublicKey.Length + 8];
            blob[0] = ExportVersion;
            blob[1] = (byte)_levels.Length;
            for (int i = 0; i < _levels.Length; i++)
            {
                BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(2 + (i * 8)), (uint)_levels[i].Lms);
                BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(6 + (i * 8)), (uint)_levels[i].Lmots);
            }

            int at = 2 + (_levels.Length * 8);
            _seed.ReadOnlySpan.CopyTo(blob.AsSpan(at));
            _id.CopyTo(blob.AsSpan(at + n));
            // Leaves reserved but not yet used count as used: the exported key must never hand one out.
            BinaryPrimitives.WriteUInt64BigEndian(blob.AsSpan(at + n + 16), _store.NextUnreserved(_capacity));
            PublicKey.CopyTo(blob.AsSpan(at + n + 24));
            Span<byte> check = stackalloc byte[32]; // fixed small buffer
            SHA256.HashData(blob.AsSpan(0, blob.Length - 8), check);
            check[..8].CopyTo(blob.AsSpan(blob.Length - 8));
            return blob;
        }
    }

    /// <summary>Signs a message with the next unused leaf; the leaf is reserved in the store before anything is computed with it.</summary>
    public int Sign(ReadOnlySpan<byte> message, Span<byte> signature)
    {
        lock (_lock)
        {
            ThrowIfDisposed();
            int size = SignatureSize;
            if (signature.Length < size)
            {
                throw new ArgumentException($"The signature buffer must hold {size} bytes.", nameof(signature));
            }

            if (_leaseNext == _leaseEnd)
            {
                // SP 800-208 section 8.1: the advanced counter is stored durably before any signature is released.
                ulong got = _store.Reserve(_capacity, (ulong)_batch, out ulong first);
                if (got == 0)
                {
                    throw new SignatureStateExhaustedException();
                }

                _leaseNext = first;
                _leaseEnd = first + got;
            }

            ulong index = _leaseNext++;
            SignAt(index, message, signature[..size]);
            return size;
        }
    }

    private void SignAt(ulong index, ReadOnlySpan<byte> message, Span<byte> signature)
    {
        int count = _levels.Length;
        var leaves = new ulong[count];
        var trees = new ulong[count];
        ulong rest = index;
        for (int level = count - 1; level >= 0; level--)
        {
            int h = _lms[level].H;
            leaves[level] = rest & ((1UL << h) - 1);
            rest >>= h;
            trees[level] = rest;
        }

        BinaryPrimitives.WriteUInt32BigEndian(signature, (uint)(count - 1));
        int offset = 4;
        Span<byte> c = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        for (int level = 0; level < count; level++)
        {
            LmsTree tree = TreeAt(level, trees[level]);
            if (level == count - 1)
            {
                RandomNumberGenerator.Fill(c[..tree.N]);
                tree.Sign((uint)leaves[level], message, c, signature[offset..]);
                break;
            }

            // The tree's signature on the next tree's public key is deterministic (RFC 8554 appendix A randomiser), so it is
            // computed once per (tree, leaf) and kept; the signed tree is the one below.
            LevelState st = _state[level];
            if (st.ChildSignature is null || st.SignedLeaf != leaves[level])
            {
                LmsTree child = TreeAt(level + 1, trees[level + 1]);
                byte[] childSig = new byte[tree.SignatureSize];
                tree.DerivedRandomizer((uint)leaves[level], c);
                tree.Sign((uint)leaves[level], child.PublicKey, c, childSig);
                st.ChildSignature = childSig;
                st.SignedLeaf = leaves[level];
            }

            st.ChildSignature.CopyTo(signature[offset..]);
            offset += st.ChildSignature.Length;
            LmsTree below = TreeAt(level + 1, trees[level + 1]);
            below.PublicKey.CopyTo(signature[offset..]);
            offset += below.PublicKey.Length;
        }

        CryptographicOperations.ZeroMemory(c);
    }

    // The tree at a level for a tree index, built (and its predecessor's state replaced) when the key has moved on to it.
    private LmsTree TreeAt(int level, ulong treeIndex)
    {
        LevelState st = _state[level];
        if (st.Tree is not null && st.TreeIndex == treeIndex)
        {
            return st.Tree;
        }

        st.Tree?.Dispose();
        st.Tree = null;
        st.ChildSignature = null;
        st.SignedLeaf = ulong.MaxValue;
        Span<byte> id = stackalloc byte[16]; // fixed small buffer
        Span<byte> seed = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        if (level == 0)
        {
            _id.CopyTo(id);
            _seed.ReadOnlySpan.CopyTo(seed);
        }
        else
        {
            Derive(level, treeIndex, id, seed);
        }

        LmsTree tree = LmsTree.Build(_lms[level], _ots[level], id, seed);
        CryptographicOperations.ZeroMemory(seed);
        if (level == 0 && !tree.PublicKey.AsSpan().SequenceEqual(PublicKey.AsSpan(4))) // public data
        {
            tree.Dispose();
            throw new CryptographicException("The key material does not match the public key it was stored with.");
        }

        st.Tree = tree;
        st.TreeIndex = treeIndex;
        return tree;
    }

    // The identifier and seed of a lower tree come from the master seed and the tree's position, so the counter is the only
    // state: id || seed = H(I || u64str(tree) || u16str(0xFFFD) || u8str(level) || u8str(part) || SEED), part 0 for I and 1 for SEED
    // (an addition in the spirit of RFC 8554 appendix A, which leaves the derivation of lower trees to the implementation).
    private void Derive(int level, ulong treeIndex, Span<byte> id, Span<byte> seed)
    {
        int n = _lms[0].M;
        Span<byte> input = stackalloc byte[16 + 8 + 2 + 1 + 1 + Lmots.MaxN]; // fixed small buffer
        _id.CopyTo(input);
        BinaryPrimitives.WriteUInt64BigEndian(input[16..], treeIndex);
        BinaryPrimitives.WriteUInt16BigEndian(input[24..], 0xFFFD);
        input[26] = (byte)level;
        _seed.ReadOnlySpan.CopyTo(input[28..]);
        Span<byte> part = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        HbsHash hash = _lms[0].Hash;
        input[27] = 0;
        hash.Hash(input[..(28 + n)], part);
        part[..16].CopyTo(id);
        input[27] = 1;
        hash.Hash(input[..(28 + n)], seed);
        CryptographicOperations.ZeroMemory(input);
        CryptographicOperations.ZeroMemory(part);
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    public void Dispose()
    {
        lock (_lock)
        {
            _disposed = true;
            _seed.Dispose();
            foreach (LevelState st in _state)
            {
                st.Tree?.Dispose();
                st.Tree = null;
            }
        }
    }
}

/// <summary>
/// An HSS signing key (RFC 8554 section 6; NIST SP 800-208): one to eight LMS trees, the root tree signing each tree below it and
/// the bottom tree signing messages. A single level is an ordinary LMS key; <see cref="LmsPrivateKey"/> wraps that case.
/// </summary>
/// <remarks>
/// <para><b>State.</b> Every signature uses one leaf once. The key reserves the leaf in its <see cref="ISignatureStateStore"/>
/// before it computes anything with it (SP 800-208 sections 8.1 and 9.1), so a crash loses leaves and never repeats one.
/// <see cref="RemainingSignatures"/> counts what is left; at zero, <see cref="Sign(ReadOnlySpan{byte}, Span{byte})"/> throws
/// <see cref="SignatureStateExhaustedException"/>. One store must serve one key and one process at a time per key object; any number
/// of key objects and processes may share a file-backed store and will never receive the same leaf.</para>
/// <para><b>What is stored where.</b> The key holds a master seed and identifier (secret, in a pinned buffer zeroed on dispose); the
/// seeds of every lower tree are derived from them and the tree's position. The store holds the leaf counter. The signature on each
/// lower tree's public key is deterministic (the randomiser of RFC 8554 appendix A), so signing it again after a restart yields
/// the same bytes; SP 800-208 section 8.1 footnote 9 asks for that signature to be made once, which a key held in one process does.</para>
/// <para><b>Cost.</b> Creating a key computes every leaf of its root tree, and moving to a new lower tree computes every leaf of
/// that tree: the time grows with 2^h and with the Winternitz width. Keep heights small where signing speed matters.</para>
/// <para><b>How secrets are handled.</b> No secret-dependent branch or index: the secret seed feeds hash inputs only, and loop bounds come
/// from the message digest, which is public.</para>
/// <para>A <see cref="HssPrivateKey"/> may be shared between threads; signing is serialised.</para>
/// </remarks>
public sealed class HssPrivateKey : IDisposable
{
    private readonly HssSigner _signer;

    private HssPrivateKey(HssSigner signer)
    {
        _signer = signer;
    }

    /// <summary>Generates a key from the platform's random number generator.</summary>
    /// <param name="levels">The parameters of each level, from the root down; one to eight, all with the same hash and output size, and heights adding up to at most 63.</param>
    /// <param name="store">Where the leaf counter lives. A new key needs a store that is empty (counter 0).</param>
    /// <param name="reservationSize">How many leaves to reserve at a time. 1 (the default) makes every signature durable on its own; a larger value
    /// trades leaves lost at a crash for fewer writes.</param>
    /// <exception cref="ArgumentException">The levels are not usable.</exception>
    public static HssPrivateKey Generate(ReadOnlySpan<LmsParameters> levels, ISignatureStateStore store, int reservationSize = 1)
    {
        if (levels.IsEmpty || !LmsSet.TryGet((uint)levels[0].Lms, out LmsSet first))
        {
            throw new ArgumentException("The levels are empty or the first parameter set is not defined.", nameof(levels));
        }

        Span<byte> seed = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        Span<byte> id = stackalloc byte[Lms.IdentifierSize]; // fixed small buffer
        RandomNumberGenerator.Fill(seed[..first.M]);
        RandomNumberGenerator.Fill(id);
        try
        {
            return FromSeed(levels, seed[..first.M], id, store, reservationSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Creates a key from a given master seed and identifier, for known-answer tests and key ceremonies. The same inputs always give the same public key.</summary>
    /// <param name="levels">As for <see cref="Generate"/>.</param>
    /// <param name="seed">The master seed: n bytes (24 or 32, as the parameter sets say). It must come from a strong random source.</param>
    /// <param name="identifier">The 16-byte root tree identifier I. It must be random and not reused for another key.</param>
    /// <param name="store">As for <see cref="Generate"/>.</param>
    /// <param name="reservationSize">As for <see cref="Generate"/>.</param>
    /// <exception cref="ArgumentException">A length or a parameter set is wrong.</exception>
    public static HssPrivateKey FromSeed(ReadOnlySpan<LmsParameters> levels, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> identifier, ISignatureStateStore store, int reservationSize = 1) =>
        new(HssSigner.Create(levels, seed, identifier, store, reservationSize));

    /// <summary>Restores a key from <see cref="Export"/>.</summary>
    /// <param name="serialised">The exported bytes.</param>
    /// <param name="store">The key's store. If its counter is behind the one in the export it is moved forward; it is never moved back.</param>
    /// <param name="reservationSize">As for <see cref="Generate"/>.</param>
    /// <exception cref="CryptographicException">The bytes are not a key of this kind, are damaged or are inconsistent.</exception>
    public static HssPrivateKey Import(ReadOnlySpan<byte> serialised, ISignatureStateStore store, int reservationSize = 1) =>
        new(HssSigner.Import(serialised, store, reservationSize));

    /// <summary>The HSS public key: the level count (4 bytes) followed by the root tree's LMS public key.</summary>
    public ReadOnlySpan<byte> PublicKey => _signer.PublicKey;

    /// <summary>The number of tree levels.</summary>
    public int Levels => _signer.Levels;

    /// <summary>The size of every signature in bytes.</summary>
    public int SignatureSize => _signer.SignatureSize;

    /// <summary>How many signatures the key can still make, counting leaves this object has reserved but not used.</summary>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public ulong RemainingSignatures => _signer.Remaining;

    /// <summary>Signs <paramref name="message"/> with the next unused leaf.</summary>
    /// <param name="message">The message, any length.</param>
    /// <param name="signature">Receives the signature; at least <see cref="SignatureSize"/> bytes.</param>
    /// <returns>The number of bytes written, <see cref="SignatureSize"/>.</returns>
    /// <exception cref="SignatureStateExhaustedException">No unused leaf is left; nothing was signed.</exception>
    /// <exception cref="SignatureStateException">The store is damaged or does not match the key.</exception>
    /// <exception cref="ArgumentException">The buffer is too small.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public int Sign(ReadOnlySpan<byte> message, Span<byte> signature) => _signer.Sign(message, signature);

    /// <summary>Signs <paramref name="message"/> and returns the signature.</summary>
    /// <param name="message">The message, any length.</param>
    /// <exception cref="SignatureStateExhaustedException">No unused leaf is left; nothing was signed.</exception>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        byte[] signature = new byte[SignatureSize];
        Sign(message, signature);
        return signature;
    }

    /// <summary>
    /// Serialises the secret key together with the current leaf counter, for backup or transfer to the process that will keep
    /// signing. The bytes are secret. A copy that is kept while the key goes on signing becomes stale, and signing from it would repeat
    /// leaves unless its store is shared; NIST SP 800-208 section 8.1 forbids exporting private keys from a validated module.
    /// </summary>
    public byte[] Export() => _signer.Export();

    /// <summary>Zeroes the secret material.</summary>
    public void Dispose() => _signer.Dispose();
}

/// <summary>
/// An LMS signing key (RFC 8554 section 5): a single tree of 2^h one-time leaves. It is an <see cref="HssPrivateKey"/> with one
/// level, with the HSS framing removed from the public key and the signature, so they are the bytes RFC 8554 sections 5.3 and 5.4
/// define. See <see cref="HssPrivateKey"/> for how state, cost and the handling of secrets work.
/// </summary>
public sealed class LmsPrivateKey : IDisposable
{
    private readonly HssSigner _signer;

    private LmsPrivateKey(HssSigner signer)
    {
        _signer = signer;
    }

    /// <summary>Generates a key from the platform's random number generator.</summary>
    /// <param name="parameters">The tree and one-time-signature parameter sets.</param>
    /// <param name="store">Where the leaf counter lives; empty for a new key.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time; see <see cref="HssPrivateKey.Generate"/>.</param>
    public static LmsPrivateKey Generate(LmsParameters parameters, ISignatureStateStore store, int reservationSize = 1)
    {
        if (!LmsSet.TryGet((uint)parameters.Lms, out LmsSet set))
        {
            throw new ArgumentException("The parameter set is not defined.", nameof(parameters));
        }

        Span<byte> seed = stackalloc byte[Lmots.MaxN]; // fixed small buffer
        Span<byte> id = stackalloc byte[Lms.IdentifierSize]; // fixed small buffer
        RandomNumberGenerator.Fill(seed[..set.M]);
        RandomNumberGenerator.Fill(id);
        try
        {
            return FromSeed(parameters, seed[..set.M], id, store, reservationSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Creates a key from a master seed (n bytes) and a 16-byte identifier; the same inputs give the same public key.</summary>
    /// <param name="parameters">The tree and one-time-signature parameter sets.</param>
    /// <param name="seed">The seed SEED of RFC 8554 appendix A.</param>
    /// <param name="identifier">The key pair identifier I.</param>
    /// <param name="store">Where the leaf counter lives; empty for a new key.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    public static LmsPrivateKey FromSeed(LmsParameters parameters, ReadOnlySpan<byte> seed, ReadOnlySpan<byte> identifier, ISignatureStateStore store, int reservationSize = 1) =>
        new(HssSigner.Create([parameters], seed, identifier, store, reservationSize));

    /// <summary>Restores a key from <see cref="Export"/>.</summary>
    /// <param name="serialised">The exported bytes.</param>
    /// <param name="store">The key's store; moved forward to the exported counter if behind, never back.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    /// <exception cref="CryptographicException">The bytes are damaged, inconsistent or not a single-tree key.</exception>
    public static LmsPrivateKey Import(ReadOnlySpan<byte> serialised, ISignatureStateStore store, int reservationSize = 1)
    {
        HssSigner signer = HssSigner.Import(serialised, store, reservationSize);
        if (signer.Levels != 1)
        {
            signer.Dispose();
            throw new CryptographicException("The serialised key has several levels; import it as an HssPrivateKey.");
        }

        return new LmsPrivateKey(signer);
    }

    /// <summary>The LMS public key: lms type || LM-OTS type || I || T[1].</summary>
    public ReadOnlySpan<byte> PublicKey => _signer.PublicKey.AsSpan(4);

    /// <summary>The size of every signature in bytes.</summary>
    public int SignatureSize => _signer.SignatureSize - 4;

    /// <summary>How many signatures the key can still make, counting leaves this object has reserved but not used.</summary>
    public ulong RemainingSignatures => _signer.Remaining;

    /// <summary>Signs <paramref name="message"/> with the next unused leaf (RFC 8554 algorithm 5).</summary>
    /// <param name="message">The message, any length.</param>
    /// <param name="signature">Receives the signature; at least <see cref="SignatureSize"/> bytes.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="SignatureStateExhaustedException">No unused leaf is left; nothing was signed.</exception>
    public int Sign(ReadOnlySpan<byte> message, Span<byte> signature)
    {
        if (signature.Length < SignatureSize)
        {
            throw new ArgumentException($"The signature buffer must hold {SignatureSize} bytes.", nameof(signature));
        }

        byte[] hss = new byte[_signer.SignatureSize];
        _signer.Sign(message, hss);
        hss.AsSpan(4).CopyTo(signature);
        return SignatureSize;
    }

    /// <summary>Signs <paramref name="message"/> and returns the signature.</summary>
    /// <param name="message">The message, any length.</param>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        byte[] signature = new byte[SignatureSize];
        Sign(message, signature);
        return signature;
    }

    /// <summary>Serialises the secret key and counter; see <see cref="HssPrivateKey.Export"/> for the cautions.</summary>
    public byte[] Export() => _signer.Export();

    /// <summary>Zeroes the secret material.</summary>
    public void Dispose() => _signer.Dispose();
}
