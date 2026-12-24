using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The signing engine behind <see cref="XmssPrivateKey"/> and <see cref="XmssMtPrivateKey"/>. The secret state besides the leaf
/// counter is S_XMSS and SK_PRF; every WOTS+ private element is derived from S_XMSS and its address, so the counter held by the
/// <see cref="ISignatureStateStore"/> fully describes where the key is (for XMSS^MT it is the global index idx of RFC 8391 section 4.2.2).
/// </summary>
internal sealed class XmssSigner : IDisposable
{
    private const int ExportVersion = 1;
    private readonly XmssSet _set;
    private readonly PinnedSecret _secret; // S_XMSS (n) || SK_PRF (n)
    private readonly byte[] _seed;
    private readonly byte[] _root;
    private readonly ISignatureStateStore _store;
    private readonly int _batch;
    private readonly ulong _capacity;
    private readonly object _lock = new();
    private readonly Layer[] _layers;
    private ulong _leaseNext;
    private ulong _leaseEnd;
    private bool _disposed;

    private XmssSigner(XmssSet set, PinnedSecret secret, byte[] seed, byte[] root, ISignatureStateStore store, int batch)
    {
        _set = set;
        _secret = secret;
        _seed = seed;
        _root = root;
        _store = store;
        _batch = batch;
        _capacity = 1UL << set.H;
        _layers = new Layer[set.D];
        for (int i = 0; i < _layers.Length; i++)
        {
            _layers[i] = new Layer();
        }

        PublicKey = new byte[set.PublicKeySize];
        BinaryPrimitives.WriteUInt32BigEndian(PublicKey, set.Code);
        root.CopyTo(PublicKey, 4);
        seed.CopyTo(PublicKey, 4 + set.N);
    }

    private sealed class Layer
    {
        public ulong TreeIndex = ulong.MaxValue;
        public MerkleTree? Tree;
        public ulong SignedLeaf = ulong.MaxValue;
        public byte[]? ReducedSignature;
    }

    /// <summary>The public key: OID || root || SEED.</summary>
    public byte[] PublicKey { get; }

    public int SignatureSize => _set.SignatureSize;

    public bool MultiTree => _set.MultiTree;

    public uint Code => _set.Code;

    public ulong Remaining
    {
        get
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return (_capacity - _store.NextUnreserved(_capacity)) + (_leaseEnd - _leaseNext);
            }
        }
    }

    /// <summary>Creates a key from its three n-byte secrets and builds the top tree to find the root.</summary>
    public static XmssSigner Create(in XmssSet set, ReadOnlySpan<byte> secretSeed, ReadOnlySpan<byte> prfKey, ReadOnlySpan<byte> publicSeed, ISignatureStateStore store, int reservationSize)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentOutOfRangeException.ThrowIfLessThan(reservationSize, 1);
        int n = set.N;
        if (secretSeed.Length != n || prfKey.Length != n || publicSeed.Length != n)
        {
            throw new ArgumentException($"The secret seed, PRF key and public seed must each be {n} bytes for this parameter set.");
        }

        var secret = new PinnedSecret(2 * n);
        secretSeed.CopyTo(secret.Span);
        prfKey.CopyTo(secret.Span[n..]);
        try
        {
            // RFC 8391 algorithm 10 / SP 800-208 algorithm 10': the root of the top tree is the root of the key.
            var scheme = new XmssTreeScheme(set, publicSeed.ToArray(), secret, (uint)(set.D - 1), 0);
            MerkleTree top = MerkleTree.Build(scheme, set.TreeHeight);
            var signer = new XmssSigner(set, secret, publicSeed.ToArray(), top.Root, store, reservationSize);
            signer._layers[set.D - 1].Tree = top;
            signer._layers[set.D - 1].TreeIndex = 0;
            store.AdvanceTo(signer._capacity, 0); // binds the store to this key's capacity
            return signer;
        }
        catch
        {
            secret.Dispose();
            throw;
        }
    }

    public static XmssSigner Import(ReadOnlySpan<byte> blob, bool multiTree, ISignatureStateStore store, int reservationSize)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentOutOfRangeException.ThrowIfLessThan(reservationSize, 1);
        if (blob.Length < 6 || blob[0] != ExportVersion || blob[1] != (multiTree ? 3 : 2))
        {
            throw new CryptographicException("The serialised key is not a private key of this kind.");
        }

        uint code = BinaryPrimitives.ReadUInt32BigEndian(blob[2..]);
        XmssSet set;
        if (multiTree ? !XmssSet.TryGetXmssMt(code, out set) : !XmssSet.TryGetXmss(code, out set))
        {
            throw new CryptographicException("The serialised key has an unknown parameter set.");
        }

        int n = set.N;
        int expected = 6 + (3 * n) + 8 + n + 8;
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

        ulong capacity = 1UL << set.H;
        ulong counter = BinaryPrimitives.ReadUInt64BigEndian(blob[(6 + (3 * n))..]);
        if (counter > capacity)
        {
            throw new CryptographicException("The serialised key is inconsistent.");
        }

        var secret = new PinnedSecret(2 * n);
        blob.Slice(6, 2 * n).CopyTo(secret.Span);
        byte[] seed = blob.Slice(6 + (2 * n), n).ToArray();
        byte[] root = blob.Slice(6 + (3 * n) + 8, n).ToArray();

        // The counter in the bytes can only move the store forward: a store that has already handed out more is never wound back.
        store.AdvanceTo(capacity, counter);
        return new XmssSigner(set, secret, seed, root, store, reservationSize);
    }

    public byte[] Export()
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            int n = _set.N;
            byte[] blob = new byte[6 + (3 * n) + 8 + n + 8];
            blob[0] = ExportVersion;
            blob[1] = (byte)(_set.MultiTree ? 3 : 2);
            BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(2), _set.Code);
            _secret.ReadOnlySpan.CopyTo(blob.AsSpan(6));
            _seed.CopyTo(blob.AsSpan(6 + (2 * n)));
            // Leaves reserved but not yet used count as used: the exported key must never hand one out.
            BinaryPrimitives.WriteUInt64BigEndian(blob.AsSpan(6 + (3 * n)), _store.NextUnreserved(_capacity));
            _root.CopyTo(blob.AsSpan(6 + (3 * n) + 8));
            Span<byte> check = stackalloc byte[32]; // fixed small buffer
            SHA256.HashData(blob.AsSpan(0, blob.Length - 8), check);
            check[..8].CopyTo(blob.AsSpan(blob.Length - 8));
            return blob;
        }
    }

    public int Sign(ReadOnlySpan<byte> message, Span<byte> signature)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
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

    private void SignAt(ulong idx, ReadOnlySpan<byte> message, Span<byte> signature)
    {
        int n = _set.N;
        int hd = _set.TreeHeight;
        ReadOnlySpan<byte> secretSeed = _secret.ReadOnlySpan[..n];
        ReadOnlySpan<byte> prfKey = _secret.ReadOnlySpan.Slice(n, n);

        // r = PRF(SK_PRF, toByte(idx, 32)); M' = H_msg(r || root || toByte(idx, n), M)   (RFC 8391 algorithm 12)
        Span<byte> m32 = stackalloc byte[32]; // fixed small buffer
        BinaryPrimitives.WriteUInt64BigEndian(m32[24..], idx);
        Span<byte> r = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        XmssHash.Prf(_set, prfKey, m32, r);
        Span<byte> key = stackalloc byte[3 * XmssSet.MaxN]; // fixed small buffer
        r[..n].CopyTo(key);
        _root.CopyTo(key[n..]);
        Span<byte> counter = key.Slice(2 * n, n);
        counter.Clear();
        for (int i = 0; i < 8 && i < n; i++)
        {
            counter[n - 1 - i] = (byte)(idx >> (8 * i));
        }

        Span<byte> digest = stackalloc byte[XmssSet.MaxN]; // fixed small buffer
        XmssHash.HMsg(_set, key[..(3 * n)], message, digest);

        int ib = _set.IndexBytes;
        for (int i = 0; i < ib; i++)
        {
            signature[i] = (byte)(idx >> (8 * (ib - 1 - i)));
        }

        r[..n].CopyTo(signature[ib..]);
        int reduced = (_set.Len + hd) * n;
        int offset = ib + n;

        var leaves = new ulong[_set.D];
        var trees = new ulong[_set.D];
        ulong rest = idx;
        for (int layer = 0; layer < _set.D; layer++)
        {
            leaves[layer] = rest & ((1UL << hd) - 1);
            rest >>= hd;
            trees[layer] = rest;
        }

        Span<uint> adrs = stackalloc uint[8]; // fixed small buffer
        for (int layer = 0; layer < _set.D; layer++)
        {
            Span<byte> part = signature.Slice(offset, reduced);
            MerkleTree tree = TreeAt(layer, trees[layer]);
            if (layer == 0)
            {
                WotsSignature(digest[..n], secretSeed, 0, trees[0], leaves[0], part[..(_set.Len * n)], adrs);
            }
            else
            {
                // The signature on the root of the tree below is a function of (tree, leaf) alone, so it is made once and kept
                // (SP 800-208 section 8.1, footnote 9).
                Layer st = _layers[layer];
                if (st.ReducedSignature is null || st.SignedLeaf != leaves[layer])
                {
                    byte[] rootBelow = TreeAt(layer - 1, trees[layer - 1]).Root;
                    byte[] stored = new byte[_set.Len * n];
                    WotsSignature(rootBelow, secretSeed, (uint)layer, trees[layer], leaves[layer], stored, adrs);
                    st.ReducedSignature = stored;
                    st.SignedLeaf = leaves[layer];
                }

                st.ReducedSignature.CopyTo(part);
            }

            tree.AuthPath(leaves[layer], part[(_set.Len * n)..]);
            offset += reduced;
        }

        CryptographicOperations.ZeroMemory(r);
        CryptographicOperations.ZeroMemory(m32);
    }

    private void WotsSignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> secretSeed, uint layer, ulong tree, ulong leaf, Span<byte> destination, Span<uint> adrs)
    {
        Adrs.Reset(adrs, layer, tree);
        adrs[4] = (uint)leaf;
        Wots.Sign(_set, message, secretSeed, _seed, adrs, destination);
    }

    private MerkleTree TreeAt(int layer, ulong treeIndex)
    {
        Layer st = _layers[layer];
        if (st.Tree is not null && st.TreeIndex == treeIndex)
        {
            return st.Tree;
        }

        st.Tree = null;
        st.ReducedSignature = null;
        st.SignedLeaf = ulong.MaxValue;
        MerkleTree tree = MerkleTree.Build(new XmssTreeScheme(_set, _seed, _secret, (uint)layer, treeIndex), _set.TreeHeight);
        if (layer == _set.D - 1 && !tree.Root.AsSpan().SequenceEqual(_root)) // public data
        {
            throw new CryptographicException("The key material does not match the public key it was stored with.");
        }

        st.Tree = tree;
        st.TreeIndex = treeIndex;
        return tree;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _disposed = true;
            _secret.Dispose();
            foreach (Layer st in _layers)
            {
                st.Tree = null;
            }
        }
    }
}

/// <summary>
/// An XMSS signing key (RFC 8391 section 4.1; NIST SP 800-208 section 5): one Merkle tree of 2^h WOTS+ one-time keys, with the
/// SP 800-208 pseudorandom key generation.
/// </summary>
/// <remarks>
/// <para><b>State.</b> Every signature uses one leaf once. The key reserves the leaf in its <see cref="ISignatureStateStore"/> before
/// it computes anything with it (SP 800-208 sections 8.1 and 9.1), so a crash loses leaves and never repeats one.
/// <see cref="RemainingSignatures"/> counts what is left; at zero, <see cref="Sign(ReadOnlySpan{byte}, Span{byte})"/> throws
/// <see cref="SignatureStateExhaustedException"/>. Any number of key objects and processes may share a file-backed store and will
/// never receive the same leaf.</para>
/// <para><b>Cost.</b> Creating a key computes every leaf of the tree; the time grows with 2^h.</para>
/// <para><b>How secrets are handled.</b> No secret-dependent branch or index: the secrets only feed hash inputs, and the number of hash
/// iterations per chain comes from the message digest, which is public.</para>
/// <para>The signing key may be shared between threads; signing is serialised.</para>
/// </remarks>
public sealed class XmssPrivateKey : IDisposable
{
    private readonly XmssSigner _signer;

    private XmssPrivateKey(XmssSigner signer)
    {
        _signer = signer;
    }

    /// <summary>Generates a key from the platform's random number generator.</summary>
    /// <param name="type">The parameter set.</param>
    /// <param name="store">Where the leaf counter lives; empty for a new key.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time. 1 (the default) makes every signature durable on its own.</param>
    /// <exception cref="ArgumentException">The parameter set is not defined.</exception>
    public static XmssPrivateKey Generate(XmssType type, ISignatureStateStore store, int reservationSize = 1)
    {
        if (!XmssSet.TryGetXmss((uint)type, out XmssSet set))
        {
            throw new ArgumentException("The parameter set is not defined.", nameof(type));
        }

        Span<byte> secrets = stackalloc byte[3 * XmssSet.MaxN]; // fixed small buffer
        RandomNumberGenerator.Fill(secrets[..(3 * set.N)]);
        try
        {
            return FromSeeds(type, secrets[..set.N], secrets.Slice(set.N, set.N), secrets.Slice(2 * set.N, set.N), store, reservationSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secrets);
        }
    }

    /// <summary>Creates a key from its three n-byte secrets, for known-answer tests and key ceremonies. The same inputs always give the same public key.</summary>
    /// <param name="type">The parameter set.</param>
    /// <param name="secretSeed">S_XMSS, the seed of the WOTS+ private elements. Secret; from a strong random source.</param>
    /// <param name="prfKey">SK_PRF, the key of the message randomiser. Secret; from a strong random source.</param>
    /// <param name="publicSeed">SEED, the public seed of the hash randomisation. From a strong random source.</param>
    /// <param name="store">Where the leaf counter lives; empty for a new key.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    /// <exception cref="ArgumentException">A length or the parameter set is wrong.</exception>
    public static XmssPrivateKey FromSeeds(XmssType type, ReadOnlySpan<byte> secretSeed, ReadOnlySpan<byte> prfKey, ReadOnlySpan<byte> publicSeed, ISignatureStateStore store, int reservationSize = 1)
    {
        if (!XmssSet.TryGetXmss((uint)type, out XmssSet set))
        {
            throw new ArgumentException("The parameter set is not defined.", nameof(type));
        }

        return new XmssPrivateKey(XmssSigner.Create(set, secretSeed, prfKey, publicSeed, store, reservationSize));
    }

    /// <summary>Restores a key from <see cref="Export"/>.</summary>
    /// <param name="serialised">The exported bytes.</param>
    /// <param name="store">The key's store; moved forward to the exported counter if behind, never back.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    /// <exception cref="CryptographicException">The bytes are damaged, inconsistent or not an XMSS key.</exception>
    public static XmssPrivateKey Import(ReadOnlySpan<byte> serialised, ISignatureStateStore store, int reservationSize = 1) =>
        new(XmssSigner.Import(serialised, false, store, reservationSize));

    /// <summary>The public key: the 4-byte parameter-set code, the root node and the public seed (RFC 8391 section 4.1.7).</summary>
    public ReadOnlySpan<byte> PublicKey => _signer.PublicKey;

    /// <summary>The parameter set.</summary>
    public XmssType Type => (XmssType)_signer.Code;

    /// <summary>The size of every signature in bytes.</summary>
    public int SignatureSize => _signer.SignatureSize;

    /// <summary>How many signatures the key can still make, counting leaves this object has reserved but not used.</summary>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public ulong RemainingSignatures => _signer.Remaining;

    /// <summary>Signs <paramref name="message"/> with the next unused leaf (RFC 8391 algorithm 12).</summary>
    /// <param name="message">The message, any length.</param>
    /// <param name="signature">Receives the signature; at least <see cref="SignatureSize"/> bytes.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="SignatureStateExhaustedException">No unused leaf is left; nothing was signed.</exception>
    /// <exception cref="SignatureStateException">The store is damaged or does not match the key.</exception>
    /// <exception cref="ArgumentException">The buffer is too small.</exception>
    /// <exception cref="ObjectDisposedException">The key has been disposed.</exception>
    public int Sign(ReadOnlySpan<byte> message, Span<byte> signature) => _signer.Sign(message, signature);

    /// <summary>Signs <paramref name="message"/> and returns the signature.</summary>
    /// <param name="message">The message, any length.</param>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        byte[] signature = new byte[SignatureSize];
        Sign(message, signature);
        return signature;
    }

    /// <summary>Serialises the secret key and the current leaf counter; see <see cref="HssPrivateKey.Export"/> for the cautions that apply equally here.</summary>
    public byte[] Export() => _signer.Export();

    /// <summary>Zeroes the secret material.</summary>
    public void Dispose() => _signer.Dispose();
}

/// <summary>
/// An XMSS^MT signing key (RFC 8391 section 4.2; NIST SP 800-208 section 5): d layers of XMSS trees, each layer signing the roots of the
/// layer below, so 2^h signatures need only trees of height h / d. The signature on the root of every lower tree is made once.
/// State, cost and the handling of secrets are as for <see cref="XmssPrivateKey"/>; the leaf counter is the global index of RFC 8391 section 4.2.2.
/// </summary>
/// <remarks>
/// Creating the key computes every leaf of the top tree, and a signature that moves to a new bottom tree computes every leaf of it, so the
/// time grows with 2^(h / d). The registered sets with h / d = 20 (40/2, 60/3) take hours to create without hardware acceleration; they are
/// supported, and verification is always fast.
/// </remarks>
public sealed class XmssMtPrivateKey : IDisposable
{
    private readonly XmssSigner _signer;

    private XmssMtPrivateKey(XmssSigner signer)
    {
        _signer = signer;
    }

    /// <summary>Generates a key from the platform's random number generator.</summary>
    /// <param name="type">The parameter set.</param>
    /// <param name="store">Where the leaf counter lives; empty for a new key.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    /// <exception cref="ArgumentException">The parameter set is not defined.</exception>
    public static XmssMtPrivateKey Generate(XmssMtType type, ISignatureStateStore store, int reservationSize = 1)
    {
        if (!XmssSet.TryGetXmssMt((uint)type, out XmssSet set))
        {
            throw new ArgumentException("The parameter set is not defined.", nameof(type));
        }

        Span<byte> secrets = stackalloc byte[3 * XmssSet.MaxN]; // fixed small buffer
        RandomNumberGenerator.Fill(secrets[..(3 * set.N)]);
        try
        {
            return FromSeeds(type, secrets[..set.N], secrets.Slice(set.N, set.N), secrets.Slice(2 * set.N, set.N), store, reservationSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secrets);
        }
    }

    /// <summary>Creates a key from its three n-byte secrets; see <see cref="XmssPrivateKey.FromSeeds"/>.</summary>
    /// <param name="type">The parameter set.</param>
    /// <param name="secretSeed">S_XMSS, shared by all trees (SP 800-208 section 6.2).</param>
    /// <param name="prfKey">SK_PRF.</param>
    /// <param name="publicSeed">SEED.</param>
    /// <param name="store">Where the leaf counter lives; empty for a new key.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    public static XmssMtPrivateKey FromSeeds(XmssMtType type, ReadOnlySpan<byte> secretSeed, ReadOnlySpan<byte> prfKey, ReadOnlySpan<byte> publicSeed, ISignatureStateStore store, int reservationSize = 1)
    {
        if (!XmssSet.TryGetXmssMt((uint)type, out XmssSet set))
        {
            throw new ArgumentException("The parameter set is not defined.", nameof(type));
        }

        return new XmssMtPrivateKey(XmssSigner.Create(set, secretSeed, prfKey, publicSeed, store, reservationSize));
    }

    /// <summary>Restores a key from <see cref="Export"/>.</summary>
    /// <param name="serialised">The exported bytes.</param>
    /// <param name="store">The key's store; moved forward to the exported counter if behind, never back.</param>
    /// <param name="reservationSize">How many leaves to reserve at a time.</param>
    /// <exception cref="CryptographicException">The bytes are damaged, inconsistent or not an XMSS^MT key.</exception>
    public static XmssMtPrivateKey Import(ReadOnlySpan<byte> serialised, ISignatureStateStore store, int reservationSize = 1) =>
        new(XmssSigner.Import(serialised, true, store, reservationSize));

    /// <summary>The public key: the 4-byte parameter-set code, the root node and the public seed.</summary>
    public ReadOnlySpan<byte> PublicKey => _signer.PublicKey;

    /// <summary>The parameter set.</summary>
    public XmssMtType Type => (XmssMtType)_signer.Code;

    /// <summary>The size of every signature in bytes.</summary>
    public int SignatureSize => _signer.SignatureSize;

    /// <summary>How many signatures the key can still make, counting leaves this object has reserved but not used.</summary>
    public ulong RemainingSignatures => _signer.Remaining;

    /// <summary>Signs <paramref name="message"/> with the next unused leaf (RFC 8391 algorithm 16).</summary>
    /// <param name="message">The message, any length.</param>
    /// <param name="signature">Receives the signature; at least <see cref="SignatureSize"/> bytes.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="SignatureStateExhaustedException">No unused leaf is left; nothing was signed.</exception>
    public int Sign(ReadOnlySpan<byte> message, Span<byte> signature) => _signer.Sign(message, signature);

    /// <summary>Signs <paramref name="message"/> and returns the signature.</summary>
    /// <param name="message">The message, any length.</param>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        byte[] signature = new byte[SignatureSize];
        Sign(message, signature);
        return signature;
    }

    /// <summary>Serialises the secret key and the current leaf counter; see <see cref="HssPrivateKey.Export"/>.</summary>
    public byte[] Export() => _signer.Export();

    /// <summary>Zeroes the secret material.</summary>
    public void Dispose() => _signer.Dispose();
}
