using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The UMAC message authentication code with AES-128 (RFC 4418), with 32, 64, 96 or 128-bit tags. SSH uses the 64 and 128-bit
/// forms (<c>umac-64@openssh.com</c>, <c>umac-128@openssh.com</c>), with the packet sequence number as an 8-byte nonce.
/// </summary>
/// <remarks>
/// <para><b>A nonce must never authenticate two different messages under one key.</b> Reuse reveals the relation between their
/// hashes and lets an attacker forge tags. The nonce is given when the tag is produced or checked; a counter is the usual choice,
/// and the key must change before it wraps.</para>
/// <para>Set the key once, call <see cref="AppendData"/> as often as a message arrives, then <see cref="GetTagAndReset"/> or
/// <see cref="VerifyTagAndReset"/>, which leave the object ready for the next message. No call allocates after the constructor.
/// An instance is not safe for concurrent use. The derived keys and buffered data are held in pinned buffers that
/// <see cref="Dispose"/> zeroes; the AES key stays inside the platform's handle. Derived keys and pads pass through the AES working
/// buffers, which are zeroed but not pinned, so a moving garbage collection can leave a copy behind. UMAC only authenticates: it does not encrypt.</para>
/// <para>No branch or index depends on the key or the data; only the public lengths decide the work done.</para>
/// </remarks>
public sealed class Umac : IDisposable
{
    /// <summary>The key size in bytes (AES-128, RFC 4418 section 3.1).</summary>
    public const int KeySize = 16;

    /// <summary>The longest accepted nonce, in bytes. The shortest is 1.</summary>
    public const int MaxNonceSize = 16;

    // RFC 4418 section 5: the first layer hashes 1024-byte chunks.
    private const int ChunkSize = 1024;

    // RFC 4418 section 5.3.1: the second layer moves to the 128-bit prime after 2^17 bytes, that is 2^14 first-layer words.
    private const ulong Poly64Words = 1UL << 14;

    // The second layer's words per iteration: the 64-bit accumulator, the 128-bit one, a word waiting for its pair.
    private const int Y64 = 0, Y128High = 1, Y128Low = 2, Pending = 3, L2Words = 4;

    private readonly int _iterations;
    private readonly AesBlockEngine _pad;
    private readonly uint[] _nhKey;
    private readonly ulong[] _polyKey;   // per iteration: k64, k128 high, k128 low
    private readonly ulong[] _innerKey;  // per iteration: the eight third-layer keys, reduced mod 2^36 - 5
    private readonly uint[] _translate;  // per iteration: the third layer's final XOR key
    private readonly ulong[] _l2;
    private readonly PinnedSecret _buffer;
    private int _buffered;
    private ulong _chunks;
    private bool _disposed;

    /// <summary>Creates a UMAC for one key and tag size.</summary>
    /// <param name="key">16 bytes. It is copied; the caller still owns, and should zero, its own copy.</param>
    /// <param name="tagSizeInBytes">4, 8 (UMAC-64), 12 or 16 (UMAC-128).</param>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not 16 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tagSizeInBytes"/> is not 4, 8, 12 or 16.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The platform has no AES (the browser).</exception>
    public Umac(ReadOnlySpan<byte> key, int tagSizeInBytes)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException("A UMAC key is 16 bytes.", nameof(key));
        }

        if (tagSizeInBytes is not (4 or 8 or 12 or 16))
        {
            throw new ArgumentOutOfRangeException(nameof(tagSizeInBytes), "A UMAC tag is 4, 8, 12 or 16 bytes.");
        }

        Platform.RequireAes("UMAC (AES)");
        TagSizeInBytes = tagSizeInBytes;
        _iterations = tagSizeInBytes / 4;
        _nhKey = GC.AllocateArray<uint>((ChunkSize / 4) + ((_iterations - 1) * 4), pinned: true);
        _polyKey = GC.AllocateArray<ulong>(3 * _iterations, pinned: true);
        _innerKey = GC.AllocateArray<ulong>(8 * _iterations, pinned: true);
        _translate = GC.AllocateArray<uint>(_iterations, pinned: true);
        _l2 = GC.AllocateArray<ulong>(L2Words * _iterations, pinned: true);
        _buffer = new PinnedSecret(ChunkSize);

        // RFC 4418 sections 3.2 and 5.1: all internal keys are AES in a counter mode under the user key, one index per use.
        using var kdf = new AesBlockEngine(key, 1088, needDecrypt: false, needCbcEncrypt: false);
        Span<byte> derived = kdf.Buffer;

        Derive(kdf, 1, _nhKey.Length * 4);
        for (int i = 0; i < _nhKey.Length; i++)
        {
            _nhKey[i] = BinaryPrimitives.ReadUInt32BigEndian(derived[(4 * i)..]);
        }

        Derive(kdf, 2, 24 * _iterations);
        for (int i = 0; i < _polyKey.Length; i++)
        {
            // RFC 4418 section 5.3.1: the masks keep the polynomial keys small enough for the reductions below.
            _polyKey[i] = BinaryPrimitives.ReadUInt64BigEndian(derived[(8 * i)..]) & 0x01ffffff01ffffffUL;
        }

        Derive(kdf, 3, 64 * _iterations);
        for (int i = 0; i < _innerKey.Length; i++)
        {
            _innerKey[i] = ReducePrime36(BinaryPrimitives.ReadUInt64BigEndian(derived[(8 * i)..]));
        }

        Derive(kdf, 4, 4 * _iterations);
        for (int i = 0; i < _iterations; i++)
        {
            _translate[i] = BinaryPrimitives.ReadUInt32BigEndian(derived[(4 * i)..]);
        }

        // RFC 4418 section 3.3: the pad is AES under its own derived key.
        Derive(kdf, 0, KeySize);
        _pad = new AesBlockEngine(derived[..KeySize], 16, needDecrypt: false, needCbcEncrypt: false);
        CryptographicOperations.ZeroMemory(derived);
        Reset();
    }

    /// <summary>The tag length of this instance, in bytes.</summary>
    public int TagSizeInBytes { get; }

    /// <summary>Adds the next part of the message.</summary>
    /// <param name="data">Any length.</param>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void AppendData(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Span<byte> buffer = _buffer.Span;

        // A full chunk is hashed only once more data follows it, because the last chunk is treated differently.
        while (!data.IsEmpty)
        {
            if (_buffered == ChunkSize)
            {
                Chunk(buffer, ChunkSize * 8);
                _buffered = 0;
            }

            if (_buffered == 0)
            {
                while (data.Length > ChunkSize)
                {
                    Chunk(data[..ChunkSize], ChunkSize * 8);
                    data = data[ChunkSize..];
                }
            }

            int take = Math.Min(ChunkSize - _buffered, data.Length);
            data[..take].CopyTo(buffer[_buffered..]);
            _buffered += take;
            data = data[take..];
        }
    }

    /// <summary>Writes the tag of the appended data under a nonce, and starts a new message.</summary>
    /// <param name="nonce">1 to 16 bytes, not used with another message under this key.</param>
    /// <param name="tag">Receives the tag; exactly <see cref="TagSizeInBytes"/> long.</param>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void GetTagAndReset(ReadOnlySpan<byte> nonce, Span<byte> tag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        CheckLengths(nonce, tag.Length);

        // The two may share memory, so the nonce is copied before the tag is written.
        Span<byte> copy = stackalloc byte[MaxNonceSize]; // fixed size
        nonce.CopyTo(copy);
        Hash(tag);
        XorPad(copy[..nonce.Length], tag);
        Reset();
    }

    /// <summary>Compares the tag of the appended data with an expected one using <c>CryptographicOperations.FixedTimeEquals</c>, and starts a new message.</summary>
    /// <param name="nonce">The nonce the message was authenticated with.</param>
    /// <param name="expectedTag">The tag received with the message; exactly <see cref="TagSizeInBytes"/> long.</param>
    /// <returns>True when the tags are equal. Do not use the message when this is false.</returns>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public bool VerifyTagAndReset(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> expectedTag)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        CheckLengths(nonce, expectedTag.Length);
        Span<byte> tag = stackalloc byte[16]; // fixed size
        tag = tag[..TagSizeInBytes];
        GetTagAndReset(nonce, tag);
        bool equal = CryptographicOperations.FixedTimeEquals(tag, expectedTag);
        CryptographicOperations.ZeroMemory(tag);
        return equal;
    }

    /// <summary>Discards the data appended since the last tag.</summary>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void Reset()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        CryptographicOperations.ZeroMemory(_buffer.Span);
        Wipe.Array(_l2);
        for (int i = 0; i < _iterations; i++)
        {
            _l2[(L2Words * i) + Y64] = 1; // RFC 4418 section 5.3.2: the polynomial starts at 1
        }

        _buffered = 0;
        _chunks = 0;
    }

    /// <summary>Zeroes the derived keys and buffered data and releases the pad key. Safe to call more than once.</summary>
    public void Dispose()
    {
        _disposed = true;
        Wipe.Array(_nhKey);
        Wipe.Array(_polyKey);
        Wipe.Array(_innerKey);
        Wipe.Array(_translate);
        Wipe.Array(_l2);
        _buffer.Dispose();
        _pad.Dispose();
    }

    // KDF(K, index, length): the blocks index || 1, index || 2, ... encrypted in place in the engine's buffer.
    private static void Derive(AesBlockEngine kdf, ulong index, int length)
    {
        int bytes = (length + 15) & ~15;
        for (int i = 0; i < bytes; i += 16)
        {
            BinaryPrimitives.WriteUInt64BigEndian(kdf.Buffer[i..], index);
            BinaryPrimitives.WriteUInt64BigEndian(kdf.Buffer[(i + 8)..], (ulong)(i / 16) + 1);
        }

        kdf.Encrypt(bytes);
    }

    private void CheckLengths(ReadOnlySpan<byte> nonce, int tagLength)
    {
        if (nonce.IsEmpty || nonce.Length > MaxNonceSize)
        {
            throw new ArgumentException("A UMAC nonce is 1 to 16 bytes.", nameof(nonce));
        }

        if (tagLength != TagSizeInBytes)
        {
            throw new ArgumentException($"This UMAC's tags are {TagSizeInBytes} bytes.");
        }
    }

    // RFC 4418 sections 3.3 and 4.1. The nonce is public.
    private void XorPad(ReadOnlySpan<byte> nonce, Span<byte> tag)
    {
        Span<byte> block = _pad.Buffer;
        block.Clear();
        nonce.CopyTo(block);
        int offset = 0;
        if (tag.Length <= 8)
        {
            // Short tags share one AES block between neighbouring nonces: the low bits pick the part.
            int index = block[nonce.Length - 1] & ((16 / tag.Length) - 1);
            block[nonce.Length - 1] ^= (byte)index;
            offset = index * tag.Length;
        }

        _pad.Encrypt(16);
        for (int i = 0; i < tag.Length; i++)
        {
            tag[i] ^= block[offset + i];
        }

        CryptographicOperations.ZeroMemory(block);
    }

    // One first-layer chunk that is not the only one: hash it for every iteration and feed the second layer.
    private void Chunk(ReadOnlySpan<byte> chunk, int bitLength)
    {
        for (int i = 0; i < _iterations; i++)
        {
            ulong word = UmacCore.Nh(_nhKey.AsSpan(4 * i), chunk) + (ulong)bitLength;
            SecondLayer(i, word);
        }

        _chunks++;
    }

    private void SecondLayer(int iteration, ulong word)
    {
        Span<ulong> state = _l2.AsSpan(L2Words * iteration, L2Words);
        ReadOnlySpan<ulong> key = _polyKey.AsSpan(3 * iteration, 3);
        if (_chunks < Poly64Words)
        {
            state[Y64] = UmacCore.Poly64(state[Y64], key[0], word);
            return;
        }

        if (_chunks == Poly64Words)
        {
            // The 128-bit polynomial starts with the result of the 64-bit one.
            state[Y128High] = 0;
            state[Y128Low] = 1;
            UmacCore.Poly128(ref state[Y128High], ref state[Y128Low], key[1], key[2], 0, state[Y64]);
        }

        if (((_chunks - Poly64Words) & 1) == 0)
        {
            state[Pending] = word;
        }
        else
        {
            UmacCore.Poly128(ref state[Y128High], ref state[Y128Low], key[1], key[2], state[Pending], word);
        }
    }

    // UHASH over everything appended (RFC 4418 section 5.1), four bytes of output per iteration.
    private void Hash(Span<byte> output)
    {
        // The last chunk is padded with zeros to a multiple of 32 bytes, at least 32.
        int padded = Math.Max((_buffered + 31) & ~31, 32);
        Span<byte> last = _buffer.Span[..padded];
        last[_buffered..].Clear();
        bool single = _chunks == 0;
        if (!single)
        {
            Chunk(last, _buffered * 8);
        }

        for (int i = 0; i < _iterations; i++)
        {
            ulong high = 0;
            ulong low;
            Span<ulong> state = _l2.AsSpan(L2Words * i, L2Words);
            if (single)
            {
                // At most one chunk: the second layer is skipped.
                low = UmacCore.Nh(_nhKey.AsSpan(4 * i), last) + (ulong)(_buffered * 8);
            }
            else if (_chunks <= Poly64Words)
            {
                low = state[Y64];
            }
            else
            {
                // The remaining words get a 0x80 byte and zeros up to a whole 16-byte word.
                bool odd = ((_chunks - Poly64Words) & 1) != 0;
                const ulong Marker = 0x8000000000000000UL;
                ReadOnlySpan<ulong> key = _polyKey.AsSpan(3 * i, 3);
                UmacCore.Poly128(ref state[Y128High], ref state[Y128Low], key[1], key[2], odd ? state[Pending] : Marker, odd ? Marker : 0);
                high = state[Y128High];
                low = state[Y128Low];
            }

            uint word = ThirdLayer(_innerKey.AsSpan(8 * i, 8), high, low) ^ _translate[i];
            BinaryPrimitives.WriteUInt32BigEndian(output[(4 * i)..], word);
        }
    }

    // RFC 4418 section 5.4: the inner product of the eight 16-bit words with the keys, mod 2^36 - 5, low 32 bits.
    private static uint ThirdLayer(ReadOnlySpan<ulong> key, ulong high, ulong low)
    {
        ulong sum = 0;
        for (int i = 0; i < 4; i++)
        {
            sum += (ushort)(high >> (48 - (16 * i))) * key[i];
            sum += (ushort)(low >> (48 - (16 * i))) * key[4 + i];
        }

        return (uint)ReducePrime36(sum);
    }

    // x mod 2^36 - 5 without a division or a branch: 2^36 = 5.
    private static ulong ReducePrime36(ulong x)
    {
        const ulong Mask = (1UL << 36) - 1;
        x = (x & Mask) + (5 * (x >> 36));
        x = (x & Mask) + (5 * (x >> 36));
        ulong g = x + 5; // reaches 2^36 exactly when x is at least the prime
        ulong useG = 0UL - (g >> 36);
        return (x & ~useG) | (g & Mask & useG);
    }
}
