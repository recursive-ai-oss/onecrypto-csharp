using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The Poly1305 one-time authenticator (RFC 8439 section 2.5): a 16-byte tag from a 32-byte key that is used for one message only.
/// </summary>
/// <remarks>
/// <para><b>A key must never authenticate two messages.</b> Two tags under one key let an attacker compute valid tags for other
/// messages. Derive a fresh key for every message, as ChaCha20-Poly1305 does from the first keystream block of each nonce. The
/// object forgets its key when it produces a tag, so the next message needs <see cref="SetKey"/> again.</para>
/// <para>Set the key, call <see cref="AppendData"/> as often as the data arrives, then <see cref="GetTagAndReset"/> or
/// <see cref="VerifyTagAndReset"/>. No call allocates. An instance is not safe for concurrent use. The key and the running state
/// are held in pinned buffers that are zeroed after each tag and by <see cref="Dispose"/>.</para>
/// <para>No branch or index depends on the key or the data; only the public lengths decide the work done.</para>
/// </remarks>
public sealed class Poly1305 : IDisposable
{
    /// <summary>The one-time key size in bytes.</summary>
    public const int KeySize = 32;

    /// <summary>The tag size in bytes.</summary>
    public const int TagSize = 16;

    private const int BlockSize = 16;

    // r0, r1 (the clamped r), h0, h1, h2 (the accumulator), s0, s1 (the second half of the key).
    private const int R0 = 0, R1 = 1, H0 = 2, H1 = 3, H2 = 4, S0 = 5, S1 = 6;

    private readonly ulong[] _state = GC.AllocateArray<ulong>(7, pinned: true);
    private readonly PinnedSecret _buffer = new(BlockSize);
    private int _buffered;
    private bool _keyed;
    private bool _disposed;

    /// <summary>Creates an authenticator with no key; call <see cref="SetKey"/> before use.</summary>
    public Poly1305()
    {
    }

    /// <summary>Creates an authenticator for one message.</summary>
    /// <param name="oneTimeKey">32 bytes, never used before. It is copied.</param>
    /// <exception cref="ArgumentException"><paramref name="oneTimeKey"/> is not 32 bytes.</exception>
    public Poly1305(ReadOnlySpan<byte> oneTimeKey) => SetKey(oneTimeKey);

    /// <summary>Starts a new message with a new key, discarding any data appended since the last tag.</summary>
    /// <param name="oneTimeKey">32 bytes, never used before. It is copied; the caller still owns, and should zero, its own copy.</param>
    /// <exception cref="ArgumentException"><paramref name="oneTimeKey"/> is not 32 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void SetKey(ReadOnlySpan<byte> oneTimeKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (oneTimeKey.Length != KeySize)
        {
            throw new ArgumentException("A Poly1305 key is 32 bytes.", nameof(oneTimeKey));
        }

        // RFC 8439 section 2.5: clamp r. The clamping leaves the low two bits of r1 clear, which Blocks relies on.
        _state[R0] = BinaryPrimitives.ReadUInt64LittleEndian(oneTimeKey) & 0x0ffffffc0fffffffUL;
        _state[R1] = BinaryPrimitives.ReadUInt64LittleEndian(oneTimeKey[8..]) & 0x0ffffffc0ffffffcUL;
        _state[H0] = 0;
        _state[H1] = 0;
        _state[H2] = 0;
        _state[S0] = BinaryPrimitives.ReadUInt64LittleEndian(oneTimeKey[16..]);
        _state[S1] = BinaryPrimitives.ReadUInt64LittleEndian(oneTimeKey[24..]);
        _buffered = 0;
        _keyed = true;
    }

    /// <summary>Adds the next part of the message.</summary>
    /// <param name="data">Any length.</param>
    /// <exception cref="InvalidOperationException">No key is set.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void AppendData(ReadOnlySpan<byte> data)
    {
        ThrowIfNotKeyed();
        if (_buffered != 0)
        {
            int take = Math.Min(BlockSize - _buffered, data.Length);
            data[..take].CopyTo(_buffer.Span[_buffered..]);
            _buffered += take;
            data = data[take..];
            if (_buffered < BlockSize)
            {
                return;
            }

            Blocks(_buffer.Span, 1);
            _buffered = 0;
        }

        int whole = data.Length & ~(BlockSize - 1);
        if (whole != 0)
        {
            Blocks(data[..whole], 1);
            data = data[whole..];
        }

        if (!data.IsEmpty)
        {
            data.CopyTo(_buffer.Span);
            _buffered = data.Length;
        }
    }

    /// <summary>Writes the tag of the appended data and forgets the key.</summary>
    /// <param name="tag">Receives 16 bytes.</param>
    /// <exception cref="ArgumentException"><paramref name="tag"/> is not 16 bytes.</exception>
    /// <exception cref="InvalidOperationException">No key is set.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void GetTagAndReset(Span<byte> tag)
    {
        ThrowIfNotKeyed();
        if (tag.Length != TagSize)
        {
            throw new ArgumentException("A Poly1305 tag is 16 bytes.", nameof(tag));
        }

        if (_buffered != 0)
        {
            // A short last block gets its 1 bit inside the 16 bytes instead of above them.
            Span<byte> last = _buffer.Span;
            last[_buffered] = 1;
            last[(_buffered + 1)..].Clear();
            Blocks(last, 0);
        }

        ulong h0 = _state[H0], h1 = _state[H1], h2 = _state[H2];

        // g = h + 5. h is at least 2^130 - 5 exactly when g reaches 2^130; the select is a mask, not a branch.
        ulong g0 = h0 + 5;
        ulong c = Carry(h0, 5, g0);
        ulong g1 = h1 + c;
        c = Carry(h1, c, g1);
        ulong g2 = h2 + c;
        ulong useG = 0UL - (g2 >> 2);
        h0 = (h0 & ~useG) | (g0 & useG);
        h1 = (h1 & ~useG) | (g1 & useG);

        // (h + s) mod 2^128.
        ulong t0 = h0 + _state[S0];
        ulong t1 = h1 + _state[S1] + Carry(h0, _state[S0], t0);
        BinaryPrimitives.WriteUInt64LittleEndian(tag, t0);
        BinaryPrimitives.WriteUInt64LittleEndian(tag[8..], t1);
        Forget();
    }

    /// <summary>Compares the tag of the appended data with an expected one using <c>CryptographicOperations.FixedTimeEquals</c>, and forgets the key.</summary>
    /// <param name="expectedTag">The 16-byte tag received with the message.</param>
    /// <returns>True when the tags are equal. Do not use the message when this is false.</returns>
    /// <exception cref="ArgumentException"><paramref name="expectedTag"/> is not 16 bytes.</exception>
    /// <exception cref="InvalidOperationException">No key is set.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public bool VerifyTagAndReset(ReadOnlySpan<byte> expectedTag)
    {
        ThrowIfNotKeyed();
        if (expectedTag.Length != TagSize)
        {
            throw new ArgumentException("A Poly1305 tag is 16 bytes.", nameof(expectedTag));
        }

        Span<byte> tag = stackalloc byte[TagSize]; // fixed size
        GetTagAndReset(tag);
        bool equal = CryptographicOperations.FixedTimeEquals(tag, expectedTag);
        CryptographicOperations.ZeroMemory(tag);
        return equal;
    }

    /// <summary>The tag of one whole message.</summary>
    /// <param name="oneTimeKey">32 bytes, never used before.</param>
    /// <param name="data">The message.</param>
    /// <param name="tag">Receives 16 bytes.</param>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    public static void ComputeTag(ReadOnlySpan<byte> oneTimeKey, ReadOnlySpan<byte> data, Span<byte> tag)
    {
        using var poly = new Poly1305(oneTimeKey);
        poly.AppendData(data);
        poly.GetTagAndReset(tag);
    }

    /// <summary>Zeroes the key and the running state. Safe to call more than once.</summary>
    public void Dispose()
    {
        _disposed = true;
        _keyed = false;
        Wipe.Array(_state);
        _buffer.Dispose();
    }

    private void Forget()
    {
        Wipe.Array(_state);
        CryptographicOperations.ZeroMemory(_buffer.Span);
        _buffered = 0;
        _keyed = false;
    }

    private void ThrowIfNotKeyed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_keyed)
        {
            throw new InvalidOperationException("Set a one-time key first; a Poly1305 key authenticates one message.");
        }
    }

    /// <summary>The carry out of <c>a + b = sum</c>, computed from the top bits without a comparison.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Carry(ulong a, ulong b, ulong sum) => ((a & b) | ((a | b) & ~sum)) >> 63;

    // h = (h + block) * r mod 2^130 - 5 for each 16-byte block, in 64-bit limbs. high is the bit above each block (1, or 0 for
    // a padded short block).
    private void Blocks(ReadOnlySpan<byte> data, ulong high)
    {
        ulong r0 = _state[R0], r1 = _state[R1];
        ulong s1 = r1 + (r1 >> 2); // r1 * 5 / 4: 2^130 = 5, and r1 is a multiple of 4
        ulong h0 = _state[H0], h1 = _state[H1], h2 = _state[H2];
        while (data.Length >= BlockSize)
        {
            ulong m0 = BinaryPrimitives.ReadUInt64LittleEndian(data);
            ulong m1 = BinaryPrimitives.ReadUInt64LittleEndian(data[8..]);
            data = data[BlockSize..];

            ulong t = h0 + m0;
            ulong c = Carry(h0, m0, t);
            h0 = t;
            t = h1 + m1 + c;
            c = Carry(h1, m1, t);
            h1 = t;
            h2 += high + c;

            // d0 = h0 r0 + h1 s1; d1 = h0 r1 + h1 r0 + h2 s1; d2 = h2 r0. r is below 2^60 and h2 below 8, so nothing overflows.
            ulong a = h0 * r0, b = h1 * s1;
            ulong d0 = a + b;
            ulong d0High = WideMul.High(h0, r0) + WideMul.High(h1, s1) + Carry(a, b, d0);

            a = h0 * r1;
            b = h1 * r0;
            ulong d1 = a + b;
            ulong d1High = WideMul.High(h0, r1) + WideMul.High(h1, r0) + Carry(a, b, d1);
            a = h2 * s1;
            t = d1 + a;
            d1High += Carry(d1, a, t);
            d1 = t;
            t = d1 + d0High;
            d1High += Carry(d1, d0High, t);
            d1 = t;

            ulong d2 = (h2 * r0) + d1High;

            // Fold the bits above 2^130 back in, times 5.
            ulong fold = (d2 >> 2) + (d2 & ~3UL);
            h0 = d0 + fold;
            c = Carry(d0, fold, h0);
            h1 = d1 + c;
            c = Carry(d1, c, h1);
            h2 = (d2 & 3) + c;
        }

        _state[H0] = h0;
        _state[H1] = h1;
        _state[H2] = h2;
    }
}
