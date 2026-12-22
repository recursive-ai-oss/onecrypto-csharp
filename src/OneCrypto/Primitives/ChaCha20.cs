using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The ChaCha20 stream cipher on its own, in both layouts: the original one with an 8-byte nonce and a 64-bit block counter
/// (Bernstein, "ChaCha, a variant of Salsa20"), and the IETF one with a 12-byte nonce and a 32-bit block counter (RFC 8439
/// section 2.4). The length of the nonce given to <see cref="SetNonce"/> selects the layout.
/// </summary>
/// <remarks>
/// <para><b>This class does not authenticate.</b> Anyone who can change the ciphertext changes the plaintext bit for bit, and
/// nothing reports it. Use it only inside a protocol that authenticates the data, or use
/// <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>.</para>
/// <para>A nonce must never be used for two messages under one key, and neither may a block of the same nonce's keystream:
/// either reveals the XOR of the two plaintexts.</para>
/// <para>Construct once per key, call <see cref="SetNonce"/> for each message, then <see cref="Transform"/> as often as the data
/// arrives; the keystream continues across calls. No call allocates. An instance is not safe for concurrent use. The key and the
/// unused keystream are held in pinned buffers that <see cref="Dispose"/> zeroes.</para>
/// </remarks>
public sealed class ChaCha20 : IDisposable
{
    /// <summary>The key size in bytes.</summary>
    public const int KeySize = 32;

    /// <summary>The keystream block size in bytes: the unit of the block counter.</summary>
    public const int BlockSize = ChaCha20Core.BlockSize;

    /// <summary>The nonce size of the original layout, in bytes, with a 64-bit block counter.</summary>
    public const int NonceSize = 8;

    /// <summary>The nonce size of the IETF layout (RFC 8439), in bytes, with a 32-bit block counter.</summary>
    public const int IetfNonceSize = 12;

    // RFC 8439 section 2.3: "expand 32-byte k", the key, the counter and the nonce.
    private readonly uint[] _state = GC.AllocateArray<uint>(16, pinned: true);
    private readonly PinnedSecret _keystream = new(BlockSize);
    private ulong _counter;
    private ulong _blocksLeft;
    private bool _wideCounter;
    private int _used = BlockSize;
    private bool _ready;
    private bool _disposed;

    /// <summary>Creates a cipher for one key.</summary>
    /// <param name="key">32 bytes. It is copied; the caller still owns, and should zero, its own copy.</param>
    /// <exception cref="ArgumentException"><paramref name="key"/> is not 32 bytes.</exception>
    public ChaCha20(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException("A ChaCha20 key is 32 bytes.", nameof(key));
        }

        _state[0] = 0x61707865;
        _state[1] = 0x3320646e;
        _state[2] = 0x79622d32;
        _state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++)
        {
            _state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);
        }
    }

    /// <summary>Starts the keystream of a nonce at a block. Also how to seek: block <c>n</c> begins at byte <c>64 × n</c>.</summary>
    /// <param name="nonce">8 bytes for the original layout, or 12 bytes for the IETF layout.</param>
    /// <param name="blockCounter">The first block to use. At most <see cref="uint.MaxValue"/> with a 12-byte nonce.</param>
    /// <exception cref="ArgumentException"><paramref name="nonce"/> is neither 8 nor 12 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="blockCounter"/> does not fit the layout's counter.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void SetNonce(ReadOnlySpan<byte> nonce, ulong blockCounter = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (nonce.Length == NonceSize)
        {
            _wideCounter = true;
            _state[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce);
            _state[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[4..]);
            // The count of blocks left saturates one short of the whole 2^64 keystream, which no program can consume.
            _blocksLeft = blockCounter == 0 ? ulong.MaxValue : 0UL - blockCounter;
        }
        else if (nonce.Length == IetfNonceSize)
        {
            ArgumentOutOfRangeException.ThrowIfGreaterThan(blockCounter, uint.MaxValue);
            _wideCounter = false;
            _state[13] = BinaryPrimitives.ReadUInt32LittleEndian(nonce);
            _state[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[4..]);
            _state[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[8..]);
            _blocksLeft = (1UL << 32) - blockCounter;
        }
        else
        {
            throw new ArgumentException("A ChaCha20 nonce is 8 bytes (64-bit counter) or 12 bytes (RFC 8439).", nameof(nonce));
        }

        _counter = blockCounter;
        _used = BlockSize;
        _ready = true;
    }

    /// <summary>XORs the input with the next bytes of the keystream: encryption and decryption are the same operation.</summary>
    /// <param name="input">The data; any length, including a part of a message.</param>
    /// <param name="output">Receives the result; exactly as long as <paramref name="input"/>. May be the same span.</param>
    /// <exception cref="ArgumentException">The lengths differ, or the buffers partly overlap.</exception>
    /// <exception cref="InvalidOperationException">
    /// No nonce has been set, or the call would run past the last block of the counter. Nothing is written then.
    /// </exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void Transform(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        AeadChecks.ValidateBuffers(input, output);
        if (!_ready)
        {
            throw new InvalidOperationException("Set a nonce first.");
        }

        int buffered = BlockSize - _used;
        ulong needed = input.Length > buffered ? (ulong)(((long)input.Length - buffered + BlockSize - 1) / BlockSize) : 0;
        if (needed > _blocksLeft)
        {
            throw new InvalidOperationException("The keystream of this nonce is exhausted; the block counter would repeat.");
        }

        _blocksLeft -= needed;
        Span<byte> keystream = _keystream.Span;
        int head = Math.Min(buffered, input.Length);
        ChaCha20Core.Xor(input[..head], keystream[_used..], output);
        _used += head;
        input = input[head..];
        output = output[head..];

        int whole = input.Length & ~(BlockSize - 1);
        if (whole != 0)
        {
            ChaCha20Core.XorBlocks(_state, _counter, _wideCounter, input[..whole], output[..whole]);
            _counter += (ulong)(whole / BlockSize);
            input = input[whole..];
            output = output[whole..];
        }

        if (!input.IsEmpty)
        {
            ChaCha20Core.Block(_state, _counter++, _wideCounter, keystream);
            ChaCha20Core.Xor(input, keystream, output);
            _used = input.Length;
        }
    }

    /// <summary>Zeroes the key and the buffered keystream. Safe to call more than once.</summary>
    public void Dispose()
    {
        _disposed = true;
        Wipe.Array(_state);
        _keystream.Dispose();
    }
}
