using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Internal;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// AES-128, AES-192 and AES-256 in counter mode (NIST SP 800-38A section 6.5) with the whole 16-byte counter block incremented as
/// one big-endian number, as SSH uses it (RFC 4344 section 4). The keystream continues from call to call.
/// </summary>
/// <remarks>
/// <para><b>Counter mode does not authenticate.</b> Anyone who can change the ciphertext changes the plaintext bit for bit, and
/// nothing reports it. Use it only with a message authentication code checked before the plaintext is used, or use
/// <see cref="System.Security.Cryptography.AesGcm"/>.</para>
/// <para>No counter value may be used twice under one key: that reveals the XOR of the two plaintexts. The counter wraps from all
/// ones to zero; a protocol must change keys long before (RFC 4344 section 3).</para>
/// <para>The AES block function is the platform's. Encryption and decryption are the same operation. No call allocates after the
/// constructor. An instance is not safe for concurrent use. The unused keystream is zeroed by <see cref="Dispose"/>; the key
/// stays inside the platform's handle.</para>
/// </remarks>
public sealed class AesCtr : IDisposable
{
    /// <summary>The size of an AES block and of the counter, in bytes.</summary>
    public const int BlockSize = 16;

    // Keystream made per platform call, in bytes. One call costs far more than one block, so whole batches are asked for.
    private const int BatchSize = 4096;

    private readonly AesBlockEngine _aes;
    private ulong _high;
    private ulong _low;

    // Keystream not yet used is _aes.Buffer[_position.._filled].
    private int _position;
    private int _filled;
    private bool _disposed;

    /// <summary>Creates a counter-mode cipher.</summary>
    /// <param name="key">16, 24 or 32 bytes. It is copied; the caller still owns, and should zero, its own copy.</param>
    /// <param name="initialCounter">The first 16-byte counter block.</param>
    /// <exception cref="ArgumentException">A length is wrong.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The platform has no AES (the browser).</exception>
    public AesCtr(ReadOnlySpan<byte> key, ReadOnlySpan<byte> initialCounter)
    {
        CheckCounter(initialCounter);
        Platform.RequireAes("AES-CTR");
        _aes = new AesBlockEngine(key, BatchSize, needDecrypt: false, needCbcEncrypt: false);
        SetCounter(initialCounter);
    }

    /// <summary>Continues at another counter block, discarding the unused part of the current one. This is how to seek.</summary>
    /// <param name="counter">The next 16-byte counter block.</param>
    /// <exception cref="ArgumentException"><paramref name="counter"/> is not 16 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void SetCounter(ReadOnlySpan<byte> counter)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        CheckCounter(counter);
        _high = BinaryPrimitives.ReadUInt64BigEndian(counter);
        _low = BinaryPrimitives.ReadUInt64BigEndian(counter[8..]);
        _position = 0;
        _filled = 0;
    }

    /// <summary>XORs the input with the next bytes of the keystream.</summary>
    /// <param name="input">The data; any length, including a part of a message.</param>
    /// <param name="output">Receives the result; exactly as long as <paramref name="input"/>. May be the same span.</param>
    /// <exception cref="ArgumentException">The lengths differ, or the buffers partly overlap.</exception>
    /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
    public void Transform(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        AeadChecks.ValidateBuffers(input, output);
        while (!input.IsEmpty)
        {
            if (_position == _filled)
            {
                Fill(input.Length);
            }

            int n = Math.Min(_filled - _position, input.Length);
            Xor(input[..n], _aes.Buffer.Slice(_position, n), output);
            _position += n;
            input = input[n..];
            output = output[n..];
        }
    }

    /// <summary>Zeroes the buffered keystream and releases the key. Safe to call more than once.</summary>
    public void Dispose()
    {
        _disposed = true;
        _aes.Dispose();
    }

    private static void CheckCounter(ReadOnlySpan<byte> counter)
    {
        if (counter.Length != BlockSize)
        {
            throw new ArgumentException("The counter block is 16 bytes.", nameof(counter));
        }
    }

    // Encrypts just enough counter blocks for the data at hand, up to one batch.
    private void Fill(int wanted)
    {
        int bytes = wanted >= BatchSize ? BatchSize : (wanted + BlockSize - 1) & ~(BlockSize - 1);
        Span<byte> buffer = _aes.Buffer[..bytes];
        for (int i = 0; i < buffer.Length; i += BlockSize)
        {
            BinaryPrimitives.WriteUInt64BigEndian(buffer[i..], _high);
            BinaryPrimitives.WriteUInt64BigEndian(buffer[(i + 8)..], _low);
            if (++_low == 0)
            {
                _high++;
            }
        }

        _aes.Encrypt(bytes);
        _position = 0;
        _filled = bytes;
    }

    private static void Xor(ReadOnlySpan<byte> input, ReadOnlySpan<byte> keystream, Span<byte> output)
    {
        int i = 0;
        if (Vector128.IsHardwareAccelerated)
        {
            for (; i <= input.Length - Vector128<byte>.Count; i += Vector128<byte>.Count)
            {
                (Vector128.Create(input.Slice(i, 16)) ^ Vector128.Create(keystream.Slice(i, 16))).CopyTo(output.Slice(i, 16));
            }
        }

        ChaCha20Core.Xor(input[i..], keystream[i..], output[i..]);
    }
}
