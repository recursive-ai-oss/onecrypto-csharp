using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Internal;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>The STREAM payload of an age file (C2SP age, "Payload"): 64 KiB chunks of ChaCha20-Poly1305 under a key derived from the file key and a nonce.</summary>
internal static class AgePayload
{
    public const int ChunkSize = 64 * 1024;
    public const int TagSize = 16;
    public const int NonceSize = 16;

    /// <summary>payload key = HKDF-SHA-256(ikm = file key, salt = nonce, info = "payload").</summary>
    public static byte[] DeriveKey(ReadOnlySpan<byte> fileKey, ReadOnlySpan<byte> nonce) =>
        AgeKdf.Derive(fileKey, nonce, "payload"u8);

    /// <summary>The 12-byte chunk nonce: an 11-byte big-endian counter, then 0x01 for the final chunk and 0x00 otherwise.</summary>
    public static void ChunkNonce(ulong counter, bool final, Span<byte> nonce)
    {
        nonce.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[3..], counter);
        nonce[11] = final ? (byte)1 : (byte)0;
    }
}

/// <summary>A write-only stream that encrypts everything written to it as an age payload. Disposing it writes the final chunk.</summary>
internal sealed class AgeEncryptStream : Stream
{
    private readonly Stream _destination;
    private readonly bool _leaveOpen;
    private readonly byte[] _key;
    private readonly byte[] _plain = new byte[AgePayload.ChunkSize];
    private readonly byte[] _sealed = new byte[AgePayload.ChunkSize + AgePayload.TagSize];
    private readonly byte[] _nonce = new byte[12];
    private int _count;
    private ulong _chunk;
    private bool _finished;

    public AgeEncryptStream(Stream destination, ReadOnlySpan<byte> headerBytes, ReadOnlySpan<byte> fileKey, bool leaveOpen)
    {
        _destination = destination;
        _leaveOpen = leaveOpen;
        byte[] nonce = RandomNumberGenerator.GetBytes(AgePayload.NonceSize);
        _key = AgePayload.DeriveKey(fileKey, nonce);
        destination.Write(headerBytes);
        destination.Write(nonce);
    }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    private int Seal(bool final)
    {
        byte[] nonce = _nonce;
        AgePayload.ChunkNonce(_chunk++, final, nonce);
        PlatformAead.ChaCha20Poly1305Encrypt(_key, nonce, _plain.AsSpan(0, _count), _sealed.AsSpan(0, _count), _sealed.AsSpan(_count, AgePayload.TagSize), default);
        int n = _count + AgePayload.TagSize;
        _count = 0;
        return n;
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_finished, this);
        while (!buffer.IsEmpty)
        {
            // A full buffer is held back until more data arrives, so the last chunk can be marked final.
            if (_count == AgePayload.ChunkSize)
            {
                int n = Seal(false);
                _destination.Write(_sealed.AsSpan(0, n));
            }

            int take = Math.Min(buffer.Length, AgePayload.ChunkSize - _count);
            buffer[..take].CopyTo(_plain.AsSpan(_count));
            _count += take;
            buffer = buffer[take..];
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_finished, this);
        while (!buffer.IsEmpty)
        {
            if (_count == AgePayload.ChunkSize)
            {
                int n = Seal(false);
                await _destination.WriteAsync(_sealed.AsMemory(0, n), cancellationToken).ConfigureAwait(false);
            }

            int take = Math.Min(buffer.Length, AgePayload.ChunkSize - _count);
            buffer[..take].CopyTo(_plain.AsMemory(_count));
            _count += take;
            buffer = buffer[take..];
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Flush() => _destination.Flush();

    /// <summary>Writes the final chunk without closing the destination.</summary>
    public void Finish()
    {
        if (_finished)
        {
            return;
        }

        _finished = true;
        int n = Seal(true);
        _destination.Write(_sealed.AsSpan(0, n));
        CryptographicOperations.ZeroMemory(_key);
        CryptographicOperations.ZeroMemory(_plain);
    }

    public async ValueTask FinishAsync(CancellationToken cancellationToken)
    {
        if (_finished)
        {
            return;
        }

        _finished = true;
        int n = Seal(true);
        await _destination.WriteAsync(_sealed.AsMemory(0, n), cancellationToken).ConfigureAwait(false);
        CryptographicOperations.ZeroMemory(_key);
        CryptographicOperations.ZeroMemory(_plain);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Finish();
            if (!_leaveOpen)
            {
                _destination.Dispose();
            }
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await FinishAsync(default).ConfigureAwait(false);
        if (!_leaveOpen)
        {
            await _destination.DisposeAsync().ConfigureAwait(false);
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>
/// A read-only stream that decrypts an age payload one chunk at a time. A chunk's plaintext is released only after its tag verifies.
/// A full-size block is opened as a non-final chunk first and as the final chunk if that fails; the stream ends only after a final
/// chunk and the end of the input. A missing or invalid final chunk, an empty final chunk after other chunks, and data after the
/// final chunk raise <see cref="AgeException"/> with <see cref="AgeError.PayloadInvalid"/>, after the plaintext of the chunks that did
/// authenticate has been released (C2SP age, "Payload").
/// </summary>
internal sealed class AgeDecryptStream : Stream
{
    private const int SealedSize = AgePayload.ChunkSize + AgePayload.TagSize;
    private readonly AgeInput _input;
    private readonly bool _leaveOpen;
    private readonly Stream _source;
    private readonly byte[] _key;
    private readonly byte[] _block = new byte[SealedSize];
    private readonly byte[] _plain = new byte[AgePayload.ChunkSize];
    private readonly byte[] _nonce = new byte[12];
    private int _plainPos;
    private int _plainLen;
    private ulong _chunk;
    private bool _done;
    private AgeException? _pending;

    public AgeDecryptStream(Stream source, AgeInput input, byte[] payloadKey, bool leaveOpen)
    {
        _source = source;
        _input = input;
        _key = payloadKey;
        _leaveOpen = leaveOpen;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    private bool TryOpen(int len, bool final)
    {
        AgePayload.ChunkNonce(_chunk, final, _nonce);
        int pl = len - AgePayload.TagSize;
        return PlatformAead.ChaCha20Poly1305TryDecrypt(_key, _nonce, _block.AsSpan(0, pl), _block.AsSpan(pl, AgePayload.TagSize), _plain.AsSpan(0, pl), default);
    }

    /// <summary>Opens the block just read. Returns false at a clean end; throws when nothing can be released.</summary>
    private bool Open(int len)
    {
        if (len < AgePayload.TagSize)
        {
            throw new AgeException(AgeError.PayloadInvalid, len == 0 && _chunk > 0 ? "the payload ends without a final chunk" : "the payload is truncated: there is no complete final chunk");
        }

        bool final;
        if (len == SealedSize && TryOpen(len, false))
        {
            final = false;
        }
        else if (TryOpen(len, true))
        {
            final = true;
        }
        else
        {
            throw new AgeException(AgeError.PayloadInvalid, "a payload chunk failed authentication, or the file is truncated or extended");
        }

        _plainPos = 0;
        _plainLen = len - AgePayload.TagSize;
        _chunk++;
        if (final)
        {
            _done = true;
            // C2SP age, "Payload": the final chunk is empty only when the whole payload is empty.
            if (_plainLen == 0 && _chunk > 1)
            {
                _plainLen = 0;
                throw new AgeException(AgeError.PayloadInvalid, "the final chunk is empty");
            }

            if (_input.Peek() >= 0)
            {
                _pending = new AgeException(AgeError.PayloadInvalid, "data follows the final chunk");
            }
        }

        return true;
    }

    private bool Next()
    {
        if (_pending is not null)
        {
            throw _pending;
        }

        if (_done)
        {
            return false;
        }

        return Open(_input.ReadFull(_block));
    }

    private async ValueTask<bool> NextAsync(CancellationToken cancellationToken)
    {
        if (_pending is not null)
        {
            throw _pending;
        }

        if (_done)
        {
            return false;
        }

        return Open(await _input.ReadFullAsync(_block, cancellationToken).ConfigureAwait(false));
    }

    public override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (_plainPos >= _plainLen)
        {
            if (!Next())
            {
                return 0;
            }
        }

        int n = Math.Min(buffer.Length, _plainLen - _plainPos);
        _plain.AsSpan(_plainPos, n).CopyTo(buffer);
        _plainPos += n;
        return n;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (_plainPos >= _plainLen)
        {
            if (!await NextAsync(cancellationToken).ConfigureAwait(false))
            {
                return 0;
            }
        }

        int n = Math.Min(buffer.Length, _plainLen - _plainPos);
        _plain.AsSpan(_plainPos, n).CopyTo(buffer.Span);
        _plainPos += n;
        return n;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CryptographicOperations.ZeroMemory(_key);
            CryptographicOperations.ZeroMemory(_plain);
            if (!_leaveOpen)
            {
                _source.Dispose();
            }
        }

        base.Dispose(disposing);
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
