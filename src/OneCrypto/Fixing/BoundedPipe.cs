namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>
/// A one-way, bounded byte pipe between two threads: the decrypting side writes, the encrypting side reads. The buffer never grows past its capacity, so a gigabyte message
/// moves through a fixed amount of memory, and the plaintext exists only in this buffer.
/// </summary>
internal sealed class BoundedPipe : IDisposable
{
    private readonly byte[] _buffer;
    private readonly object _gate = new();
    private int _head;
    private int _count;
    private bool _writeDone;
    private bool _abandoned;
    private Exception? _error;

    public BoundedPipe(int capacity)
    {
        _buffer = new byte[capacity];
        Writer = new WriteSide(this);
        Reader = new ReadSide(this);
    }

    public Stream Writer { get; }

    public Stream Reader { get; }

    /// <summary>The writer is finished; a non-null <paramref name="error"/> makes the reader fail once the buffer is drained, so a half-opened message is never taken for a whole one.</summary>
    public void CompleteWriting(Exception? error)
    {
        lock (_gate)
        {
            _writeDone = true;
            _error = error;
            Monitor.PulseAll(_gate);
        }
    }

    /// <summary>The reader gave up (it failed); a blocked writer wakes and fails.</summary>
    public void Abandon()
    {
        lock (_gate)
        {
            _abandoned = true;
            Monitor.PulseAll(_gate);
        }
    }

    public void Dispose()
    {
        Abandon();
        Array.Clear(_buffer);
    }

    private void Write(ReadOnlySpan<byte> data)
    {
        while (!data.IsEmpty)
        {
            lock (_gate)
            {
                while (_count == _buffer.Length && !_abandoned)
                {
                    Monitor.Wait(_gate);
                }

                if (_abandoned)
                {
                    throw new IOException("The reading side stopped.");
                }

                int tail = (_head + _count) % _buffer.Length;
                int n = Math.Min(Math.Min(data.Length, _buffer.Length - _count), _buffer.Length - tail);
                data[..n].CopyTo(_buffer.AsSpan(tail));
                _count += n;
                data = data[n..];
                Monitor.PulseAll(_gate);
            }
        }
    }

    private int Read(Span<byte> destination)
    {
        if (destination.IsEmpty)
        {
            return 0;
        }

        lock (_gate)
        {
            while (_count == 0 && !_writeDone)
            {
                Monitor.Wait(_gate);
            }

            if (_count == 0)
            {
                // The decryption failed: surface it instead of an end of stream, so the encrypting side cannot finish a message from a truncated plaintext.
                return _error is null ? 0 : throw new IOException("The original could not be decrypted.", _error);
            }

            int n = Math.Min(destination.Length, Math.Min(_count, _buffer.Length - _head));
            _buffer.AsSpan(_head, n).CopyTo(destination);
            Array.Clear(_buffer, _head, n);
            _head = (_head + n) % _buffer.Length;
            _count -= n;
            Monitor.PulseAll(_gate);
            return n;
        }
    }

    private sealed class WriteSide(BoundedPipe pipe) : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => pipe.Write(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer) => pipe.Write(buffer);
    }

    private sealed class ReadSide(BoundedPipe pipe) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => pipe.Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer) => pipe.Read(buffer);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
