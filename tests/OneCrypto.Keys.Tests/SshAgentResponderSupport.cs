using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Keys.Tests;

/// <summary>One end of an in-memory duplex stream.</summary>
internal sealed class MemoryDuplex(Channel<byte[]> read, Channel<byte[]> write) : Stream
{
    private ReadOnlyMemory<byte> _rest;

    public static (MemoryDuplex A, MemoryDuplex B) Pair()
    {
        Channel<byte[]> ab = Channel.CreateUnbounded<byte[]>(), ba = Channel.CreateUnbounded<byte[]>();
        return (new MemoryDuplex(ba, ab), new MemoryDuplex(ab, ba));
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (_rest.IsEmpty)
        {
            if (!await read.Reader.WaitToReadAsync(cancellationToken))
            {
                return 0;
            }

            if (read.Reader.TryRead(out byte[]? next))
            {
                _rest = next;
            }
        }

        int n = Math.Min(buffer.Length, _rest.Length);
        _rest[..n].CopyTo(buffer);
        _rest = _rest[n..];
        return n;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        write.Writer.TryWrite(buffer.ToArray());
        return default;
    }

    protected override void Dispose(bool disposing)
    {
        write.Writer.TryComplete();
        base.Dispose(disposing);
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>Speaks raw agent messages over a stream.</summary>
internal sealed class RawAgent(Stream stream) : IDisposable
{
    public static RawAgent InMemory(SshAgentResponder responder, params SshAgentSessionBinding[] bindings)
    {
        (MemoryDuplex near, MemoryDuplex far) = MemoryDuplex.Pair();
        _ = responder.ServeAsync(far, bindings);
        return new RawAgent(near);
    }

    public static RawAgent Unix(string path)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        socket.Connect(new UnixDomainSocketEndPoint(path));
        return new RawAgent(new NetworkStream(socket, ownsSocket: true));
    }

    public Stream Stream => stream;

    public byte[] Request(params byte[] body)
    {
        var frame = new byte[4 + body.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)body.Length);
        body.CopyTo(frame, 4);
        stream.Write(frame);
        return Reply();
    }

    public byte[] Reply()
    {
        var header = new byte[4];
        stream.ReadExactly(header);
        var reply = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
        stream.ReadExactly(reply);
        return reply;
    }

    public byte Sign(ReadOnlyMemory<byte> blob, byte[] data, uint flags = 0) => Request(Message(13, w =>
    {
        w.WriteString(blob.Span);
        w.WriteString(data);
        w.WriteUInt32(flags);
    }))[0];

    public List<string> List()
    {
        var r = new SshReader(Request(11));
        Assert.Equal(12, r.ReadByte());
        var comments = new List<string>();
        for (uint n = r.ReadUInt32(); n > 0; n--)
        {
            r.ReadString();
            comments.Add(System.Text.Encoding.UTF8.GetString(r.ReadString()));
        }

        return comments;
    }

    public byte Bind(HostKey host, byte[] sessionId, bool forwarding, bool badSignature = false)
    {
        byte[] signature = host.Sign(sessionId);
        if (badSignature)
        {
            signature[^1] ^= 1;
        }

        return Request(Message(27, w =>
        {
            w.WriteString("session-bind@openssh.com");
            w.WriteString(host.Blob.Span);
            w.WriteString(sessionId);
            w.WriteString(signature);
            w.WriteByte(forwarding ? (byte)1 : (byte)0);
        }))[0];
    }

    public static byte[] Message(byte type, Action<SshWriter> fields)
    {
        using var w = new SshWriter();
        w.WriteByte(type);
        fields(w);
        return w.ToArray();
    }

    /// <summary>The data of a public-key authentication request (RFC 4252 §7), host-bound when a host is named.</summary>
    public static byte[] UserAuth(byte[] sessionId, string user, ReadOnlyMemory<byte> blob, string algorithm = "ssh-ed25519", ReadOnlyMemory<byte>? host = null, string service = "ssh-connection")
    {
        byte[] m = Message(50, w =>
        {
            w.WriteString(user);
            w.WriteString(service);
            w.WriteString(host is null ? "publickey" : "publickey-hostbound-v00@openssh.com");
            w.WriteByte(1);
            w.WriteString(algorithm);
            w.WriteString(blob.Span);
            if (host is { } h)
            {
                w.WriteString(h.Span);
            }
        });
        using var all = new SshWriter();
        all.WriteString(sessionId);
        all.WriteRaw(m);
        return all.ToArray();
    }

    public void Dispose() => stream.Dispose();
}

/// <summary>An Ed25519 host key that can prove a session.</summary>
internal sealed class HostKey : IDisposable
{
    private readonly ISigningKey _key;

    public HostKey()
        : this(PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true))
    {
    }

    public HostKey(ISigningKey key)
    {
        _key = key;
        Blob = SshPublicKey.FromPublicKeyInfo(key.PublicKey).Blob;
    }

    public ReadOnlyMemory<byte> Blob { get; }

    public byte[] Sign(byte[] data)
    {
        using var w = new SshWriter();
        w.WriteString("ssh-ed25519");
        w.WriteString(_key.Sign(data, SignatureSpec.Ed25519()));
        return w.ToArray();
    }

    public SshAgentSessionBinding Binding(byte[] sessionId, bool forwarding) => new(Blob, sessionId, Sign(sessionId), forwarding);

    public void Dispose() => _key.Dispose();
}

/// <summary>Accepts connections on a Unix socket and serves each with the responder.</summary>
internal sealed class ResponderSocket : IDisposable
{
    private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    private readonly CancellationTokenSource _stop = new();

    public ResponderSocket(SshAgentResponder responder, string directory)
    {
        Path = System.IO.Path.Combine(directory, "r" + RandomNumberGenerator.GetHexString(6) + ".sock");
        _listener.Bind(new UnixDomainSocketEndPoint(Path));
        _listener.Listen();
        _ = AcceptAsync(responder);
    }

    public string Path { get; }

    private async Task AcceptAsync(SshAgentResponder responder)
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket socket = await _listener.AcceptAsync(_stop.Token);
            _ = Task.Run(async () =>
            {
                await using var stream = new NetworkStream(socket, ownsSocket: true);
                await responder.ServeAsync(stream, _stop.Token);
            });
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Dispose();
        File.Delete(Path);
    }
}
