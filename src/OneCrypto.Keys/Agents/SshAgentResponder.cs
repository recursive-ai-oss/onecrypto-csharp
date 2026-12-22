using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Keys.Agents;

/// <summary>Limits and policy of an <see cref="SshAgentResponder"/>. The defaults refuse everything a peer could use to change the keys.</summary>
public sealed class SshAgentResponderOptions
{
    /// <summary>
    /// Called before every signature, when set; return true to sign. It sees the key, the bound sessions and the destination when one is proven. Null (default) means that keys without
    /// <see cref="SshAgentResponderKey.Confirm"/> sign and keys with it do not. Destination constraints are enforced before the callback is asked. A callback that throws refuses the
    /// signature. It may take as long as a person needs; it is bounded only by the connection's cancellation token.
    /// </summary>
    public Func<SshAgentSignRequest, CancellationToken, ValueTask<bool>>? AuthorizeSignature { get; init; }

    /// <summary>
    /// Sign <c>ssh-rsa</c> (SHA-1) when a peer asks for no SHA-2 flag, and accept SHA-1 host key signatures in <c>session-bind</c>. Default false: SHA-1 is broken for
    /// collisions; enable it only for a server that offers nothing else.
    /// </summary>
    public bool AllowSha1Rsa { get; init; }

    /// <summary>Let a peer remove keys, on a connection that bound no session. Default false. Adding keys is never accepted.</summary>
    public bool AllowPeerRemoval { get; init; }

    /// <summary>
    /// Let a peer lock the whole responder with a passphrase and unlock it, on a connection that bound no session. Default false. A locked responder lists nothing and signs
    /// nothing on any connection; for one second after a wrong passphrase every attempt fails, on every connection, whatever it says.
    /// </summary>
    public bool AllowPeerLock { get; init; }

    /// <summary>
    /// Release a signature unchecked when the platform cannot verify it against the public key. Default false: such a request fails. Security key signatures are never verified.
    /// </summary>
    public bool AllowUncheckedSignatures { get; init; }

    /// <summary>The largest request accepted and reply sent, in octets. Default 256 KiB, the client's default.</summary>
    public int MaxMessageBytes { get; init; } = 256 * 1024;

    /// <summary>How many connections may be served at once; one more is refused. Default 64.</summary>
    public int MaxConnections { get; init; } = 64;

    /// <summary>
    /// How long a peer has to finish sending a request it started, and to take a reply. Default 30 seconds. Waiting for the next request is not limited.
    /// <see cref="Timeout.InfiniteTimeSpan"/> removes the limit.
    /// </summary>
    public TimeSpan TransferTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>The clock for key lifetimes, host certificate validity and <see cref="TransferTimeout"/>. Default the system clock.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// The server side of the ssh-agent protocol (RFC 9987; OpenSSH PROTOCOL.agent) over signing keys the application already holds, for any duplex stream: a socket the application
/// accepts, or an agent channel forwarded over SSH. It is not an agent daemon or a key store: it keeps nothing, listens nowhere and takes no key from a peer.
/// </summary>
/// <remarks>
/// Whoever can reach a served stream can ask for signatures, so give streams only to peers trusted with that, and use <see cref="SshAgentResponderOptions.AuthorizeSignature"/>
/// and <see cref="SshAgentResponderKey.Destinations"/> to narrow it. Instances are safe to use from many threads, and connections do not affect one another except through
/// removal and locking when those are allowed.
/// </remarks>
public sealed class SshAgentResponder
{
    private const int MaxBindings = 16;

    private readonly SshAgentResponderOptions _options;
    private readonly Lock _sync = new();
    private readonly List<Entry> _keys = [];
    private byte[]? _lockSalt, _lockHash;
    private long? _failedUnlock;
    private int _connections;

    /// <summary>Creates a responder with no keys.</summary>
    /// <param name="options">Limits and policy; null means the defaults.</param>
    public SshAgentResponder(SshAgentResponderOptions? options = null)
    {
        _options = options ?? new SshAgentResponderOptions();
    }

    private sealed record Entry(SshAgentResponderKey Key, long Added)
    {
        public SemaphoreSlim Signing { get; } = new(1, 1);
    }

    private sealed class Connection
    {
        public List<SshAgentSessionBinding> Bindings { get; } = [];

        public bool BindingFailed { get; set; }

        public bool Bound => Bindings.Count > 0 || BindingFailed;
    }

    /// <summary>Offers a key, replacing one with the same blob. Its lifetime starts now.</summary>
    public void Add(SshAgentResponderKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var entry = new Entry(key, _options.TimeProvider.GetTimestamp());
        lock (_sync)
        {
            int at = IndexOf(key.KeyBlob.Span);
            if (at < 0)
            {
                _keys.Add(entry);
            }
            else
            {
                _keys[at] = entry;
            }
        }
    }

    /// <summary>Stops offering the key with this blob. Returns false when there was none.</summary>
    public bool Remove(ReadOnlySpan<byte> keyBlob)
    {
        lock (_sync)
        {
            int at = IndexOf(keyBlob);
            if (at < 0)
            {
                return false;
            }

            _keys.RemoveAt(at);
            return true;
        }
    }

    /// <summary>Stops offering every key.</summary>
    public void Clear()
    {
        lock (_sync)
        {
            _keys.Clear();
        }
    }

    /// <summary>
    /// Answers one peer's requests until it closes the stream. The stream is not disposed; dispose it when this returns or throws. Sessions are bound by the peer's own
    /// <c>session-bind</c> requests.
    /// </summary>
    /// <param name="stream">A duplex byte stream. A read and a write are never pending at once.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="AgentProtocolException">The peer announced an empty or oversized request, or closed the stream inside one.</exception>
    /// <exception cref="AgentLimitException">Too many connections, or the peer did not send its request or take its reply within <see cref="SshAgentResponderOptions.TransferTimeout"/>.</exception>
    /// <exception cref="IOException">The stream failed.</exception>
    public Task ServeAsync(Stream stream, CancellationToken cancellationToken = default) => ServeAsync(stream, [], cancellationToken);

    /// <summary>
    /// As <see cref="ServeAsync(Stream, CancellationToken)"/>, with sessions bound before the peer says anything: what an SSH client knows about the session it forwards the agent over.
    /// The peer can add further bindings but cannot undo these.
    /// </summary>
    /// <exception cref="ArgumentException">A binding's signature does not verify, or the sequence of bindings is not permitted.</exception>
    public async Task ServeAsync(Stream stream, IReadOnlyList<SshAgentSessionBinding> bindings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(bindings);
        var connection = new Connection();
        foreach (SshAgentSessionBinding binding in bindings)
        {
            if (!Bind(connection, binding))
            {
                throw new ArgumentException("A session binding was refused: its signature does not verify or it cannot follow the ones before it.", nameof(bindings));
            }
        }

        if (Interlocked.Increment(ref _connections) > _options.MaxConnections)
        {
            Interlocked.Decrement(ref _connections);
            throw new AgentLimitException($"The responder already serves {_options.MaxConnections} connections.");
        }

        try
        {
            await RunAsync(stream, connection, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _connections);
        }
    }

    private async Task RunAsync(Stream stream, Connection connection, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        while (true)
        {
            // WaitAsync as well as the token, for streams whose pending reads and writes ignore cancellation.
            if (await stream.ReadAsync(header.AsMemory(0, 1), cancellationToken).AsTask().WaitAsync(cancellationToken).ConfigureAwait(false) == 0)
            {
                return;
            }

            byte[] request = [];
            try
            {
                await TransferAsync(
                    async token =>
                    {
                        await stream.ReadExactlyAsync(header.AsMemory(1), token).ConfigureAwait(false);
                        uint length = BinaryPrimitives.ReadUInt32BigEndian(header);
                        if (length == 0 || length > (uint)Math.Max(0, _options.MaxMessageBytes))
                        {
                            throw new AgentProtocolException($"The peer announced a request of {length} octets; the limit is {_options.MaxMessageBytes}.");
                        }

                        request = new byte[length];
                        await stream.ReadExactlyAsync(request, token).ConfigureAwait(false);
                    },
                    "send its request",
                    cancellationToken).ConfigureAwait(false);
            }
            catch (EndOfStreamException e)
            {
                throw new AgentProtocolException("The peer closed the connection inside a request.", e);
            }

            byte[] reply;
            try
            {
                reply = await AnswerAsync(connection, request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // A request may carry a passphrase or, though it is refused, a private key.
                CryptographicOperations.ZeroMemory(request);
            }

            var framed = new byte[4 + reply.Length];
            BinaryPrimitives.WriteUInt32BigEndian(framed, (uint)reply.Length);
            reply.CopyTo(framed, 4);
            await TransferAsync(
                async token =>
                {
                    await stream.WriteAsync(framed, token).ConfigureAwait(false);
                    await stream.FlushAsync(token).ConfigureAwait(false);
                },
                "take its reply",
                cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task TransferAsync(Func<CancellationToken, Task> transfer, string what, CancellationToken cancellationToken)
    {
        using var timer = new CancellationTokenSource(_options.TransferTimeout, _options.TimeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        try
        {
            await transfer(linked.Token).WaitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timer.IsCancellationRequested)
        {
            throw new AgentLimitException($"The peer did not {what} within {_options.TransferTimeout}.");
        }
    }

    private static byte[] Message(byte type) => [type];

    private async Task<byte[]> AnswerAsync(Connection connection, byte[] request, CancellationToken cancellationToken)
    {
        try
        {
            var r = new SshReader(request, "ssh-agent request");
            switch (r.ReadByte())
            {
                case SshAgentProtocol.RequestIdentities:
                    r.ThrowIfNotEmpty();
                    return List(connection);
                case SshAgentProtocol.SignRequest:
                    byte[] keyBlob = r.ReadString().ToArray();
                    byte[] data = r.ReadString().ToArray();
                    uint flags = r.ReadUInt32();
                    r.ThrowIfNotEmpty();
                    return await SignAsync(connection, keyBlob, data, flags, cancellationToken).ConfigureAwait(false);
                case SshAgentProtocol.RemoveIdentity:
                    ReadOnlySpan<byte> blob = r.ReadString();
                    r.ThrowIfNotEmpty();
                    return Message(MayChange(connection, _options.AllowPeerRemoval) && !IsLocked && Remove(blob) ? SshAgentProtocol.Success : SshAgentProtocol.Failure);
                case SshAgentProtocol.RemoveAllIdentities:
                    r.ThrowIfNotEmpty();
                    if (!MayChange(connection, _options.AllowPeerRemoval) || IsLocked)
                    {
                        return Message(SshAgentProtocol.Failure);
                    }

                    Clear();
                    return Message(SshAgentProtocol.Success);
                case SshAgentProtocol.Lock:
                    byte[] passphrase = r.ReadString().ToArray();
                    r.ThrowIfNotEmpty();
                    bool locked = MayChange(connection, _options.AllowPeerLock) && TryLock(passphrase);
                    CryptographicOperations.ZeroMemory(passphrase);
                    return Message(locked ? SshAgentProtocol.Success : SshAgentProtocol.Failure);
                case SshAgentProtocol.Unlock:
                    byte[] attempt = r.ReadString().ToArray();
                    r.ThrowIfNotEmpty();
                    bool unlocked = MayChange(connection, _options.AllowPeerLock) && TryUnlock(attempt);
                    CryptographicOperations.ZeroMemory(attempt);
                    return Message(unlocked ? SshAgentProtocol.Success : SshAgentProtocol.Failure);
                case SshAgentProtocol.Extension:
                    return ExtensionReply(connection, request.AsSpan(1));
                default:
                    return Message(SshAgentProtocol.Failure);
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Malformed input, or a scheme the platform lacks: the peer gets the plain failure and the connection goes on.
            return Message(SshAgentProtocol.Failure);
        }
    }

    private static bool MayChange(Connection connection, bool allowed) => allowed && !connection.Bound;

    private byte[] ExtensionReply(Connection connection, ReadOnlySpan<byte> body)
    {
        var r = new SshReader(body, "ssh-agent extension");
        string name = Encoding.UTF8.GetString(r.ReadString());
        if (name == "query")
        {
            using var w = new SshWriter();
            w.WriteByte(SshAgentProtocol.ExtensionResponse);
            w.WriteString("query");
            w.WriteString(SshAgentProtocol.SessionBind);
            return w.ToArray();
        }

        if (name != SshAgentProtocol.SessionBind)
        {
            // RFC 9987 §5.8: an extension the agent does not have is answered with the plain failure.
            return Message(SshAgentProtocol.Failure);
        }

        bool bound = false;
        try
        {
            byte[] hostKey = r.ReadString().ToArray();
            byte[] sessionId = r.ReadString().ToArray();
            byte[] signature = r.ReadString().ToArray();
            bool forwarding = r.ReadByte() != 0;
            r.ThrowIfNotEmpty();
            bound = Bind(connection, new SshAgentSessionBinding(hostKey, sessionId, signature, forwarding));
        }
        catch (Exception e) when (e is SshParseException or ArgumentException)
        {
            // Refused below.
        }

        // Once a binding is refused the path is not known, so restricted keys stay unavailable on this connection.
        connection.BindingFailed |= !bound;
        return Message(bound ? SshAgentProtocol.Success : SshAgentProtocol.ExtensionFailure);
    }

    private bool Bind(Connection connection, SshAgentSessionBinding binding)
    {
        if (!SshAgentProtocol.Verify(binding.HostPublicKey, binding.SessionId.Span, binding.Signature.Span, _options.AllowSha1Rsa))
        {
            return false;
        }

        // Nothing follows an authentication binding, and a session appears once (repeating it unchanged is harmless).
        if (connection.Bindings.Any(b => !b.IsForwarding))
        {
            return false;
        }

        SshAgentSessionBinding? same = connection.Bindings.Find(b => b.SessionId.Span.SequenceEqual(binding.SessionId.Span));
        if (same is not null)
        {
            return binding.IsForwarding && same.HostKey.Span.SequenceEqual(binding.HostKey.Span);
        }

        if (connection.Bindings.Count >= MaxBindings)
        {
            return false;
        }

        connection.Bindings.Add(binding);
        return true;
    }

    private int IndexOf(ReadOnlySpan<byte> keyBlob)
    {
        for (int i = 0; i < _keys.Count; i++)
        {
            if (_keys[i].Key.KeyBlob.Span.SequenceEqual(keyBlob))
            {
                return i;
            }
        }

        return -1;
    }

    private bool Expired(Entry entry) => entry.Key.Rules.Lifetime is { } lifetime && _options.TimeProvider.GetElapsedTime(entry.Added) >= lifetime;

    /// <summary>The entries that are usable now; expired ones are dropped.</summary>
    private Entry[] Live()
    {
        lock (_sync)
        {
            _keys.RemoveAll(Expired);
            return _lockHash is null ? [.. _keys.Where(e => e.Key.Rules.Unusable is null)] : [];
        }
    }

    private byte[] List(Connection connection)
    {
        DateTimeOffset now = _options.TimeProvider.GetUtcNow();
        Entry[] shown = [.. Live().Where(e => e.Key.Rules.Destinations is not { } d
            || (!connection.BindingFailed && DestinationRules.Listed(d, connection.Bindings, now)))];
        using var w = new SshWriter();
        w.WriteByte(SshAgentProtocol.IdentitiesAnswer);
        w.WriteUInt32((uint)shown.Length);
        foreach (Entry e in shown)
        {
            w.WriteString(e.Key.KeyBlob.Span);
            w.WriteString(Encoding.UTF8.GetBytes(e.Key.Comment));
        }

        return w.Written.Length <= _options.MaxMessageBytes ? w.ToArray() : Message(SshAgentProtocol.Failure);
    }

    private string? Algorithm(SshAgentResponderKey key, uint flags)
    {
        if ((flags & ~(SshAgentProtocol.RsaSha256 | SshAgentProtocol.RsaSha512)) != 0)
        {
            return null;
        }

        if (key.PublicKey.Type != SshKeyType.Rsa)
        {
            return key.PublicKey.TypeName;
        }

        if ((flags & SshAgentProtocol.RsaSha256) != 0)
        {
            return "rsa-sha2-256";
        }

        return (flags & SshAgentProtocol.RsaSha512) != 0 ? "rsa-sha2-512" : _options.AllowSha1Rsa ? "ssh-rsa" : null;
    }

    private async Task<byte[]> SignAsync(Connection connection, byte[] keyBlob, byte[] data, uint flags, CancellationToken cancellationToken)
    {
        Entry? entry = Live().FirstOrDefault(e => e.Key.KeyBlob.Span.SequenceEqual(keyBlob));
        if (entry is null || Algorithm(entry.Key, flags) is not { } algorithm)
        {
            return Message(SshAgentProtocol.Failure);
        }

        SshAgentResponderKey key = entry.Key;
        UserAuthData? auth = UserAuthData.TryParse(data);
        SshAgentDestination? destination = null;
        if (auth is not null && !connection.BindingFailed && connection.Bindings is [.., { IsForwarding: false } last]
            && last.SessionId.Span.SequenceEqual(auth.SessionId)
            && (auth.HostKey is null || last.HostKey.Span.SequenceEqual(auth.HostKey)))
        {
            destination = new SshAgentDestination(auth.User, last, auth.HostKey is not null);
        }

        if (key.Rules.Destinations is { } constraints && !Permitted(constraints, connection, key, algorithm, auth, destination))
        {
            return Message(SshAgentProtocol.Failure);
        }

        try
        {
            if (_options.AuthorizeSignature is { } authorize)
            {
                var request = new SshAgentSignRequest(key, data.ToArray(), algorithm, [.. connection.Bindings], connection.BindingFailed, destination);
                if (!await authorize(request, cancellationToken).ConfigureAwait(false))
                {
                    return Message(SshAgentProtocol.Failure);
                }
            }
            else if (key.Rules.Confirm)
            {
                return Message(SshAgentProtocol.Failure);
            }

            byte[] blob;
            await entry.Signing.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // The key may have been removed, replaced, locked away or expired while the application was deciding.
                if (!Live().Contains(entry, ReferenceEqualityComparer.Instance))
                {
                    return Message(SshAgentProtocol.Failure);
                }

                blob = key.SecuritySign is { } sign
                    ? CheckSecuritySignature(key, await sign(data, cancellationToken).ConfigureAwait(false))
                    : await SignWithKeyAsync(key.SigningKey!, key.PublicKey, algorithm, data, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                entry.Signing.Release();
            }

            using var w = new SshWriter();
            w.WriteByte(SshAgentProtocol.SignResponse);
            w.WriteString(blob);
            return w.Written.Length <= _options.MaxMessageBytes ? w.ToArray() : Message(SshAgentProtocol.Failure);
        }
        catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Whatever the application's callback or key does wrong, the peer learns only that the request failed and the connection goes on.
            return Message(SshAgentProtocol.Failure);
        }
    }

    private bool Permitted(IReadOnlyList<SshAgentDestinationConstraint> constraints, Connection connection, SshAgentResponderKey key, string algorithm, UserAuthData? auth, SshAgentDestination? destination)
    {
        // Only authentication to the bound destination can be checked, so nothing else is signed, on unbound connections either.
        if (auth is null || destination is null || !auth.KeyBlob.AsSpan().SequenceEqual(key.KeyBlob.Span))
        {
            return false;
        }

        string expected = key.Certificate is null ? algorithm : CertificateAlgorithm(key.Certificate, algorithm);
        // Past the first hop the signed data must name the host, or the far side could bind one server and authenticate to another.
        return auth.Algorithm == expected
            && (connection.Bindings.Count == 1 || auth.HostKey is not null)
            && DestinationRules.PathPermitted(constraints, connection.Bindings, auth.User, _options.TimeProvider.GetUtcNow());
    }

    private static string CertificateAlgorithm(SshCertificate certificate, string algorithm)
    {
        const string suffix = "-cert-v01@openssh.com";
        if (certificate.PublicKey.Type != SshKeyType.Rsa)
        {
            return certificate.TypeName;
        }

        return algorithm + suffix;
    }

    private async Task<byte[]> SignWithKeyAsync(ISigningKey key, SshPublicKey publicKey, string algorithm, byte[] data, CancellationToken cancellationToken)
    {
        SignatureSpec spec = publicKey.Type switch
        {
            SshKeyType.Ed25519 => SignatureSpec.Ed25519(),
            SshKeyType.Rsa => SignatureSpec.RsaPkcs1(algorithm == "rsa-sha2-256" ? HashAlgorithmName.SHA256 : algorithm == "rsa-sha2-512" ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA1),
            _ => SignatureSpec.Ecdsa(SshAgentProtocol.CurveHash(publicKey.Type), EcdsaSignatureFormat.Rfc4754),
        };
        if (spec.Kind == SignatureKind.Ecdsa && !key.Supports(spec))
        {
            spec = SignatureSpec.Ecdsa(spec.Hash);
        }

        byte[] signature = await key.SignAsync(data, spec, cancellationToken).ConfigureAwait(false);

        // A faulty signer's output can give away the private key, so it is checked before it leaves.
        SignatureStatus status = spec.Verify(key.PublicKey, data, signature).Status;
        if (status != SignatureStatus.Valid && !(status == SignatureStatus.AlgorithmNotSupported && _options.AllowUncheckedSignatures))
        {
            throw new AgentProtocolException("The key's signature does not verify against its public key.");
        }

        return SshAgentProtocol.WriteSignature(algorithm, spec, signature);
    }

    /// <summary>OpenSSH PROTOCOL.u2f: algorithm, signature, flags and counter, and for WebAuthn the origin, client data and extensions.</summary>
    private static byte[] CheckSecuritySignature(SshAgentResponderKey key, byte[] blob)
    {
        var r = new SshReader(blob, "SSH security key signature");
        string algorithm = r.ReadAscii();
        bool webauthn = key.PublicKey.Type == SshKeyType.SkEcdsaP256 && algorithm == "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
        if (algorithm != key.PublicKey.TypeName && !webauthn)
        {
            throw new AgentProtocolException($"The security key signed with {algorithm}.");
        }

        r.ReadString();
        r.ReadByte();
        r.ReadUInt32();
        if (webauthn)
        {
            r.ReadString();
            r.ReadString();
            r.ReadString();
        }

        r.ThrowIfNotEmpty();
        return blob;
    }

    private bool IsLocked
    {
        get
        {
            lock (_sync)
            {
                return _lockHash is not null;
            }
        }
    }

    private bool TryLock(byte[] passphrase)
    {
        lock (_sync)
        {
            if (_lockHash is not null)
            {
                return false;
            }

            _lockSalt = RandomNumberGenerator.GetBytes(32);
            _lockHash = HMACSHA256.HashData(_lockSalt, passphrase);
            return true;
        }
    }

    private bool TryUnlock(byte[] passphrase)
    {
        lock (_sync)
        {
            if (_lockHash is null || (_failedUnlock is { } at && _options.TimeProvider.GetElapsedTime(at) < TimeSpan.FromSeconds(1)))
            {
                return false;
            }

            if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(_lockSalt!, passphrase), _lockHash))
            {
                _failedUnlock = _options.TimeProvider.GetTimestamp();
                return false;
            }

            _lockHash = null;
            _lockSalt = null;
            _failedUnlock = null;
            return true;
        }
    }
}
