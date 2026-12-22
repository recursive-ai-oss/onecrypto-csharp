using System.Buffers.Binary;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Keys.Tests;

public sealed class SshAgentResponderTests
{
    private const byte Failure = 5, Success = 6, Signed = 14, ExtensionFailure = 28;

    private static ISigningKey Ed() => PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);

    private static SshAgentClient ClientOf(SshAgentResponder responder) => new(new SshAgentOptions
    {
        Connect = token =>
        {
            (MemoryDuplex near, MemoryDuplex far) = MemoryDuplex.Pair();
            _ = responder.ServeAsync(far, token);
            return ValueTask.FromResult<Stream>(near);
        },
    });

    [Theory]
    [InlineData("ed25519")]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("p521")]
    [InlineData("rsa")]
    public void TheClientListsAndSignsInMemory(string kind)
    {
        using ISigningKey key = kind switch
        {
            "ed25519" => Ed(),
            "rsa" => PrivateKey.FromRsa(RSA.Create(3072), ownsKey: true),
            _ => PrivateKey.FromECDsa(ECDsa.Create(kind == "p256" ? ECCurve.NamedCurves.nistP256 : kind == "p384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521), ownsKey: true),
        };
        var responder = new SshAgentResponder();
        var offered = new SshAgentResponderKey(key, "test " + kind);
        responder.Add(offered);
        SshAgentClient client = ClientOf(responder);
        SshAgentIdentity identity = Assert.Single(client.ListIdentities());
        Assert.Equal("test " + kind, identity.Comment);
        Assert.Equal(offered.KeyBlob.ToArray(), identity.KeyBlob.ToArray());

        using SshAgentKey remote = client.GetKey(offered.PublicKey);
        byte[] data = "some data"u8.ToArray();
        SignatureSpec[] specs = kind == "rsa"
            ? [SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256), SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512)]
            : [remote.DefaultSpec];
        foreach (SignatureSpec spec in specs)
        {
            // The client checks the signature and the algorithm name itself.
            Assert.True(spec.Verify(key.PublicKey, data, remote.Sign(data, spec)).IsValid);
        }

        // A responder key backed by another agent key: the interfaces compose.
        var relay = new SshAgentResponder();
        relay.Add(new SshAgentResponderKey(remote));
        using SshAgentKey twice = ClientOf(relay).GetKey(offered.PublicKey);
        Assert.True(specs[0].Verify(key.PublicKey, data, twice.Sign(data, specs[0])).IsValid);
    }

    [Fact]
    public void Sha1RsaNeedsTheOptIn()
    {
        using ISigningKey key = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
        var offered = new SshAgentResponderKey(key);
        foreach (bool allow in new[] { false, true })
        {
            var responder = new SshAgentResponder(new SshAgentResponderOptions { AllowSha1Rsa = allow });
            responder.Add(offered);
            using RawAgent agent = RawAgent.InMemory(responder);
            Assert.Equal(allow ? Signed : Failure, agent.Sign(offered.KeyBlob, [1], 0));
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, [1], 1));
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, [1], 8));
            Assert.Equal(Signed, agent.Sign(offered.KeyBlob, [1], 2));
        }
    }

    [Fact]
    public void ConfirmationNeedsTheCallbackAndTheCallbackSeesEverySignature()
    {
        using ISigningKey a = Ed(), b = Ed();
        var plain = new SshAgentResponderKey(a, "plain");
        var confirmed = new SshAgentResponderKey(b, "confirm") { Confirm = true };
        var encoded = new SshAgentResponderKey(Ed(), "encoded") { EncodedConstraints = new byte[] { 2 } };

        var silent = new SshAgentResponder();
        silent.Add(plain);
        silent.Add(confirmed);
        silent.Add(encoded);
        using (RawAgent agent = RawAgent.InMemory(silent))
        {
            Assert.Equal(["plain", "confirm", "encoded"], agent.List());
            Assert.Equal(Signed, agent.Sign(plain.KeyBlob, [1]));
            Assert.Equal(Failure, agent.Sign(confirmed.KeyBlob, [1]));
            Assert.Equal(Failure, agent.Sign(encoded.KeyBlob, [1]));
        }

        var seen = new List<SshAgentSignRequest>();
        bool answer = true, fail = false;
        var asking = new SshAgentResponder(new SshAgentResponderOptions
        {
            AuthorizeSignature = (request, _) =>
            {
                seen.Add(request);
                return fail ? throw new InvalidOperationException("no dialog") : ValueTask.FromResult(answer);
            },
        });
        asking.Add(plain);
        asking.Add(confirmed);
        using RawAgent second = RawAgent.InMemory(asking);
        Assert.Equal(Signed, second.Sign(confirmed.KeyBlob, [1]));
        answer = false;
        Assert.Equal(Failure, second.Sign(plain.KeyBlob, [2]));
        fail = true;
        Assert.Equal(Failure, second.Sign(plain.KeyBlob, [3]));
        fail = false;
        answer = true;
        Assert.Equal(Signed, second.Sign(plain.KeyBlob, [4]));
        Assert.Equal(4, seen.Count);
        Assert.Same(confirmed, seen[0].Key);
        Assert.Equal([4], seen[3].Data.ToArray());
        Assert.Empty(seen[0].Bindings);
        Assert.Null(seen[0].Destination);
    }

    [Fact]
    public void AKeyRemovedWhileTheApplicationDecidesDoesNotSign()
    {
        using ISigningKey key = Ed();
        var offered = new SshAgentResponderKey(key);
        SshAgentResponder? responder = null;
        responder = new SshAgentResponder(new SshAgentResponderOptions { AuthorizeSignature = (_, _) => ValueTask.FromResult(responder!.Remove(offered.KeyBlob.Span)) });
        responder.Add(offered);
        using RawAgent agent = RawAgent.InMemory(responder);
        Assert.Equal(Failure, agent.Sign(offered.KeyBlob, [1]));
    }

    [Theory]
    [InlineData(new byte[] { 3 })]
    [InlineData(new byte[] { 1, 0 })]
    [InlineData(new byte[] { 255, 0, 0, 0, 3, (byte)'a', (byte)'@', (byte)'b' })]
    public void AConstraintNotUnderstoodMakesTheKeyUnusable(byte[] constraints)
    {
        using ISigningKey key = Ed();
        var offered = new SshAgentResponderKey(key) { EncodedConstraints = constraints };
        Assert.NotNull(offered.UnusableReason);
        var responder = new SshAgentResponder(new SshAgentResponderOptions { AuthorizeSignature = (_, _) => ValueTask.FromResult(true) });
        responder.Add(offered);
        using RawAgent agent = RawAgent.InMemory(responder);
        Assert.Empty(agent.List());
        Assert.Equal(Failure, agent.Sign(offered.KeyBlob, [1]));
    }

    private sealed class ManualClock : TimeProvider
    {
        public long Seconds { get; set; }

        public override long TimestampFrequency => 1;

        public override long GetTimestamp() => Seconds;
    }

    [Fact]
    public void LifetimesFollowTheSuppliedClock()
    {
        var clock = new ManualClock();
        var responder = new SshAgentResponder(new SshAgentResponderOptions { TimeProvider = clock });
        using ISigningKey a = Ed(), b = Ed();
        var typed = new SshAgentResponderKey(a, "typed") { Lifetime = TimeSpan.FromSeconds(10) };
        var encoded = new SshAgentResponderKey(b, "encoded") { EncodedConstraints = new byte[] { 1, 0, 0, 0, 20 } };
        responder.Add(typed);
        responder.Add(encoded);
        using RawAgent agent = RawAgent.InMemory(responder);
        clock.Seconds = 9;
        Assert.Equal(Signed, agent.Sign(typed.KeyBlob, [1]));
        clock.Seconds = 10;
        Assert.Equal(Failure, agent.Sign(typed.KeyBlob, [1]));
        Assert.Equal(["encoded"], agent.List());
        clock.Seconds = 20;
        Assert.Empty(agent.List());
    }

    [Fact]
    public void ThePeerCannotChangeTheKeysUnlessAllowed()
    {
        using ISigningKey key = Ed();
        var offered = new SshAgentResponderKey(key, "k");
        byte[] remove = RawAgent.Message(18, w => w.WriteString(offered.KeyBlob.Span));
        byte[] pass = RawAgent.Message(22, w => w.WriteString("secret"));
        byte[] unlock = RawAgent.Message(23, w => w.WriteString("secret"));

        var closed = new SshAgentResponder();
        closed.Add(offered);
        using (RawAgent agent = RawAgent.InMemory(closed))
        {
            foreach (byte[] message in new[] { remove, [19], pass, unlock, [17, 0, 0, 0, 0], [25, 0, 0, 0, 0], [20], [21], [26] })
            {
                Assert.Equal([Failure], agent.Request(message));
            }

            Assert.Equal(["k"], agent.List());
        }

        var clock = new ManualClock();
        var open = new SshAgentResponder(new SshAgentResponderOptions { AllowPeerLock = true, AllowPeerRemoval = true, TimeProvider = clock });
        open.Add(offered);
        using var host = new HostKey();
        using RawAgent bound = RawAgent.InMemory(open, host.Binding([1], forwarding: true));
        using RawAgent local = RawAgent.InMemory(open);
        Assert.Equal([Failure], bound.Request(pass));
        Assert.Equal([Failure], bound.Request(remove));
        Assert.Equal([Failure], bound.Request(19));
        Assert.Equal([Success], local.Request(pass));
        Assert.Equal([Failure], local.Request(pass));
        Assert.Empty(bound.List());
        Assert.Equal(Failure, local.Sign(offered.KeyBlob, [1]));
        Assert.Equal([Failure], local.Request(remove));
        Assert.Equal([Failure], local.Request(RawAgent.Message(23, w => w.WriteString("wrong"))));
        Assert.Equal([Failure], local.Request(unlock));
        clock.Seconds = 1;
        Assert.Equal([Success], local.Request(unlock));
        Assert.Equal([Failure], local.Request(unlock));
        Assert.Equal([Success], local.Request(remove));
        Assert.Equal([Failure], local.Request(remove));
        Assert.Empty(local.List());
    }

    [Fact]
    public void SessionBindingsDecideWhereARestrictedKeyWorks()
    {
        using HostKey a = new(), b = new();
        using ISigningKey key = Ed();
        var offered = new SshAgentResponderKey(key, "k")
        {
            Destinations =
            [
                new() { ToHostName = "a", ToHostKeys = [new(a.Blob)] },
                new() { FromHostName = "a", FromHostKeys = [new(a.Blob)], ToHostName = "b", ToUserName = "bo?", ToHostKeys = [new(b.Blob)] },
            ],
        };
        SshAgentDestination? destination = null;
        var responder = new SshAgentResponder(new SshAgentResponderOptions
        {
            AuthorizeSignature = (request, _) =>
            {
                destination = request.Destination;
                return ValueTask.FromResult(true);
            },
        });
        responder.Add(offered);
        byte[] sa = [1], sb = [2];

        using (RawAgent agent = RawAgent.InMemory(responder))
        {
            Assert.Equal(["k"], agent.List());
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, RawAgent.UserAuth(sa, "bob", offered.KeyBlob)));
        }

        // The application binds the session it forwards over; the far side adds its own.
        using (RawAgent agent = RawAgent.InMemory(responder, a.Binding(sa, forwarding: true)))
        {
            Assert.Equal(["k"], agent.List());
            Assert.Equal(Success, agent.Bind(b, sb, forwarding: false));
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, RawAgent.UserAuth(sb, "eve", offered.KeyBlob, host: b.Blob)));
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, RawAgent.UserAuth(sb, "bob", offered.KeyBlob)));
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, RawAgent.UserAuth(sa, "bob", offered.KeyBlob, host: b.Blob)));
            Assert.Null(destination);
            Assert.Equal(Signed, agent.Sign(offered.KeyBlob, RawAgent.UserAuth(sb, "bob", offered.KeyBlob, host: b.Blob)));
            Assert.Equal("bob", destination!.User);
            Assert.True(destination.IsHostBound);
            Assert.Equal(b.Blob.ToArray(), destination.Session.HostKey.ToArray());
            Assert.Equal(ExtensionFailure, agent.Bind(a, [3], forwarding: true));
            Assert.Empty(agent.List());
        }

        using (RawAgent agent = RawAgent.InMemory(responder))
        {
            Assert.Equal(ExtensionFailure, agent.Bind(a, sa, forwarding: false, badSignature: true));
            Assert.Empty(agent.List());
            Assert.Equal(Success, agent.Bind(a, sa, forwarding: false));
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, RawAgent.UserAuth(sa, "bob", offered.KeyBlob)));
        }

        var forged = new SshAgentSessionBinding(a.Blob, sa, b.Sign(sa), isForwarding: true);
        Assert.Throws<ArgumentException>(() => responder.ServeAsync(Stream.Null, [forged]).GetAwaiter().GetResult());
    }

    [Fact]
    public void AnIncompleteDestinationBuiltFromPropertiesMakesTheKeyUnusable()
    {
        using HostKey a = new();
        using ISigningKey key = Ed();
        SshAgentHostKey[] keys = [new(a.Blob)];
        SshAgentDestinationConstraint Hop(string from = "", SshAgentHostKey[]? fromKeys = null, string user = "", string to = "a", SshAgentHostKey[]? toKeys = null) =>
            new() { FromHostName = from, FromHostKeys = fromKeys ?? [], ToUserName = user, ToHostName = to, ToHostKeys = toKeys ?? keys };

        SshAgentDestinationConstraint[]?[] broken =
        [
            [Hop(from: "bastion")], [Hop(fromKeys: keys)], [Hop(from: null!)], [Hop(user: null!)], [Hop(to: "")], [Hop(to: null!)], [Hop(toKeys: [])],
            [Hop(toKeys: [null!])], [Hop(toKeys: [new(default)])], [Hop("b", [new(default)])], [Hop(), Hop(from: "bastion")], [null!], [], null,
            [new() { FromHostKeys = null!, ToHostName = "a", ToHostKeys = keys }], [new() { ToHostName = "a", ToHostKeys = null! }],
        ];
        foreach (SshAgentDestinationConstraint[]? destinations in broken)
        {
            var offered = new SshAgentResponderKey(key) { Destinations = destinations! };
            Assert.NotNull(offered.UnusableReason);
            var responder = new SshAgentResponder();
            responder.Add(offered);
            using RawAgent agent = RawAgent.InMemory(responder, a.Binding([1], forwarding: false));
            Assert.Empty(agent.List());
            Assert.Equal(Failure, agent.Sign(offered.KeyBlob, RawAgent.UserAuth([1], "bob", offered.KeyBlob)));
        }

        Assert.Null(new SshAgentResponderKey(key) { Destinations = [Hop()] }.UnusableReason);
        Assert.Null(new SshAgentResponderKey(key).UnusableReason);
    }

    [Fact]
    public void ChangingWhatAKeyWasBuiltFromDoesNotWidenIt()
    {
        using HostKey a = new(), b = new();
        using ISigningKey key = Ed();
        byte[] blob = b.Blob.ToArray();
        var fromKeys = new List<SshAgentHostKey> { new(a.Blob) };
        var toKeys = new List<SshAgentHostKey> { new(blob) };
        var hops = new List<SshAgentDestinationConstraint> { new() { FromHostName = "a", FromHostKeys = fromKeys, ToHostName = "b", ToHostKeys = toKeys } };
        byte[] lifetime = [1, 0, 0, 0, 0];
        var restricted = new SshAgentResponderKey(key) { Destinations = hops };
        var expired = new SshAgentResponderKey(key) { EncodedConstraints = lifetime };

        hops.Clear();
        fromKeys.Clear();
        toKeys.Add(new(a.Blob));
        a.Blob.Span.CopyTo(blob);
        lifetime[4] = 60;

        Assert.Single(restricted.Destinations);
        Assert.Throws<NotSupportedException>(() => ((IList<SshAgentDestinationConstraint>)restricted.Destinations).Clear());
        SshAgentDestinationConstraint hop = restricted.Destinations[0];
        Assert.Equal(a.Blob.ToArray(), Assert.Single(hop.FromHostKeys).KeyBlob.ToArray());
        Assert.Equal(b.Blob.ToArray(), Assert.Single(hop.ToHostKeys).KeyBlob.ToArray());
        var responder = new SshAgentResponder();
        responder.Add(restricted);
        using (RawAgent agent = RawAgent.InMemory(responder, a.Binding([1], forwarding: false)))
        {
            // Neither the local host's hop to a nor anything else the edits would have opened.
            Assert.Equal(Failure, agent.Sign(restricted.KeyBlob, RawAgent.UserAuth([1], "bob", restricted.KeyBlob)));
        }

        responder.Add(expired);
        using RawAgent after = RawAgent.InMemory(responder);
        Assert.Empty(after.List());
    }

    [Fact]
    public void SecurityKeysSignThroughTheApplication()
    {
        byte[] blob = RawAgent.Message(0, w => { })[1..];
        using var w = new SshWriter();
        w.WriteString("sk-ssh-ed25519@openssh.com");
        w.WriteString(new byte[32]);
        w.WriteString("ssh:");
        blob = w.ToArray();
        using var s = new SshWriter();
        s.WriteString("sk-ssh-ed25519@openssh.com");
        s.WriteString(new byte[64]);
        s.WriteByte(1);
        s.WriteUInt32(7);
        byte[] signature = s.ToArray(), answer = signature;
        var offered = SshAgentResponderKey.ForSecurityKey(blob, (_, _) => ValueTask.FromResult(answer), "sk");
        var responder = new SshAgentResponder();
        responder.Add(offered);
        using RawAgent agent = RawAgent.InMemory(responder);
        Assert.Equal(["sk"], agent.List());
        byte[] reply = agent.Request(RawAgent.Message(13, m =>
        {
            m.WriteString(blob);
            m.WriteString("data");
            m.WriteUInt32(0);
        }));
        var r = new SshReader(reply);
        Assert.Equal(Signed, r.ReadByte());
        Assert.Equal(signature, r.ReadString().ToArray());
        answer = signature[..^1];
        Assert.Equal(Failure, agent.Sign(blob, [1]));
        using ISigningKey plain = Ed();
        Assert.Throws<ArgumentException>(() => SshAgentResponderKey.ForSecurityKey(SshPublicKey.FromPublicKeyInfo(plain.PublicKey).Blob, (_, _) => default));
    }

    [Fact]
    public void UnknownAndMalformedRequestsGetAFailureAndTheConnectionGoesOn()
    {
        using ISigningKey key = Ed();
        var responder = new SshAgentResponder();
        responder.Add(new SshAgentResponderKey(key, "k"));
        using RawAgent agent = RawAgent.InMemory(responder);
        byte[] query = agent.Request(RawAgent.Message(27, w => w.WriteString("query")));
        Assert.Equal(RawAgent.Message(29, w =>
        {
            w.WriteString("query");
            w.WriteString("session-bind@openssh.com");
        }), query);
        Assert.Equal([Failure], agent.Request(RawAgent.Message(27, w => w.WriteString("nope@example.com"))));
        Assert.Equal([ExtensionFailure], agent.Request(RawAgent.Message(27, w => w.WriteString("session-bind@openssh.com"))));
        foreach (byte[] bad in new byte[][] { [99], [11, 0], [13], [13, 0, 0], [13, 255, 255, 255, 255], [27], [27, 0, 0, 0, 9], [18, 0], [23] })
        {
            Assert.Equal([Failure], agent.Request(bad));
        }

        var random = new Random(1);
        for (int i = 0; i < 3000; i++)
        {
            var body = new byte[random.Next(1, 80)];
            random.NextBytes(body);
            body[0] = (byte)new[] { 11, 13, 18, 19, 22, 23, 25, 27 }[random.Next(8)];
            byte type = agent.Request(body)[0];
            Assert.True(type is Failure or ExtensionFailure or 12, $"request {i} answered {type}");
        }

        Assert.Equal(["k"], agent.List());
    }

    [Theory]
    [InlineData(new byte[] { 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0, 4, 0, 1 })]
    [InlineData(new byte[] { 255, 255, 255, 255 })]
    [InlineData(new byte[] { 0, 0 })]
    [InlineData(new byte[] { 0, 0, 0, 5, 11 })]
    public async Task BadFramingEndsTheConnection(byte[] sent)
    {
        (MemoryDuplex near, MemoryDuplex far) = MemoryDuplex.Pair();
        near.Write(sent);
        near.Dispose();
        await Assert.ThrowsAsync<AgentProtocolException>(() => new SshAgentResponder().ServeAsync(far));
    }

    /// <summary>Delivers one request and never completes a write, ignoring cancellation as some streams do.</summary>
    private sealed class NeverReads(byte[] request) : MemoryStream(request)
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => new(new TaskCompletionSource().Task);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.FromResult(Read(buffer.Span));
    }

    [Fact]
    public async Task APeerThatStallsIsCutOffAndOthersAreUnaffected()
    {
        var responder = new SshAgentResponder(new SshAgentResponderOptions { TransferTimeout = TimeSpan.FromMilliseconds(100), MaxConnections = 2 });
        using ISigningKey key = Ed();
        responder.Add(new SshAgentResponderKey(key, "k"));
        using RawAgent good = RawAgent.InMemory(responder);

        using var deaf = new NeverReads([0, 0, 0, 1, 11]);
        await Assert.ThrowsAsync<AgentLimitException>(() => responder.ServeAsync(deaf));

        (MemoryDuplex near, MemoryDuplex far) = MemoryDuplex.Pair();
        near.Write([0, 0, 0, 9, 11]);
        Task stalled = responder.ServeAsync(far);
        (_, MemoryDuplex third) = MemoryDuplex.Pair();
        await Assert.ThrowsAsync<AgentLimitException>(() => responder.ServeAsync(third));
        await Assert.ThrowsAsync<AgentLimitException>(() => stalled);
        Assert.Equal(["k"], good.List());

        using var cancel = new CancellationTokenSource();
        (_, MemoryDuplex idle) = MemoryDuplex.Pair();
        Task waiting = responder.ServeAsync(idle, cancel.Token);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
    }
}
