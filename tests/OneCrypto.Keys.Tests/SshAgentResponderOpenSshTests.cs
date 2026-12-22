using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Keys.Tests;

/// <summary>
/// OpenSSH's own tools against the responder over a Unix socket. The binaries come from <c>ONECRYPTO_SSH_BIN</c> (default <c>/usr/bin</c>); <c>sshd</c> from the <c>sbin</c> beside it,
/// else <c>/usr/sbin</c>, run unprivileged on a loopback port with everything it writes in a throwaway directory.
/// </summary>
public sealed class SshAgentResponderOpenSshTests : IDisposable
{
    private readonly string _bin = Environment.GetEnvironmentVariable("ONECRYPTO_SSH_BIN") ?? "/usr/bin";
    private readonly string _dir;
    private readonly List<IDisposable> _owned = [];

    public SshAgentResponderOpenSshTests()
    {
        _dir = OperatingSystem.IsWindows() ? string.Empty : Tools.ShortTemp("rsp");
    }

    public void Dispose()
    {
        foreach (IDisposable d in Enumerable.Reverse(_owned))
        {
            d.Dispose();
        }

        if (_dir.Length > 0)
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private void RequireSsh() => Assert.SkipWhen(
        OperatingSystem.IsWindows() || !File.Exists(Path.Combine(_bin, "ssh-add")) || !File.Exists(Path.Combine(_bin, "ssh-keygen")),
        "no OpenSSH binaries (set ONECRYPTO_SSH_BIN)");

    private string At(string name) => Path.Combine(_dir, name);

    private (int Code, string Out, string Err) Run(string tool, string? socket, params string[] args)
    {
        (int code, byte[] output, string error) = Tools.Run(
            Path.Combine(_bin, tool),
            args,
            new Dictionary<string, string?> { ["SSH_AUTH_SOCK"] = socket, ["HOME"] = _dir, ["SSH_ASKPASS"] = null, ["DISPLAY"] = null },
            dir: _dir,
            timeoutSeconds: 60);
        return (code, Tools.Text(output), error);
    }

    private string Keygen(string name, string type = "ed25519")
    {
        (int code, _, string error) = Run("ssh-keygen", null, "-q", "-t", type, "-N", string.Empty, "-C", "test-" + name, "-f", At(name));
        Assert.True(code == 0, error);
        return At(name);
    }

    private ISigningKey Load(string file)
    {
        using SshPrivateKeyContents contents = SshPrivateKey.FromPem(File.ReadAllText(file)).Open(string.Empty);
        ISigningKey key = contents.PrivateKey!.KeyAlgorithm switch
        {
            KeyAlgorithm.Rsa => PrivateKey.FromRsa(contents.PrivateKey.ToRsa(), ownsKey: true),
            KeyAlgorithm.Ed25519 => PrivateKey.FromEd25519(contents.PrivateKey.ToEd25519(), ownsKey: true),
            _ => PrivateKey.FromECDsa(contents.PrivateKey.ToECDsa(), ownsKey: true),
        };
        _owned.Add(key);
        return key;
    }

    private static ReadOnlyMemory<byte> Blob(string pubFile) => Convert.FromBase64String(File.ReadAllText(pubFile).Split(' ')[1]);

    private string Serve(SshAgentResponder responder)
    {
        var socket = new ResponderSocket(responder, _dir);
        _owned.Add(socket);
        return socket.Path;
    }

    private SshCertificate Certify(string ca, string file, params string[] options)
    {
        (int code, _, string error) = Run("ssh-keygen", null, ["-q", "-s", ca, "-I", "test", .. options, file + ".pub"]);
        Assert.True(code == 0, error);
        return SshCertificate.ParseLine(File.ReadAllText(file + "-cert.pub"));
    }

    [Fact]
    public void SshAddAndSshKeygenUseTheKeys()
    {
        RequireSsh();
        var responder = new SshAgentResponder();
        var files = new List<string>();
        foreach ((string name, string type) in new[] { ("rsa", "rsa"), ("ec", "ecdsa"), ("ed", "ed25519") })
        {
            string file = Keygen(name, type);
            files.Add(file + ".pub");
            responder.Add(new SshAgentResponderKey(Load(file), "test-" + name));
        }

        string ca = Keygen("ca");
        foreach (string name in new[] { "rsa", "ed" })
        {
            SshCertificate certificate = Certify(ca, At(name), "-n", "someone");
            responder.Add(new SshAgentResponderKey(Load(At(name)), certificate, "cert-" + name));
            files.Add(At(name) + "-cert.pub");
        }

        string socket = Serve(responder);
        (int code, string output, string error) = Run("ssh-add", socket, "-L");
        Assert.True(code == 0, error);
        Assert.Equal(
            files.Select(f => File.ReadAllText(f).Split(' ')[1].Trim()).Order(),
            output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Split(' ')[1]).Order());
        foreach (string file in files)
        {
            (code, _, error) = Run("ssh-add", socket, "-T", file);
            Assert.True(code == 0, file + ": " + error);
        }

        File.WriteAllText(At("message"), "signed through the agent\n");
        foreach (string name in new[] { "rsa", "ec", "ed" })
        {
            File.Delete(At("message.sig"));
            File.Delete(At(name + ".private"));
            File.Move(At(name), At(name + ".private")); // only the agent can sign now
            (code, _, error) = Run("ssh-keygen", socket, "-Y", "sign", "-n", "file", "-f", At(name + ".pub"), At("message"));
            Assert.True(code == 0, name + ": " + error);
            File.WriteAllText(At("allowed"), "who " + File.ReadAllText(At(name + ".pub")));
            (int verify, _, string why) = Tools.Run(Path.Combine(_bin, "ssh-keygen"), ["-Y", "verify", "-n", "file", "-I", "who", "-f", At("allowed"), "-s", At("message.sig")], stdin: File.ReadAllBytes(At("message")));
            Assert.True(verify == 0, name + ": " + why);
        }

        (code, _, error) = Run("ssh-add", socket, "-D");
        Assert.NotEqual(0, code);
        (code, _, error) = Run("ssh-add", socket, files[0][..^4] + ".private");
        Assert.NotEqual(0, code);
    }

    private sealed class Server : IDisposable
    {
        private readonly Process _process;

        public Server(string exe, string config, int port)
        {
            var start = new ProcessStartInfo(exe) { RedirectStandardError = true, UseShellExecute = false };
            foreach (string a in new[] { "-D", "-e", "-f", config })
            {
                start.ArgumentList.Add(a);
            }

            _process = Process.Start(start)!;
            _process.ErrorDataReceived += (_, e) => Log.Enqueue(e.Data ?? string.Empty);
            _process.BeginErrorReadLine();
            Port = port;
            for (int i = 0; i < 100 && !_process.HasExited; i++)
            {
                try
                {
                    using var probe = new TcpClient();
                    probe.Connect(IPAddress.Loopback, port);
                    Listening = true;
                    return;
                }
                catch (SocketException)
                {
                    Thread.Sleep(50);
                }
            }
        }

        public int Port { get; }

        public bool Listening { get; }

        public System.Collections.Concurrent.ConcurrentQueue<string> Log { get; } = new();

        public void Dispose()
        {
            _process.Kill(entireProcessTree: true);
            _process.WaitForExit();
            _process.Dispose();
        }
    }

    private Server StartSshd(string hostKey, string authorizedKeys)
    {
        string sshd = Path.GetFullPath(Path.Combine(_bin, "..", "sbin", "sshd"));
        if (!File.Exists(sshd))
        {
            sshd = "/usr/sbin/sshd";
        }

        Assert.SkipWhen(!File.Exists(sshd), "no sshd");
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        File.WriteAllText(At("authorized_keys"), authorizedKeys);
        string config =
            $"Port {port}\nListenAddress 127.0.0.1\nHostKey {hostKey}\nAuthorizedKeysFile {At("authorized_keys")}\nPidFile {At("sshd.pid")}\n"
            + "UsePAM no\nStrictModes no\nPermitUserRC no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n";
        // Newer sshd puts forwarded agent sockets under the user's ~/.ssh unless told otherwise; older ones know no such option.
        File.WriteAllText(At("sshd_config"), config + $"AgentSocketPath shared:{_dir}\n");
        if (Tools.Run(sshd, ["-t", "-f", At("sshd_config")]).Code != 0)
        {
            File.WriteAllText(At("sshd_config"), config);
        }
        File.WriteAllText(At("known_hosts"), $"[127.0.0.1]:{port} {File.ReadAllText(hostKey + ".pub")}");
        var server = new Server(sshd, At("sshd_config"), port);
        _owned.Add(server);
        Assert.SkipWhen(!server.Listening, "sshd does not run unprivileged here: " + string.Join(' ', server.Log));
        return server;
    }

    private string[] SshArguments(Server server, string identity) =>
    [
        "-F", "/dev/null", "-o", "UserKnownHostsFile=" + At("known_hosts"), "-o", "GlobalKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "ForwardX11=no", "-i", identity, "-p", server.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), Environment.UserName + "@127.0.0.1",
    ];

    [Fact]
    public void SshAuthenticatesAndForwardsWithDestinationConstraints()
    {
        RequireSsh();
        string host = Keygen("host"), other = Keygen("other"), user = Keygen("user", "rsa"), ed = Keygen("ed");
        ISigningKey userKey = Load(user), edKey = Load(ed);
        File.Move(user, At("user.private"));
        File.Move(ed, At("ed.private"));
        Server server = StartSshd(host, File.ReadAllText(user + ".pub") + File.ReadAllText(ed + ".pub"));
        SshAgentHostKey here = new(Blob(host + ".pub")), elsewhere = new(Blob(other + ".pub"));

        var seen = new System.Collections.Concurrent.ConcurrentQueue<SshAgentSignRequest>();
        SshAgentResponder Responder(params SshAgentDestinationConstraint[] destinations)
        {
            var responder = new SshAgentResponder(new SshAgentResponderOptions
            {
                AuthorizeSignature = (request, _) =>
                {
                    seen.Enqueue(request);
                    return ValueTask.FromResult(true);
                },
            });
            foreach ((ISigningKey key, string name) in new[] { (userKey, "user"), (edKey, "ed") })
            {
                responder.Add(destinations.Length == 0 ? new SshAgentResponderKey(key, name) : new SshAgentResponderKey(key, name) { Destinations = destinations });
            }
            return responder;
        }

        SshAgentDestinationConstraint toHere = new() { ToHostName = "here", ToHostKeys = [here] };
        SshAgentDestinationConstraint onward = new() { FromHostName = "here", FromHostKeys = [here], ToHostName = "here", ToHostKeys = [here] };

        foreach (string identity in new[] { user + ".pub", ed + ".pub" })
        {
            (int code, _, string error) = Run("ssh", Serve(Responder()), [.. SshArguments(server, identity), "true"]);
            Assert.True(code == 0, error + string.Join('\n', server.Log));
            (code, _, error) = Run("ssh", Serve(Responder(toHere)), [.. SshArguments(server, identity), "true"]);
            Assert.True(code == 0, error);
            (code, _, error) = Run("ssh", Serve(Responder(new SshAgentDestinationConstraint { ToHostName = "there", ToHostKeys = [elsewhere] })), [.. SshArguments(server, identity), "true"]);
            Assert.NotEqual(0, code);
        }

        // ssh bound its connection with session-bind, and the responder proved where each signature went.
        SshAgentSignRequest last = seen.Last();
        Assert.Equal(Environment.UserName, last.Destination!.User);
        Assert.False(Assert.Single(last.Bindings).IsForwarding);

        // A forwarded agent, used from the server to authenticate to it again.
        string remote = $"{Path.Combine(_bin, "ssh-add")} -L && {Path.Combine(_bin, "ssh")} {string.Join(' ', SshArguments(server, ed + ".pub"))} echo second-hop";
        seen.Clear();
        (int forwarded, string output, string why) = Run("ssh", Serve(Responder(toHere, onward)), ["-A", .. SshArguments(server, ed + ".pub"), remote]);
        Assert.True(forwarded == 0, why + string.Join('\n', server.Log));
        Assert.Contains("second-hop", output, StringComparison.Ordinal);
        SshAgentSignRequest second = seen.Last();
        Assert.Equal([true, false], second.Bindings.Select(b => b.IsForwarding));
        Assert.True(second.Destination!.IsHostBound);

        // Without the onward hop the forwarded agent neither shows the key nor signs with it.
        (forwarded, output, _) = Run("ssh", Serve(Responder(toHere)), ["-A", .. SshArguments(server, ed + ".pub"), remote]);
        Assert.NotEqual(0, forwarded);
        Assert.DoesNotContain("second-hop", output, StringComparison.Ordinal);
    }

    /// <summary>The constraints <c>ssh-add</c> sends for these <c>-h</c> arguments, taken from a socket that pretends to be an agent.</summary>
    private byte[] ConstraintsOf(string keyFile, string[] destinations)
    {
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        string path = At("c" + Guid.NewGuid().ToString("N")[..6]);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen();
        byte[]? constraints = null;
        using var stop = new CancellationTokenSource();
        Task serving = Task.Run(async () =>
        {
            while (true)
            {
                using Socket socket = await listener.AcceptAsync(stop.Token);
                using var stream = new NetworkStream(socket);
                var header = new byte[4];
                while (await stream.ReadAtLeastAsync(header, 4, throwOnEndOfStream: false, stop.Token) == 4)
                {
                    var body = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
                    await stream.ReadExactlyAsync(body, stop.Token);
                    if (body[0] == 25)
                    {
                        // type, key type, public key, private key, comment, then the constraints.
                        var r = new SshReader(body);
                        r.ReadByte();
                        for (int i = 0; i < 4; i++)
                        {
                            r.ReadString();
                        }

                        constraints = r.Remaining.ToArray();
                    }

                    await stream.WriteAsync(new byte[] { 0, 0, 0, 1, (byte)(body[0] == 25 ? 6 : 5) }, stop.Token);
                }
            }
        });
        (int code, _, string error) = Run("ssh-add", path, ["-H", At("hosts"), .. destinations.SelectMany(d => new[] { "-h", d }), keyFile]);
        stop.Cancel();
        Assert.True(code == 0 && constraints is not null, error);
        return constraints!;
    }

    [Fact]
    public void DestinationRulesAgreeWithSshAgent()
    {
        RequireSsh();
        Assert.SkipWhen(!File.Exists(Path.Combine(_bin, "ssh-agent")), "no ssh-agent");
        string a = Keygen("a"), b = Keygen("b"), c = Keygen("c"), ca = Keygen("ca"), k = Keygen("k");
        SshCertificate certified = Certify(ca, c, "-h", "-n", "certhost,alias*");
        File.Move(c + "-cert.pub", At("valid"));
        SshCertificate expired = Certify(ca, c, "-h", "-n", "certhost", "-V", "20000101:20010101");
        File.WriteAllText(At("hosts"), $"a {File.ReadAllText(a + ".pub")}b {File.ReadAllText(b + ".pub")}@cert-authority certhost,aliasx,otherx {File.ReadAllText(ca + ".pub")}");

        var hostA = new HostKey(Load(a));
        var hostB = new HostKey(Load(b));
        var hostC = new HostKey(Load(c));
        ISigningKey key = Load(k);
        ReadOnlyMemory<byte> blob = Blob(k + ".pub");

        string agentSocket = At("agent.sock");
        var start = new ProcessStartInfo(Path.Combine(_bin, "ssh-agent")) { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("-D");
        start.ArgumentList.Add("-a");
        start.ArgumentList.Add(agentSocket);
        using Process agent = Process.Start(start)!;
        // Drained, or the agent's messages about refusals fill the pipe and stop it.
        agent.BeginOutputReadLine();
        agent.BeginErrorReadLine();
        try
        {
            for (int i = 0; i < 100 && !File.Exists(agentSocket); i++)
            {
                Thread.Sleep(50);
            }

            // A binding is (host, presented blob, forwarding).
            (HostKey, ReadOnlyMemory<byte>) A = (hostA, hostA.Blob), B = (hostB, hostB.Blob), Cert = (hostC, certified.Blob), Old = (hostC, expired.Blob), C = (hostC, hostC.Blob);
            ((HostKey Key, ReadOnlyMemory<byte> Blob) Host, bool Forwarding)[][] paths =
            [
                [], [(A, false)], [(A, true)], [(B, false)], [(B, true)], [(A, true), (B, false)], [(A, true), (B, true)], [(A, true), (A, false)], [(B, true), (A, false)],
                [(Cert, false)], [(Cert, true)], [(C, false)], [(Old, false)],
            ];
            string[][] sets =
            [
                ["a"], ["b"], ["a", "a>b"], ["bo?@a"], ["al*@a", "a>bob@b"], ["carol@a", "a>b"], ["x*,bob@a"], ["a", "a>a", "b"], ["certhost"], ["aliasx"], ["otherx"],
            ];
            // Wildcards in host certificate principals are honoured consistently only from OpenSSH 10.3 (its release notes); the responder follows that.
            System.Text.RegularExpressions.Match version = System.Text.RegularExpressions.Regex.Match(Run("ssh", null, "-V").Err, @"OpenSSH_(\d+\.\d+)");
            if (version.Success && Version.Parse(version.Groups[1].Value) < new Version(10, 3))
            {
                sets = [.. sets.Where(set => set[0] != "aliasx")];
            }

            int compared = 0;
            foreach (string[] set in sets)
            {
                (int code, _, string error) = Run("ssh-add", agentSocket, ["-H", At("hosts"), .. set.SelectMany(d => new[] { "-h", d }), k]);
                Assert.True(code == 0, error);
                var responder = new SshAgentResponder();
                responder.Add(new SshAgentResponderKey(key, "test-k") { EncodedConstraints = ConstraintsOf(k, set) });
                string mine = Serve(responder);
                foreach (var path in paths)
                {
                    string expected = Observe(agentSocket, path, blob, hostA, hostB, certified), actual = Observe(mine, path, blob, hostA, hostB, certified);
                    Assert.True(expected == actual, $"keys restricted to {string.Join(' ', set)}, path {Array.IndexOf(paths, path)}:\nssh-agent {expected}\nresponder {actual}");
                    compared++;
                }

                // A binding after an authentication binding is refused by both (ssh-agent's failure code differs between releases). The responder then also
                // withholds restricted keys, which ssh-agent does not.
                Assert.DoesNotMatch("^bind=6 bind=6 ", Observe(agentSocket, [(A, false), (B, false)], blob, hostA, hostB, certified));
                Assert.StartsWith("bind=6 bind=28 listed=0 ", Observe(mine, [(A, false), (B, false)], blob, hostA, hostB, certified), StringComparison.Ordinal);
                Run("ssh-add", agentSocket, "-D");
            }

            Assert.Equal(sets.Length * paths.Length, compared);
        }
        finally
        {
            agent.Kill();
            agent.WaitForExit();
        }
    }

    /// <summary>Binds a path on a new connection and records what the agent at the socket then does with the key.</summary>
    private static string Observe(string socket, ((HostKey Key, ReadOnlyMemory<byte> Blob) Host, bool Forwarding)[] path, ReadOnlyMemory<byte> key, HostKey a, HostKey b, SshCertificate certificate)
    {
        using RawAgent agent = RawAgent.Unix(socket);
        var seen = new System.Text.StringBuilder();
        byte[] session = [];
        for (int i = 0; i < path.Length; i++)
        {
            session = System.Security.Cryptography.SHA256.HashData([(byte)i]);
            ((HostKey host, ReadOnlyMemory<byte> presented), bool forwarding) = path[i];
            seen.Append("bind=").Append(agent.Request(RawAgent.Message(27, w =>
            {
                w.WriteString("session-bind@openssh.com");
                w.WriteString(presented.Span);
                w.WriteString(session);
                w.WriteString(host.Sign(session));
                w.WriteByte(forwarding ? (byte)1 : (byte)0);
            }))[0]).Append(' ');
        }

        seen.Append("listed=").Append(agent.List().Count).Append(" raw=").Append(agent.Sign(key, [1, 2, 3]));
        foreach (string user in new[] { "bob", "alice", "ob", "x*,bob" })
        {
            foreach (ReadOnlyMemory<byte>? host in new ReadOnlyMemory<byte>?[] { null, a.Blob, b.Blob, certificate.Blob })
            {
                seen.Append(' ').Append(agent.Sign(key, RawAgent.UserAuth(session, user, key, host: host)));
            }
        }

        seen.Append(" sid=").Append(agent.Sign(key, RawAgent.UserAuth([9], "bob", key)));
        return seen.ToString();
    }
}
