using System.Buffers.Binary;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Online;

/// <summary>How a server answered an offer of one TLS 1.3 key-exchange group.</summary>
public enum TlsGroupSupport
{
    /// <summary>The server selected the group (a HelloRetryRequest or ServerHello named it).</summary>
    Supported,
    /// <summary>The server refused the group (an alert) or chose another one.</summary>
    NotSupported,
    /// <summary>No usable answer: a timeout, a closed connection, a server that does not speak TLS 1.3.</summary>
    Unknown,
}

/// <summary>The outcome of offering a single named group to a server.</summary>
/// <param name="Group">The group's name in the IANA TLS Supported Groups registry.</param>
/// <param name="CodePoint">The two-octet code point.</param>
/// <param name="Support">What the server did.</param>
/// <param name="Detail">One sentence on what came back: the group selected, the alert, or the failure.</param>
public sealed record TlsGroupProbe(string Group, ushort CodePoint, TlsGroupSupport Support, string Detail);

/// <summary>What the probe learned about one TLS endpoint.</summary>
public sealed class TlsProbeResult
{
    internal TlsProbeResult(string host, int port)
    {
        Host = host;
        Port = port;
    }

    /// <summary>The host as given.</summary>
    public string Host { get; }

    /// <summary>The port.</summary>
    public int Port { get; }

    /// <summary>The protocol the platform's TLS stack negotiated (<c>Tls13</c>, <c>Tls12</c>), or null when the handshake failed.</summary>
    public string? Protocol { get; internal set; }

    /// <summary>The cipher suite it negotiated, or null.</summary>
    public string? CipherSuite { get; internal set; }

    /// <summary>The certificates the server presented, leaf first, as DER. The platform's chain builder supplies the intermediates it found; trust is not judged here.</summary>
    public IReadOnlyList<byte[]> Certificates { get; internal set; } = [];

    /// <summary>The key-exchange group the server picked when offered X25519MLKEM768, X25519 and secp256r1 in that order with a key share for X25519 only; null when no answer.</summary>
    public string? PreferredGroup { get; internal set; }

    /// <summary>Each post-quantum group offered alone, and what the server did.</summary>
    public IReadOnlyList<TlsGroupProbe> Groups { get; internal set; } = [];

    /// <summary>True when the server negotiates at least one hybrid post-quantum group (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024).</summary>
    public bool NegotiatesHybridPq => Groups.Any(g => g.Support == TlsGroupSupport.Supported && g.CodePoint is TlsEndpointProbe.X25519MlKem768 or TlsEndpointProbe.SecP256r1MlKem768 or TlsEndpointProbe.SecP384r1MlKem1024);

    /// <summary>The first failure that stopped the handshake or a probe, or null.</summary>
    public string? Error { get; internal set; }
}

/// <summary>
/// Probes a TLS endpoint for the protocol, cipher suite, certificate chain and post-quantum key-exchange support it offers. It is a probe, not a TLS client:
/// the handshake of the platform's <see cref="SslStream"/> gives the protocol, cipher suite and certificates, and four to six hand-built TLS 1.3 ClientHello
/// messages (RFC 8446 §4.1) ask which hybrid groups the server accepts. Each hello is sent once; the probe reads the server's first flight and closes the connection, so
/// no key is ever derived and no application data is exchanged.
/// </summary>
/// <remarks>
/// <para>How a group is tested: the client offers only that group in <c>supported_groups</c> and sends an empty <c>client_shares</c>. RFC 8446 §4.2.8 lets a client ask the
/// server to choose; a server that supports the group answers with a HelloRetryRequest naming it (§4.1.4), a server that does not answers with a <c>handshake_failure</c> alert
/// (§6.2). No ML-KEM key is needed, so the probe works without any post-quantum code.</para>
/// <para>Code points are from the IANA TLS Supported Groups registry (RFC 10024 for the hybrids). The probe contacts only the host and port it is given; there are no redirects.</para>
/// </remarks>
public static class TlsEndpointProbe
{
    /// <summary>secp256r1 (RFC 8422).</summary>
    public const ushort Secp256r1 = 0x0017;

    /// <summary>x25519 (RFC 8422, RFC 7748).</summary>
    public const ushort X25519 = 0x001D;

    /// <summary>MLKEM768, ML-KEM-768 alone (IANA registry; draft-ietf-tls-mlkem).</summary>
    public const ushort MlKem768 = 0x0201;

    /// <summary>MLKEM1024, ML-KEM-1024 alone.</summary>
    public const ushort MlKem1024 = 0x0202;

    /// <summary>SecP256r1MLKEM768 (hybrid).</summary>
    public const ushort SecP256r1MlKem768 = 0x11EB;

    /// <summary>X25519MLKEM768 (hybrid).</summary>
    public const ushort X25519MlKem768 = 0x11EC;

    /// <summary>SecP384r1MLKEM1024 (hybrid).</summary>
    public const ushort SecP384r1MlKem1024 = 0x11ED;

    private static readonly (string Name, ushort Code)[] s_groups =
    [
        ("X25519MLKEM768", X25519MlKem768),
        ("SecP256r1MLKEM768", SecP256r1MlKem768),
        ("SecP384r1MLKEM1024", SecP384r1MlKem1024),
        ("MLKEM768", MlKem768),
        ("MLKEM1024", MlKem1024),
    ];

    // RFC 8446 §4.1.3: a ServerHello whose random is this value is a HelloRetryRequest.
    private static readonly byte[] s_helloRetryRequestRandom =
    [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];

    /// <summary>The name of a group code point, for messages.</summary>
    public static string GroupName(ushort code) => code switch
    {
        Secp256r1 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        X25519 => "x25519",
        0x001E => "x448",
        MlKem768 => "MLKEM768",
        MlKem1024 => "MLKEM1024",
        0x0200 => "MLKEM512",
        SecP256r1MlKem768 => "SecP256r1MLKEM768",
        X25519MlKem768 => "X25519MLKEM768",
        SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        _ => "0x" + code.ToString("X4", System.Globalization.CultureInfo.InvariantCulture),
    };

    /// <summary>Probes <paramref name="host"/>:<paramref name="port"/>.</summary>
    /// <param name="host">A DNS name or an address. It is used as given, for the connection and as the server name indication; nothing else is contacted.</param>
    /// <param name="port">The TCP port (default 443).</param>
    /// <param name="timeout">The limit for each connection (default 10 seconds).</param>
    /// <param name="requireTrustedCertificate">When true the handshake fails (and the protocol and cipher stay empty) unless the platform trusts the certificate; default false, so that self-signed, expired and private-CA servers can be inventoried.</param>
    /// <param name="cancellationToken">Cancels the probe.</param>
    /// <returns>The result. Network failures are reported in <see cref="TlsProbeResult.Error"/> and in each group's detail, never thrown.</returns>
    public static async Task<TlsProbeResult> ProbeAsync(string host, int port = 443, TimeSpan? timeout = null, bool requireTrustedCertificate = false, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        TimeSpan limit = timeout ?? TimeSpan.FromSeconds(10);
        var result = new TlsProbeResult(host, port);
        await Handshake(result, host, port, limit, requireTrustedCertificate, cancellationToken).ConfigureAwait(false);

        // Which group does the server prefer? Offer a hybrid first, but only a key share for X25519, so a server that prefers the hybrid has to ask for a retry.
        (string? selected, string detail) = await Hello(host, port, [X25519MlKem768, X25519, Secp256r1], X25519, limit, cancellationToken).ConfigureAwait(false);
        result.PreferredGroup = selected;
        if (selected is null)
        {
            result.Error ??= "preference probe: " + detail;
        }

        var groups = new List<TlsGroupProbe>();
        foreach ((string name, ushort code) in s_groups)
        {
            (string? chosen, string d) = await Hello(host, port, [code], null, limit, cancellationToken).ConfigureAwait(false);
            TlsGroupSupport support = chosen is null
                ? d.StartsWith("alert", StringComparison.Ordinal) || d.StartsWith("server chose", StringComparison.Ordinal) ? TlsGroupSupport.NotSupported : TlsGroupSupport.Unknown
                : chosen == GroupName(code) ? TlsGroupSupport.Supported : TlsGroupSupport.NotSupported;
            groups.Add(new TlsGroupProbe(name, code, support, chosen is null ? d : "server selected " + chosen));
        }

        result.Groups = groups;
        return result;
    }

    private static async Task Handshake(TlsProbeResult result, string host, int port, TimeSpan limit, bool requireTrustedCertificate, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(limit);
        var chain = new List<byte[]>();
        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false, (_, cert, chn, errors) =>
            {
                // The probe records what the server presents. By default it does not judge trust (an inventory must see self-signed and expired servers too)
                // and sends nothing after the handshake; with requireTrustedCertificate the platform's verdict decides.
                if (chn is not null)
                {
                    foreach (X509ChainElement e in chn.ChainElements)
                    {
                        chain.Add(e.Certificate.RawData);
                    }
                }
                else if (cert is not null)
                {
                    chain.Add(cert.GetRawCertData());
                }

                return !requireTrustedCertificate || errors == SslPolicyErrors.None;
            });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cts.Token).ConfigureAwait(false);
            result.Protocol = ssl.SslProtocol.ToString();
            result.CipherSuite = ssl.NegotiatedCipherSuite.ToString();
            result.Certificates = chain;
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException or OperationCanceledException or InvalidOperationException or UnauthorizedAccessException)
        {
            result.Error = "handshake: " + (e is OperationCanceledException ? "timed out or cancelled" : e.InnerException is { } inner ? e.Message + " (" + inner.Message + ")" : e.Message);
            result.Certificates = chain;
        }
    }

    // One ClientHello, one read. Returns the selected group name or null with the reason.
    private static async Task<(string? Group, string Detail)> Hello(string host, int port, ushort[] groups, ushort? keyShareFor, TimeSpan limit, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(limit);
        try
        {
            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            byte[] hello = ClientHello(host, groups, keyShareFor);
            await stream.WriteAsync(hello, cts.Token).ConfigureAwait(false);
            byte[] buffer = new byte[16 * 1024 + 5];
            int have = 0;
            // Read until one whole record is in: a ServerHello, HelloRetryRequest or alert fits in the first record.
            while (have < 5 || have < 5 + BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(3, 2)))
            {
                int n = await stream.ReadAsync(buffer.AsMemory(have), cts.Token).ConfigureAwait(false);
                if (n == 0)
                {
                    return (null, have == 0 ? "the server closed the connection without answering" : "the server closed the connection mid-record");
                }

                have += n;
                if (have >= buffer.Length)
                {
                    break;
                }
            }

            return Parse(buffer.AsSpan(0, have));
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or InvalidOperationException)
        {
            return (null, e is OperationCanceledException ? "timed out" : e.Message);
        }
    }

    /// <summary>Builds a TLS 1.3 ClientHello (RFC 8446 §4.1.2) offering <paramref name="groups"/>, with a key share for <paramref name="keyShareFor"/> only when it is an X25519 share (any 32 octets are a valid X25519 public value) and an empty share list otherwise.</summary>
    internal static byte[] ClientHello(string host, ushort[] groups, ushort? keyShareFor)
    {
        var body = new List<byte>();
        void U16(List<byte> l, int v) { l.Add((byte)(v >> 8)); l.Add((byte)v); }

        body.AddRange([3, 3]);
        body.AddRange(RandomNumberGenerator.GetBytes(32));
        body.Add(32);
        body.AddRange(RandomNumberGenerator.GetBytes(32));
        // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (RFC 8446 Appendix B.4)
        U16(body, 6);
        body.AddRange([0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
        body.AddRange([1, 0]);

        var ext = new List<byte>();
        void Ext(int type, List<byte> data) { U16(ext, type); U16(ext, data.Count); ext.AddRange(data); }

        if (!System.Net.IPAddress.TryParse(host, out _))
        {
            var sni = new List<byte>();
            byte[] name = System.Text.Encoding.ASCII.GetBytes(host);
            U16(sni, name.Length + 3);
            sni.Add(0);
            U16(sni, name.Length);
            sni.AddRange(name);
            Ext(0, sni);
        }

        var sg = new List<byte>();
        U16(sg, groups.Length * 2);
        foreach (ushort g in groups)
        {
            U16(sg, g);
        }

        Ext(10, sg);
        // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, ed25519, rsa_pkcs1_sha256 (RFC 8446 §4.2.3)
        var sa = new List<byte>();
        U16(sa, 8);
        sa.AddRange([0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x04, 0x01]);
        Ext(13, sa);
        Ext(43, [2, 3, 4]);
        var ks = new List<byte>();
        if (keyShareFor == X25519)
        {
            U16(ks, 2 + 2 + 32);
            U16(ks, X25519);
            U16(ks, 32);
            ks.AddRange(RandomNumberGenerator.GetBytes(32));
        }
        else
        {
            U16(ks, 0);
        }

        Ext(51, ks);

        U16(body, ext.Count);
        body.AddRange(ext);

        var hs = new List<byte> { 1, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count };
        hs.AddRange(body);
        var record = new List<byte> { 0x16, 3, 1 };
        U16(record, hs.Count);
        record.AddRange(hs);
        return [.. record];
    }

    /// <summary>Reads the server's first record: a ServerHello (RFC 8446 §4.1.3), a HelloRetryRequest (§4.1.4) or an alert (§6).</summary>
    internal static (string? Group, string Detail) Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length < 5)
        {
            return (null, "no TLS record came back");
        }

        if (record[0] == 0x15)
        {
            // alert: level, description (RFC 8446 §6)
            return (null, record.Length >= 7 ? $"alert {record[6]} (level {record[5]})" : "alert");
        }

        if (record[0] != 0x16 || record.Length < 9 || record[5] != 2)
        {
            return (null, "the reply is not a TLS ServerHello (the port may not speak TLS)");
        }

        ReadOnlySpan<byte> hs = record[9..];
        // legacy_version(2) random(32) session_id<0..32> cipher_suite(2) compression(1) extensions<..>
        if (hs.Length < 2 + 32 + 1)
        {
            return (null, "a truncated ServerHello");
        }

        bool retry = hs.Slice(2, 32).SequenceEqual(s_helloRetryRequestRandom);
        int p = 2 + 32;
        int sid = hs[p++];
        p += sid + 2 + 1;
        if (p + 2 > hs.Length)
        {
            return (null, "a ServerHello without extensions: TLS 1.2 or earlier");
        }

        int extLen = BinaryPrimitives.ReadUInt16BigEndian(hs.Slice(p, 2));
        p += 2;
        ReadOnlySpan<byte> exts = hs.Slice(p, Math.Min(extLen, hs.Length - p));
        bool tls13 = false;
        ushort? group = null;
        while (exts.Length >= 4)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(exts);
            int len = BinaryPrimitives.ReadUInt16BigEndian(exts[2..]);
            if (4 + len > exts.Length)
            {
                break;
            }

            ReadOnlySpan<byte> data = exts.Slice(4, len);
            if (type == 43 && len == 2)
            {
                tls13 = BinaryPrimitives.ReadUInt16BigEndian(data) == 0x0304;
            }
            else if (type == 51 && len >= 2)
            {
                // ServerHello: KeyShareEntry (group, key_exchange<..>); HelloRetryRequest: selected_group only (RFC 8446 §4.2.8).
                group = BinaryPrimitives.ReadUInt16BigEndian(data);
            }

            exts = exts[(4 + len)..];
        }

        if (!tls13)
        {
            return (null, "server chose TLS 1.2 or earlier");
        }

        return group is ushort g ? (GroupName(g), retry ? "HelloRetryRequest" : "ServerHello") : (null, "a TLS 1.3 reply without a key share");
    }

    /// <summary>
    /// Turns a probe result into an inventory asset (an <see cref="AssetKind.Endpoint"/>) plus one certificate asset per presented certificate, through <paramref name="context"/>.
    /// The endpoint lists its key-exchange as a hybrid, a classical-only group, or a post-quantum group; a server with no hybrid group is a harvest-now-decrypt-later finding.
    /// </summary>
    public static void AddTo(ScanContext context, TlsProbeResult r)
    {
        var where = ScanLocation.ForFile($"tls:{r.Host}:{r.Port}");
        var asset = new CryptoAsset(string.Empty, AssetKind.Endpoint, "tls-endpoint", $"{r.Host}:{r.Port}", where) { Context = UseContext.Web };
        string? negotiated = r.PreferredGroup;
        if (r.NegotiatesHybridPq)
        {
            foreach (TlsGroupProbe g in r.Groups.Where(g => g.Support == TlsGroupSupport.Supported))
            {
                asset.Algorithms.Add(context.Algorithm(g.Group, AlgorithmRole.KeyEstablishment, "tls-group:" + g.CodePoint));
            }
        }
        else
        {
            // No post-quantum group accepted: the key exchange is classical (ECDHE), whatever the preferred group's name says.
            asset.Algorithms.Add(context.Algorithm(negotiated is "x25519" ? "X25519" : "ECDH", AlgorithmRole.KeyEstablishment, null, null, negotiated is "secp256r1" ? "P-256" : null) with
            {
                Note = r.Protocol is null ? "The server could not be probed; the key exchange is assumed classical." : "No post-quantum group was accepted.",
            });
        }

        asset.With("protocol", r.Protocol).With("cipherSuite", r.CipherSuite).With("preferredGroup", negotiated).With("error", r.Error);
        foreach (TlsGroupProbe g in r.Groups)
        {
            asset.With("group:" + g.Group, g.Support + " (" + g.Detail + ")");
        }

        if (r.CipherSuite is not null)
        {
            foreach (string part in new[] { "Aes128", "Aes256", "Chacha20" })
            {
                if (r.CipherSuite.Contains(part, StringComparison.OrdinalIgnoreCase))
                {
                    asset.Algorithms.Add(context.Algorithm(part switch { "Aes128" => "AES-128-GCM", "Aes256" => "AES-256-GCM", _ => "ChaCha20-Poly1305" }, AlgorithmRole.SymmetricEncryption));
                }
            }
        }

        context.Add(asset);
        int i = 0;
        foreach (byte[] der in r.Certificates)
        {
            if (Certificate.TryParse(der, out Certificate? cert) && cert is not null)
            {
                CryptoAsset ca = AssetBuilder.Certificate(context, cert, where.Child("certificate[" + i + "]"), "x509-certificate", UseContext.Web);
                asset.DependsOn.Add(context.Add(ca));
            }

            i++;
        }

        if (r.Protocol is null && r.Error is not null)
        {
            context.Issue(where, ScanIssueKind.Unreadable, r.Error);
        }
    }
}
