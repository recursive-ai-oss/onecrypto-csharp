using System.Text;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Keys.Agents;

/// <summary>
/// What <c>session-bind@openssh.com</c> (OpenSSH PROTOCOL.agent §1) records about an agent connection: the SSH session it serves, proven by the server's host key signature over the
/// session identifier. An application that forwards a responder over its own SSH session passes that session's binding to
/// <see cref="SshAgentResponder.ServeAsync(Stream, IReadOnlyList{SshAgentSessionBinding}, CancellationToken)"/>, so that the far side cannot leave it out.
/// </summary>
public sealed class SshAgentSessionBinding
{
    private const int MaxSessionIdBytes = 128;

    /// <summary>Creates a binding. The signature is verified when the binding is applied to a connection.</summary>
    /// <param name="hostKey">The server's host key blob or host certificate.</param>
    /// <param name="sessionId">The session identifier: the first key exchange hash (RFC 4253 §7.2), at most 128 octets.</param>
    /// <param name="signature">The server's SSH signature over the session identifier, from that key exchange.</param>
    /// <param name="isForwarding">True when the connection forwards the agent to the server; false when it serves authentication to it.</param>
    /// <exception cref="SshParseException">The host key is not a public key or certificate this library reads.</exception>
    /// <exception cref="ArgumentException">The session identifier is empty or too long.</exception>
    public SshAgentSessionBinding(ReadOnlyMemory<byte> hostKey, ReadOnlyMemory<byte> sessionId, ReadOnlyMemory<byte> signature, bool isForwarding)
    {
        if (sessionId.Length is 0 or > MaxSessionIdBytes)
        {
            throw new ArgumentException("A session identifier has 1 to 128 octets.", nameof(sessionId));
        }

        HostKey = hostKey.ToArray();
        SessionId = sessionId.ToArray();
        Signature = signature.ToArray();
        IsForwarding = isForwarding;
        if (SshPublicKey.TryParse(HostKey.Span, out SshPublicKey? key))
        {
            HostPublicKey = key!;
        }
        else
        {
            HostCertificate = SshCertificate.Parse(HostKey.Span);
            HostPublicKey = HostCertificate.PublicKey;
        }
    }

    /// <summary>The host key blob or certificate as sent.</summary>
    public ReadOnlyMemory<byte> HostKey { get; }

    /// <summary>The host's public key.</summary>
    public SshPublicKey HostPublicKey { get; }

    /// <summary>The host certificate, when one was presented. Whether to trust it is decided by the destination constraints.</summary>
    public SshCertificate? HostCertificate { get; }

    /// <summary>The session identifier.</summary>
    public ReadOnlyMemory<byte> SessionId { get; }

    /// <summary>The host key's signature over the session identifier.</summary>
    public ReadOnlyMemory<byte> Signature { get; }

    /// <summary>True for agent forwarding, false for authentication.</summary>
    public bool IsForwarding { get; }
}

/// <summary>Where a signature will authenticate, proven by the connection's authentication binding: the data names that session's identifier.</summary>
/// <param name="User">The user name in the authentication request. It is the peer's text: escape control characters before showing it.</param>
/// <param name="Session">The bound session, with the server's host key.</param>
/// <param name="IsHostBound">True when the signed data itself names the host key (<c>publickey-hostbound-v00@openssh.com</c>).</param>
public sealed record SshAgentDestination(string User, SshAgentSessionBinding Session, bool IsHostBound);

/// <summary>A signature a peer asked for, put to <see cref="SshAgentResponderOptions.AuthorizeSignature"/>.</summary>
public sealed class SshAgentSignRequest
{
    internal SshAgentSignRequest(SshAgentResponderKey key, ReadOnlyMemory<byte> data, string signatureAlgorithm, IReadOnlyList<SshAgentSessionBinding> bindings, bool bindingFailed, SshAgentDestination? destination)
    {
        Key = key;
        Data = data;
        SignatureAlgorithm = signatureAlgorithm;
        Bindings = bindings;
        BindingFailed = bindingFailed;
        Destination = destination;
    }

    /// <summary>The key asked for.</summary>
    public SshAgentResponderKey Key { get; }

    /// <summary>What would be signed. It comes from the peer.</summary>
    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>The SSH signature algorithm that would be used.</summary>
    public string SignatureAlgorithm { get; }

    /// <summary>
    /// The connection's bound sessions, in forwarding order. Empty when nothing was bound, which says nothing about where the peer is: a peer that never binds looks like a local one.
    /// </summary>
    public IReadOnlyList<SshAgentSessionBinding> Bindings { get; }

    /// <summary>A <c>session-bind</c> request on this connection was refused, so <see cref="Bindings"/> may not tell the whole path.</summary>
    public bool BindingFailed { get; }

    /// <summary>The destination, when the data is an authentication request for the connection's authentication session; otherwise null.</summary>
    public SshAgentDestination? Destination { get; }
}

/// <summary>The data a client signs to authenticate with a public key (RFC 4252 §7; OpenSSH PROTOCOL §3.1 for the host-bound form).</summary>
internal sealed record UserAuthData(byte[] SessionId, string User, string Algorithm, byte[] KeyBlob, byte[]? HostKey)
{
    public static UserAuthData? TryParse(ReadOnlySpan<byte> data)
    {
        try
        {
            var r = new SshReader(data, "SSH authentication data");
            byte[] sessionId = r.ReadString().ToArray();
            if (r.ReadByte() != 50)
            {
                return null;
            }

            string user = Encoding.UTF8.GetString(r.ReadString());
            string service = r.ReadAscii();
            string method = r.ReadAscii();
            bool hostBound = method == "publickey-hostbound-v00@openssh.com";
            if (service != "ssh-connection" || (!hostBound && method != "publickey") || r.ReadByte() != 1)
            {
                return null;
            }

            string algorithm = r.ReadAscii();
            byte[] keyBlob = r.ReadString().ToArray();
            byte[]? hostKey = hostBound ? r.ReadString().ToArray() : null;
            r.ThrowIfNotEmpty();
            return new UserAuthData(sessionId, user, algorithm, keyBlob, hostKey);
        }
        catch (SshParseException)
        {
            return null;
        }
    }
}

/// <summary>The rules for destination-constrained keys (OpenSSH PROTOCOL.agent §2; behaviour observed against OpenSSH 10.6 ssh-agent).</summary>
internal static class DestinationRules
{
    /// <summary>
    /// Whether every hop of the bound path is permitted. <paramref name="user"/> applies to the last hop, when it is being authenticated to.
    /// </summary>
    public static bool PathPermitted(IReadOnlyList<SshAgentDestinationConstraint> constraints, IReadOnlyList<SshAgentSessionBinding> path, string? user, DateTimeOffset now)
    {
        for (int i = 0; i < path.Count; i++)
        {
            SshAgentSessionBinding? from = i == 0 ? null : path[i - 1];
            SshAgentSessionBinding to = path[i];
            string? testUser = i == path.Count - 1 ? user : null;
            if (!constraints.Any(c => From(c, from, now)
                && Host(c.ToHostKeys, c.ToHostName, to, now)
                && (testUser is null || c.ToUserName.Length == 0 || Matches(c.ToUserName, testUser))))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Whether a restricted key is shown on a connection with this path.</summary>
    public static bool Listed(IReadOnlyList<SshAgentDestinationConstraint> constraints, IReadOnlyList<SshAgentSessionBinding> path, DateTimeOffset now) =>
        path.Count == 0
        || (PathPermitted(constraints, path, null, now)
            // On a forwarded connection the key must also be able to go on from the host it is forwarded to.
            && (!path[^1].IsForwarding || constraints.Any(c => c.FromHostKeys.Count > 0 && From(c, path[^1], now))));

    private static bool From(SshAgentDestinationConstraint c, SshAgentSessionBinding? from, DateTimeOffset now) =>
        from is null ? c.FromHostKeys.Count == 0 : c.FromHostKeys.Count > 0 && Host(c.FromHostKeys, c.FromHostName, from, now);

    private static bool Host(IReadOnlyList<SshAgentHostKey> keys, string hostName, SshAgentSessionBinding binding, DateTimeOffset now)
    {
        SshCertificate? certificate = binding.HostCertificate;
        foreach (SshAgentHostKey key in keys)
        {
            if (!key.IsCertificateAuthority)
            {
                if (certificate is null && key.KeyBlob.Span.SequenceEqual(binding.HostKey.Span))
                {
                    return true;
                }
            }
            else if (certificate is not null
                && certificate.CertificateType == SshCertificateType.Host
                && key.KeyBlob.Span.SequenceEqual(certificate.SignatureKey.Blob.Span)
                && certificate.IsValidAt(now)
                && certificate.CriticalOptions.Count == 0
                && certificate.Principals.Any(p => Matches(p, hostName))
                && certificate.VerifySignature() == SshSignatureStatus.Valid)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary><c>*</c> matches any run of characters and <c>?</c> any one; there are no lists or negation.</summary>
    internal static bool Matches(string pattern, string text)
    {
        int p = 0, t = 0, star = -1, resume = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                resume = t;
            }
            else if (p < pattern.Length && (pattern[p] == '?' || pattern[p] == text[t]))
            {
                p++;
                t++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                t = ++resume;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }
}
