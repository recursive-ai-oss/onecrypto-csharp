using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pem;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>One fix to carry out: the verb, the file, the target and the keys and certificates the verb needs.</summary>
public sealed class FixRequest
{
    /// <summary>What to do.</summary>
    public required FixVerb Verb { get; init; }

    /// <summary>The file to fix. A scan location with archive members (<c>file!member</c>) is not a file and is skipped with a reason.</summary>
    public required string Path { get; init; }

    /// <summary>The algorithm to move to; null takes the default of the policy (<see cref="FixTarget.DefaultSignature"/>, <see cref="FixTarget.DefaultEncryption"/>; Ed25519 for SSH).</summary>
    public FixTarget? Target { get; init; }

    /// <summary>The reference time for the fix: the new certificates start here. Required: nothing here reads the clock.</summary>
    public required DateTimeOffset Now { get; init; }

    /// <summary>The policy; null is <see cref="CryptoPolicy.Standard"/>. It also picks the target when none is named: <see cref="CryptoPolicy.Cnsa2"/> asks for ML-DSA-87 and ML-KEM-1024.</summary>
    public CryptoPolicy? Policy { get; init; }

    /// <summary>Write the results. False (the default) is a dry run: everything is checked and computed, nothing is written to disk.</summary>
    public bool Apply { get; init; }

    /// <summary>Where the results go: a directory, or a file name for the principal artefact. Null puts them beside the input as <c>&lt;name&gt;.pq.&lt;ext&gt;</c>. Existing files are never overwritten.</summary>
    public string? Output { get; init; }

    /// <summary>The CA certificate that issues a replacement certificate (reissue; also re-sign when it has to issue the new signer's certificate).</summary>
    public string? CaCertificate { get; init; }

    /// <summary>The CA's private key file.</summary>
    public string? CaKey { get; init; }

    /// <summary>The new signer's certificate (re-sign).</summary>
    public string? SignerCertificate { get; init; }

    /// <summary>The new signer's private key (re-sign).</summary>
    public string? SignerKey { get; init; }

    /// <summary>
    /// The content of a detached signature (re-sign). A message that carries content is signed only when this is the same octets (CMS); OpenPGP cleartext and
    /// inline-signed messages and PDF files are refused when it is given.
    /// </summary>
    public string? DetachedContent { get; init; }

    /// <summary>
    /// Files with the certificates of the signers the caller vouches for (re-sign). The original is signed again only when every signature on it is good and was made with
    /// one of these keys, with the key of <see cref="SignerCertificate"/> (OpenPGP: of <see cref="SignerKey"/>), or, for CMS and PDF, with a certificate that a CA among
    /// these issued directly. To renew or replace your own key, name the old certificate here. <see cref="CaCertificate"/> does not count unless it is also named here.
    /// </summary>
    public IReadOnlyList<string> VerifyCertificates { get; init; } = [];

    /// <summary>The private key that opens the old message (re-encrypt).</summary>
    public string? DecryptionKey { get; init; }

    /// <summary>The certificate of the decryption key, when the message names its recipient by issuer and serial (re-encrypt).</summary>
    public string? DecryptionCertificate { get; init; }

    /// <summary>The new recipients' certificates (re-encrypt).</summary>
    public IReadOnlyList<string> Recipients { get; init; } = [];

    /// <summary>Replace instead of adding beside (re-sign).</summary>
    public bool Replace { get; init; }

    /// <summary>Re-sign an original that does not verify, or that somebody signed whom the caller does not vouch for (re-sign); needs <see cref="ForceReason"/>.</summary>
    public bool Force { get; init; }

    /// <summary>Why <see cref="Force"/> is used; copied into the report.</summary>
    public string? ForceReason { get; init; }

    /// <summary>Passphrase for a protected key or OpenSSH file, by file name; null or a null return means none.</summary>
    public Func<string, string?>? Password { get; init; }

    /// <summary>
    /// The passphrase for a new private key, in every format (PKCS #8, OpenSSH, OpenPGP). When null or empty, a key that replaces a protected key in the same file takes that
    /// key's passphrase (<see cref="Password"/>), and a fix that cannot is refused unless <see cref="AllowUnencryptedKey"/> is set. Where the file held no protected key, the new
    /// key is written in the clear and the report says so.
    /// </summary>
    public string? NewPassphrase { get; init; }

    /// <summary>
    /// Write a new private key in the clear although the old one was protected and there is no passphrase for it. False (the default) refuses with <see cref="FixFailure.MissingInput"/>.
    /// <see cref="IFixHandler.TryFix"/> called directly returns PKCS #8 keys in the clear: <see cref="Fix.Run"/> is what protects them.
    /// </summary>
    public bool AllowUnencryptedKey { get; init; }

    /// <summary>Gets a time-stamp token over a signature value (re-sign); null adds none. The command-line tool wires this to its time-stamping client.</summary>
    public Func<byte[], byte[]>? SignatureTimestamp { get; init; }
}

/// <summary>What came of one request.</summary>
public sealed class FixOutcome
{
    internal FixOutcome(FixRequest request, FixResult? result, string? refusal, FixFailure? failure, IReadOnlyList<string> written)
    {
        Request = request;
        Result = result;
        Refusal = refusal;
        Failure = failure;
        WrittenPaths = written;
    }

    /// <summary>The request.</summary>
    public FixRequest Request { get; }

    /// <summary>What the fix did; null when it was refused or the format is not one the fix handles.</summary>
    public FixResult? Result { get; }

    /// <summary>Why nothing was done; null when the fix ran.</summary>
    public string? Refusal { get; }

    /// <summary>The typed reason when a fix refused, if any.</summary>
    public FixFailure? Failure { get; }

    /// <summary>The files written, empty on a dry run.</summary>
    public IReadOnlyList<string> WrittenPaths { get; }

    /// <summary>True when the fix ran.</summary>
    public bool Ran => Result is not null;
}

/// <summary>A format family that can carry out fixes; the core one handles X.509, CMS and OpenSSH keys, and packages add theirs (OpenPGP, PDF).</summary>
public interface IFixHandler
{
    /// <summary>Carries out the request when the file is one this handler handles. Returns false, with no result, when it is not.</summary>
    /// <exception cref="FixException">The file is this handler's but the fix refuses.</exception>
    bool TryFix(FixRequest request, out FixResult? result);
}

/// <summary>
/// The happy path of <c>onecrypto fix</c>: runs a request, or a whole fix list from <c>onecrypto scan</c>, through the handlers and writes the results beside the originals.
/// There are no algorithm knobs: the verb, the finding and the policy decide the target.
/// </summary>
public static class Fix
{
    /// <summary>The handlers for the formats in the core package.</summary>
    public static IFixHandler CoreHandler { get; } = new CoreFixHandler();

    /// <summary>Runs one request through <paramref name="handlers"/> (the core handler is always tried last).</summary>
    public static FixOutcome Run(FixRequest request, params IFixHandler[] handlers)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Path.Contains('!', StringComparison.Ordinal))
        {
            return new FixOutcome(request, null, $"'{request.Path}' is inside a container (archive, mail store or signature): extract it first, fix the file, and put it back.", FixFailure.UnsupportedInput, []);
        }

        if (!File.Exists(request.Path))
        {
            return new FixOutcome(request, null, $"'{request.Path}' is not a file.", FixFailure.MissingInput, []);
        }

        try
        {
            foreach (IFixHandler h in handlers.Concat([CoreHandler]))
            {
                if (h.TryFix(request, out FixResult? result) && result is not null)
                {
                    FixKeyProtection.Apply(request, result);
                    return new FixOutcome(request, result, null, null, request.Apply ? [.. FixWriter.Write(request, result), .. result.StreamedPaths] : []);
                }
            }
        }
        catch (FixException e)
        {
            return new FixOutcome(request, null, e.Message, e.Failure, []);
        }
        catch (Exception e) when (e is IssuanceException or Policy.PolicyViolationException or ArgumentException or FormatException or CryptographicException or IOException or NotSupportedException or UnauthorizedAccessException or AlgorithmNotSupportedException)
        {
            // A typed library error is a refusal with its own words, not a crash.
            return new FixOutcome(request, null, $"{e.GetType().Name}: {e.Message}", FixFailure.UnsupportedInput, []);
        }

        return new FixOutcome(request, null, $"The {FixVerbs.Name(request.Verb)} fix does not handle this kind of file.", FixFailure.UnsupportedInput, []);
    }

    /// <summary>
    /// Applies the fix list of a scan: for each finding whose verb is a file fix, runs it with the shared keys of <paramref name="template"/> (its verb, path and target are replaced per finding).
    /// Findings the supplied keys cannot serve come back refused with the missing input named; nothing aborts the rest.
    /// </summary>
    /// <param name="findings">The scan's findings.</param>
    /// <param name="template">Keys, CA, recipients and the apply flag shared by all findings.</param>
    /// <param name="handlers">Extra handlers (OpenPGP, PDF).</param>
    public static IReadOnlyList<FixOutcome> ApplyList(IEnumerable<Finding> findings, FixRequest template, params IFixHandler[] handlers)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(template);
        var outcomes = new List<FixOutcome>();
        foreach (Finding f in findings)
        {
            FixRequest r = Retarget(template, f.Verb, f.Location.ToString(), FixTarget.TryParse(TargetOf(f.Command), out FixTarget? t) ? t : null);
            outcomes.Add(f.Verb == FixVerb.Reconfigure
                ? new FixOutcome(r, null, "TLS endpoints are fixed in the server's configuration (key-exchange groups); nothing here can change them.", FixFailure.UnsupportedInput, [])
                : Run(r, handlers));
        }

        return outcomes;
    }

    /// <summary>Copies <paramref name="t"/> for another verb, file and target.</summary>
    public static FixRequest Retarget(FixRequest t, FixVerb verb, string path, FixTarget? target) => new()
    {
        Verb = verb,
        Path = path,
        Target = target is { Kind: FixTargetKind.Same } ? t.Target : target ?? t.Target,
        Now = t.Now,
        Policy = t.Policy,
        Apply = t.Apply,
        Output = t.Output,
        CaCertificate = t.CaCertificate,
        CaKey = t.CaKey,
        SignerCertificate = t.SignerCertificate,
        SignerKey = t.SignerKey,
        DetachedContent = t.DetachedContent,
        DecryptionKey = t.DecryptionKey,
        DecryptionCertificate = t.DecryptionCertificate,
        Recipients = t.Recipients,
        VerifyCertificates = t.VerifyCertificates,
        Replace = t.Replace,
        Force = t.Force,
        ForceReason = t.ForceReason,
        Password = t.Password,
        NewPassphrase = t.NewPassphrase,
        AllowUnencryptedKey = t.AllowUnencryptedKey,
        SignatureTimestamp = t.SignatureTimestamp,
    };

    // The command a scan prints ends "--to <target>".
    private static string TargetOf(string command)
    {
        int i = command.LastIndexOf("--to ", StringComparison.Ordinal);
        return i < 0 ? string.Empty : command[(i + 5)..].Trim();
    }
}

/// <summary>The verb names the command line and the scan use.</summary>
public static class FixVerbs
{
    /// <summary>The command-line name of a verb.</summary>
    public static string Name(FixVerb v) => v switch
    {
        FixVerb.Reissue => "reissue",
        FixVerb.ReSign => "re-sign",
        FixVerb.ReEncrypt => "re-encrypt",
        FixVerb.Rotate => "rotate",
        _ => "reconfigure",
    };

    /// <summary>Reads a verb name (<c>reissue</c>, <c>re-sign</c>, <c>re-encrypt</c>, <c>rotate</c>, <c>reconfigure</c>).</summary>
    public static bool TryParse(string s, out FixVerb verb)
    {
        FixVerb? v = s switch
        {
            "reissue" => FixVerb.Reissue,
            "re-sign" or "resign" => FixVerb.ReSign,
            "re-encrypt" or "reencrypt" => FixVerb.ReEncrypt,
            "rotate" => FixVerb.Rotate,
            "reconfigure" => FixVerb.Reconfigure,
            _ => null,
        };
        verb = v ?? FixVerb.Reissue;
        return v is not null;
    }
}

/// <summary>Names and writes a fix's files: beside the input, never over anything.</summary>
internal static class FixWriter
{
    public static IReadOnlyList<string> Write(FixRequest r, FixResult result)
    {
        var written = new List<string>();
        foreach ((string role, byte[] bytes) in result.Files)
        {
            string path = PathFor(r, role, result.Style);
            if (File.Exists(path))
            {
                throw new FixException(FixFailure.MissingInput, $"'{path}' already exists and is not overwritten; remove it or choose another --out.");
            }

            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
            // A new file every time. A private key is owner-only from the moment it exists; on Windows it takes the directory's permissions.
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (role.EndsWith("private-key", StringComparison.Ordinal) && !OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var file = new FileStream(path, options))
            {
                file.Write(bytes);
            }

            written.Add(path);
        }

        return written;
    }

    /// <summary>The path for an artefact. A file name in <c>Output</c> names the principal artefact (certificate, message, private key of an SSH rotation); a directory moves them all.</summary>
    public static string PathFor(FixRequest r, string role, NameStyle style)
    {
        string dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(r.Path)) ?? ".";
        string file = System.IO.Path.GetFileName(r.Path);
        string ext = System.IO.Path.GetExtension(file);
        string stem = ext.Length > 0 ? file[..^ext.Length] : file;
        if (stem.EndsWith(".csr", StringComparison.Ordinal))
        {
            stem = stem[..^4];
        }

        bool principal = role is "certificate" or "message" || (style == NameStyle.Ssh && role == "private-key") || (role == "private-key" && style == NameStyle.Key);
        if (r.Output is { Length: > 0 } o)
        {
            if (Directory.Exists(o) || o.EndsWith('/') || o.EndsWith('\\'))
            {
                dir = o;
            }
            else if (principal)
            {
                return o;
            }
            else
            {
                dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(o)) ?? dir;
                string oe = System.IO.Path.GetExtension(o);
                stem = System.IO.Path.GetFileName(oe.Length > 0 ? o[..^oe.Length] : o);
                if (stem.EndsWith(".pq", StringComparison.Ordinal))
                {
                    stem = stem[..^3];
                }

                ext = oe;
            }
        }

        if (ext.Length == 0)
        {
            ext = ".pem";
        }

        string name = style == NameStyle.Ssh
            ? role == "public-key" ? file + ".pq.pub" : file + ".pq"
            : role switch
            {
                "private-key" when style == NameStyle.Key => $"{stem}.pq{ext}",
                "public-key" when style == NameStyle.Key => $"{stem}.pq.pub{ext}",
                "revocation" => $"{stem}.pq.revocation{ext}",
                "private-key" => $"{stem}.pq.key{ext}",
                "request" => $"{stem}.pq.csr{ext}",
                "signer-private-key" => $"{stem}.pq.signer.key.pem",
                "signer-certificate" => $"{stem}.pq.signer.pem",
                _ => $"{stem}.pq{ext}",
            };
        return System.IO.Path.Combine(dir, name);
    }
}

/// <summary>How the artefacts of a result are named beside the input.</summary>
internal enum NameStyle
{
    /// <summary><c>name.pq.ext</c>, with <c>.key</c> and <c>.csr</c> infixes for the extras.</summary>
    Default,
    /// <summary>The input is itself a key file: its replacement is <c>name.pq.ext</c>.</summary>
    Key,
    /// <summary>OpenSSH files have no extension: <c>name.pq</c> and <c>name.pq.pub</c>.</summary>
    Ssh,
}
