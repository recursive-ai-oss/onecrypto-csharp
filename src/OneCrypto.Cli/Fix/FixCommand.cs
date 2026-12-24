using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Online.Enrollment;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Cli.Fixes;

/// <summary><c>onecrypto fix</c>: one command per scan finding.</summary>
internal static class FixCommand
{
    public const string Help = """
        Usage: onecrypto fix <verb> <file> [--to TARGET] [options]
               onecrypto fix --from scan.json [options]

        Moves one asset, or every finding of a scan, to post-quantum
        cryptography. Without --apply nothing is written: the command
        checks everything and says what it would do. Results go beside
        the input as <name>.pq.<ext>; nothing is ever overwritten.

        Verbs:
          reissue     a certificate, request or key: new key, same
                      subject, SANs, usages, policies and validity length
                      (issued by --ca, or a PKCS #10 request to submit)
          re-sign     CMS/S-MIME SignedData: verify, then add a signer
                      with the new key (--replace drops the old one)
          re-encrypt  CMS EnvelopedData/AuthEnvelopedData: decrypt with
                      --key, encrypt again to every --recipient
          rotate      OpenSSH key to Ed25519 (no post-quantum SSH key
                      type exists)

        Targets (--to): ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa-65-ed25519, ml-kem-512,
          ml-kem-768, ml-kem-1024, x25519-ml-kem-768, x448-ml-kem-1024,
          ed25519. Without --to the policy chooses.

        Options:
          --from FILE        apply the findings of 'onecrypto scan --json'
          --apply            write the results (default: dry run)
          --out PATH         a directory, or the principal output file
          --policy NAME      standard (default) or cnsa2: picks the target
          --at TIME          the time new certificates start (ISO 8601;
                             default: now)
          --ca FILE          CA certificate that issues replacements
          --ca-key FILE      the CA's private key
          --signer-cert FILE new signer certificate (re-sign)
          --signer-key FILE  new signer private key (re-sign)
          --content FILE     the content of a detached signature
          --key FILE         private key that opens the old message
          --key-cert FILE    certificate of that key, if the message
                             names its recipient by issuer and serial
          --recipient FILE   new recipient certificate (repeat)
          --verify-cert FILE re-sign: certificate of a signer you vouch
                             for, or of the CA that issued it (repeat;
                             OpenPGP: the signer's certificate). Needed
                             unless --signer-cert (OpenPGP: --signer-key)
                             holds the key that made the old signature
          --replace          re-sign: remove the old signature
          --force REASON     re-sign although the original does not
                             verify, or somebody you do not vouch for
                             signed it; REASON is recorded in the report
          --tsa URL          time-stamp the new signature (RFC 3161)
          --acme URL         reissue a certificate from an ACME CA (its
                             directory URL) instead of a CA you hold: the
                             same DNS names and addresses, answered over
                             http-01. The key follows --policy; a CA that
                             refuses a post-quantum key gets ECDSA P-256
                             and the report says so
          --acme-webroot DIR the document root that serves
                             /.well-known/acme-challenge/ (needed with
                             --apply)
          --acme-email ADDR  contact address for the CA
          --agree-tos        you have read the CA's terms of service
                             (--tsa and --acme are the network access)
          --password-file F  first line opens protected keys
          --new-passphrase-file F  first line protects a new private key
                             (default: the old key's passphrase, when the
                             old key was protected)
          --unencrypted-key  write a new private key in the clear although
                             the old one was protected
          --help             this text

        Exit status: 0 done, 1 something was refused, 2 bad usage.
        """;

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        string? verbText = null, file = null, from = null, to = null, outp = null, policy = null, at = null;
        string? ca = null, caKey = null, signerCert = null, signerKey = null, content = null, key = null, keyCert = null;
        string? force = null, tsa = null, passwordFile = null, newPassFile = null, acme = null, acmeRoot = null, acmeEmail = null;
        var recipients = new List<string>();
        var verifyCerts = new List<string>();
        bool apply = false, replace = false, agreeTos = false, clearKey = false;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            bool noValue = false;
            string? Next()
            {
                // Another option in the value's place is a missing value too.
                noValue = i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal);
                return noValue ? null : args[++i];
            }

            switch (a)
            {
                case "--help" or "-h":
                    stdout.WriteLine(Help);
                    return 0;
                case "--from": from = Next(); break;
                case "--to": to = Next(); break;
                case "--out": outp = Next(); break;
                case "--policy": policy = Next(); break;
                case "--at": at = Next(); break;
                case "--ca": ca = Next(); break;
                case "--ca-key": caKey = Next(); break;
                case "--signer-cert": signerCert = Next(); break;
                case "--signer-key": signerKey = Next(); break;
                case "--content": content = Next(); break;
                case "--key": key = Next(); break;
                case "--key-cert": keyCert = Next(); break;
                case "--force": force = Next(); break;
                case "--tsa": tsa = Next(); break;
                case "--acme": acme = Next(); break;
                case "--acme-webroot": acmeRoot = Next(); break;
                case "--acme-email": acmeEmail = Next(); break;
                case "--agree-tos": agreeTos = true; break;
                case "--password-file": passwordFile = Next(); break;
                case "--new-passphrase-file": newPassFile = Next(); break;
                case "--verify-cert":
                    if (Next() is { } vc)
                    {
                        verifyCerts.Add(vc);
                    }

                    break;
                case "--recipient":
                    if (Next() is { } rcp)
                    {
                        recipients.Add(rcp);
                    }

                    break;
                case "--apply": apply = true; break;
                case "--replace": replace = true; break;
                case "--unencrypted-key": clearKey = true; break;
                default:
                    if (a.StartsWith('-'))
                    {
                        return Usage(stderr, $"unknown option '{a}'");
                    }

                    if (verbText is null && from is null)
                    {
                        verbText = a;
                    }
                    else if (file is null)
                    {
                        file = a;
                    }
                    else
                    {
                        return Usage(stderr, $"unexpected argument '{a}'");
                    }

                    break;
            }

            if (noValue)
            {
                return Usage(stderr, $"'{a}' needs a value");
            }
        }

        FixTarget? target = null;
        if (to is not null && !FixTarget.TryParse(to, out target))
        {
            return Usage(stderr, $"'{to}' is not a target. Run 'onecrypto fix --help' for the list.");
        }

        if (policy is not (null or "standard" or "cnsa2"))
        {
            return Usage(stderr, "--policy is standard or cnsa2");
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (at is not null && !DateTimeOffset.TryParse(at, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out now))
        {
            return Usage(stderr, $"--at '{at}' is not a date and time");
        }

        if (force is not null && string.IsNullOrWhiteSpace(force))
        {
            return Usage(stderr, "--force needs a reason");
        }

        string? password = ReadFirstLine(passwordFile) ?? Environment.GetEnvironmentVariable("ONECRYPTO_FIX_PASSWORD");
        Func<byte[], byte[]>? stamp = null;
        PadesTimestampFunction? padesStamp = null;
        if (tsa is not null)
        {
            if (!Uri.TryCreate(tsa, UriKind.Absolute, out Uri? tsaUri) || tsaUri.Scheme is not ("http" or "https"))
            {
                return Usage(stderr, "--tsa needs an http or https URL");
            }

            padesStamp = (request, cancellationToken) => new TsaClient(new Fetcher(), tsaUri).GetTimestampAsync(request, cancellationToken);
            stamp = signature =>
            {
                var client = new TsaClient(new Fetcher());
                TimestampResult r = client.StampAsync(tsaUri, signature, HashAlgorithmName.SHA256).AsTask().GetAwaiter().GetResult();
                return r.IsGranted ? r.Token.ToArray() : throw new FixException(FixFailure.MissingInput, $"The time-stamping authority did not grant a token: {r.Reason}");
            };
        }

        Uri? acmeUri = null;
        if (acme is not null && (!Uri.TryCreate(acme, UriKind.Absolute, out acmeUri) || acmeUri.Scheme is not ("http" or "https")))
        {
            return Usage(stderr, "--acme needs the CA's http or https directory URL");
        }

        if (acme is null && (acmeRoot is not null || acmeEmail is not null || agreeTos))
        {
            return Usage(stderr, "--acme-webroot, --acme-email and --agree-tos go with --acme");
        }

        FixRequest Template(FixVerb verb, string path) => new()
        {
            Verb = verb,
            Path = path,
            Target = target,
            Now = now,
            Apply = apply,
            Output = outp,
            Policy = policy == "cnsa2" ? CryptoPolicy.Cnsa2 : CryptoPolicy.Standard,
            CaCertificate = ca,
            CaKey = caKey,
            SignerCertificate = signerCert,
            SignerKey = signerKey,
            DetachedContent = content,
            DecryptionKey = key,
            DecryptionCertificate = keyCert,
            Recipients = recipients,
            VerifyCertificates = verifyCerts,
            Replace = replace,
            Force = force is not null,
            ForceReason = force,
            Password = _ => password,
            NewPassphrase = ReadFirstLine(newPassFile),
            AllowUnencryptedKey = clearKey,
            SignatureTimestamp = stamp,
        };

        var outcomes = new List<FixOutcome>();
        IFixHandler[] handlers = acmeUri is null
            ? [new PgpFixHandler(), new PdfFixHandler(padesStamp)]
            : [new AcmeFixHandler(new AcmeFixOptions { Directory = acmeUri, WebRoot = acmeRoot, ContactEmail = acmeEmail, AgreeToTerms = agreeTos }), new PgpFixHandler(), new PdfFixHandler(padesStamp)];
        if (from is not null)
        {
            if (verbText is not null || file is not null)
            {
                return Usage(stderr, "--from replaces the verb and file");
            }

            if (outp is not null && !(Directory.Exists(outp) || outp.EndsWith('/')))
            {
                return Usage(stderr, "with --from, --out must be a directory");
            }

            List<Finding> findings;
            try
            {
                findings = ReadFindings(from);
            }
            catch (Exception e) when (e is IOException or JsonException or InvalidOperationException or UnauthorizedAccessException or ArgumentException)
            {
                return Usage(stderr, $"cannot read the scan result '{from}': {e.Message}");
            }

            outcomes.AddRange(Fixing.Fix.ApplyList(findings, Template(FixVerb.Reissue, "-"), handlers));
        }
        else
        {
            if (verbText is null || file is null || !FixVerbs.TryParse(verbText, out FixVerb verb))
            {
                return Usage(stderr, "give a verb (reissue, re-sign, re-encrypt, rotate) and a file");
            }

            outcomes.Add(Fixing.Fix.Run(Template(verb, file), handlers));
        }

        return Print(outcomes, apply, stdout, stderr);
    }

    private static int Print(List<FixOutcome> outcomes, bool apply, TextWriter o, TextWriter e)
    {
        int refused = 0;
        foreach (FixOutcome r in outcomes)
        {
            string head = $"{FixVerbs.Name(r.Request.Verb)} {r.Request.Path}" + (r.Request.Target is { } t ? $" -> {t.Name}" : string.Empty);
            if (!r.Ran)
            {
                refused++;
                o.WriteLine($"{head}: refused");
                o.WriteLine("  " + r.Refusal);
                continue;
            }

            o.WriteLine($"{head}: {(apply ? "done" : "dry run, nothing written")}");
            foreach (FixItem i in r.Result!.Items)
            {
                string mark = i.Action switch { FixAction.Written => apply ? "+" : "would write", FixAction.Kept => "=", _ => "-" };
                o.WriteLine($"  {mark} {i.Artefact}: {i.Description}");
            }

            foreach (string p in r.WrittenPaths)
            {
                o.WriteLine($"  wrote {p}");
            }
        }

        if (!apply)
        {
            e.WriteLine("Dry run. Add --apply to write the results.");
        }

        return refused > 0 ? 1 : 0;
    }

    /// <summary>Reads the findings of a scan result. Anything that is not the shape 'onecrypto scan --json' writes is an <see cref="InvalidOperationException"/>, never a crash.</summary>
    internal static List<Finding> ReadFindings(string path) => ReadFindings(new ReadOnlyMemory<byte>(File.ReadAllBytes(path)));

    internal static List<Finding> ReadFindings(ReadOnlyMemory<byte> json)
    {
        using JsonDocument doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("findings", out JsonElement array) || array.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidOperationException("there is no 'findings' list");
        }

        var list = new List<Finding>();
        foreach (JsonElement f in array.EnumerateArray())
        {
            if (f.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException("a finding is not an object");
            }

            if (!Enum.TryParse(Text(f, "verb"), out FixVerb verb))
            {
                continue;
            }

            list.Add(new Finding(Text(f, "id"), Text(f, "asset"), Severity.Info, FindingReason.QuantumVulnerable, Text(f, "summary"), Text(f, "algorithm"), Text(f, "deadline"), verb,
                Text(f, "command"), new ScanLocation(Text(f, "location"), [])));
        }

        return list;
    }

    private static string Text(JsonElement o, string name) =>
        o.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? string.Empty : throw new InvalidOperationException($"a finding has no text '{name}'");

    private static string? ReadFirstLine(string? path)
    {
        if (path is null)
        {
            return null;
        }

        using var r = new StreamReader(path);
        return r.ReadLine();
    }

    private static int Usage(TextWriter stderr, string message)
    {
        stderr.WriteLine($"onecrypto fix: {message}");
        return 2;
    }
}
