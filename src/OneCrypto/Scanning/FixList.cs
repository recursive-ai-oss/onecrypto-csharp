using System.Linq;
namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Turns an inventory into the fix list: at most one finding per asset, the most serious reason first, with the fix verb and the command it will take.</summary>
internal static class FixList
{
    private sealed record Candidate(FindingReason Reason, Severity Severity, AlgorithmUse? Algorithm, string Summary);

    public static IReadOnlyList<Finding> Create(IReadOnlyList<CryptoAsset> assets, IReadinessClassifier classifier, DateTimeOffset at, int expiryWarningDays)
    {
        var list = new List<Finding>();
        int n = 0;
        foreach (CryptoAsset a in assets)
        {
            Candidate? best = Pick(a, classifier, at, expiryWarningDays);
            if (best is null)
            {
                continue;
            }

            FixVerb verb = VerbFor(a);
            string deadline = best.Algorithm is null ? string.Empty : classifier.DeadlineFor(best.Algorithm, a.Context);
            if (best.Reason == FindingReason.Expiry)
            {
                deadline = a.NotAfter is DateTimeOffset e ? "Valid until " + e.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) : string.Empty;
            }

            list.Add(new Finding("finding-" + (++n).ToString(System.Globalization.CultureInfo.InvariantCulture), a.Id, best.Severity, best.Reason, best.Summary,
                best.Algorithm?.Name ?? string.Empty, deadline, verb, CommandFor(a, verb, best), a.Location));
        }

        // Most severe first; the rest keep the order the assets were found in.
        return list.Select((f, i) => (f, i)).OrderByDescending(x => x.f.Severity).ThenBy(x => x.i).Select(x => x.f).ToArray();
    }

    private static Candidate? Pick(CryptoAsset a, IReadinessClassifier classifier, DateTimeOffset at, int warnDays)
    {
        var all = new List<Candidate>();
        bool expired = a.NotAfter is DateTimeOffset na && na < at;
        foreach (AlgorithmUse u in a.Algorithms)
        {
            switch (u.Verdict)
            {
                case PqVerdict.Weak:
                    all.Add(new Candidate(FindingReason.Weak, expired ? Severity.Medium : Severity.High, u, $"{u.Name}{Size(u)} in {Describe(a)}: {u.Note}"));
                    break;
                case PqVerdict.QuantumVulnerable:
                    all.Add(QuantumCandidate(a, u));
                    break;
            }
        }

        if (a.NotAfter is DateTimeOffset end && a.Kind is AssetKind.Certificate or AssetKind.KeyStore or AssetKind.PublicKey or AssetKind.PrivateKey or AssetKind.Timestamp && a.Format != "ssh-known-host")
        {
            if (end < at)
            {
                all.Add(new Candidate(FindingReason.Expiry, Severity.Low, null, $"{Describe(a)} expired on {end.UtcDateTime:yyyy-MM-dd}."));
            }
            else if (end < at.AddDays(warnDays))
            {
                all.Add(new Candidate(FindingReason.Expiry, Severity.Medium, null, $"{Describe(a)} expires on {end.UtcDateTime:yyyy-MM-dd}."));
            }
        }

        // The most severe wins; at equal severity weakness before exposure before quantum risk before expiry.
        return all.OrderByDescending(c => c.Severity).ThenBy(c => c.Reason switch
        {
            FindingReason.Weak => 0,
            FindingReason.HarvestNowDecryptLater => 1,
            FindingReason.QuantumVulnerable => 2,
            _ => 3,
        }).FirstOrDefault();
    }

    private static Candidate QuantumCandidate(CryptoAsset a, AlgorithmUse u)
    {
        bool establishes = u.Role is AlgorithmRole.KeyEstablishment or AlgorithmRole.PublicKeyEncryption;
        if (a.Kind is AssetKind.EncryptedData or AssetKind.Endpoint && establishes)
        {
            // Ciphertext or a key exchange that can be recorded now is the harvest-now-decrypt-later case.
            return new Candidate(FindingReason.HarvestNowDecryptLater, Severity.High, u,
                $"{Describe(a)} depends on {u.Name}{Size(u)} to protect its key; a recording made today can be decrypted once a quantum computer exists.");
        }

        if (establishes || (u.Role == AlgorithmRole.KeyPair && a.Context == UseContext.Encryption))
        {
            return new Candidate(FindingReason.HarvestNowDecryptLater, Severity.Medium, u,
                $"{Describe(a)} is an encryption key ({u.Name}{Size(u)}); anything encrypted to it can be recorded now and decrypted later.");
        }

        // A signature cannot be forged retroactively on data that is already protected another way, but it stops being trustworthy; long-lived assets come first.
        bool longLived = a.NotAfter is null || a.NotAfter > Cnsa20.ExclusiveFrom(a.Context);
        Severity s = a.Format.StartsWith("ssh", StringComparison.Ordinal) ? Severity.Info : longLived ? Severity.Medium : Severity.Low;
        string tail = a.Format.StartsWith("ssh", StringComparison.Ordinal) ? " OpenSSH has no post-quantum key type yet; session key exchange (mlkem768x25519-sha256) is what protects traffic today." : string.Empty;
        return new Candidate(FindingReason.QuantumVulnerable, s, u, $"{Describe(a)} uses {u.Name}{Size(u)}, which a quantum computer can break.{tail}");
    }

    private static string Size(AlgorithmUse u) => u.KeySizeBits is int b ? "-" + b : u.Curve is not null ? " (" + u.Curve + ")" : string.Empty;

    private static string Describe(CryptoAsset a) => a.Kind switch
    {
        AssetKind.Certificate => "certificate " + Quote(a.Name),
        AssetKind.PrivateKey => "private key " + Quote(a.Name),
        AssetKind.PublicKey => "public key " + Quote(a.Name),
        AssetKind.Signature => "signature " + Quote(a.Name),
        AssetKind.EncryptedData => "encrypted data " + Quote(a.Name),
        AssetKind.Endpoint => "endpoint " + Quote(a.Name),
        _ => a.Format + " " + Quote(a.Name),
    };

    private static string Quote(string s) => "'" + (s.Length > 80 ? s[..80] + "…" : s) + "'";

    internal static FixVerb VerbFor(CryptoAsset a)
    {
        if (a.Kind == AssetKind.Endpoint)
        {
            return FixVerb.Reconfigure;
        }

        if (a.Kind == AssetKind.EncryptedData)
        {
            return FixVerb.ReEncrypt;
        }

        if (a.Kind is AssetKind.Signature or AssetKind.Timestamp)
        {
            return FixVerb.ReSign;
        }

        if (a.Format.StartsWith("ssh", StringComparison.Ordinal) || a.Format.StartsWith("openpgp", StringComparison.Ordinal))
        {
            return FixVerb.Rotate;
        }

        return FixVerb.Reissue;
    }

    private static string Verb(FixVerb v) => v switch
    {
        FixVerb.Reissue => "reissue",
        FixVerb.ReSign => "re-sign",
        FixVerb.ReEncrypt => "re-encrypt",
        FixVerb.Rotate => "rotate",
        _ => "reconfigure",
    };

    private static string CommandFor(CryptoAsset a, FixVerb verb, Candidate c)
    {
        string target = Target(a, verb, c);
        string loc = a.Location.ToString();
        if (a.Kind == AssetKind.Endpoint)
        {
            return $"onecrypto fix reconfigure --tls {Shell(a.Location.Path.StartsWith("tls:", StringComparison.Ordinal) ? a.Location.Path[4..] : a.Name)} --to {target}";
        }

        // A re-sign needs the signer the caller vouches for, which a scan cannot choose: the reader puts a file in place of the capitals. --to stays last.
        string vouch = verb != FixVerb.ReSign ? string.Empty
            : a.Format.StartsWith("openpgp", StringComparison.Ordinal) ? " --verify-cert SIGNER-CERTIFICATE --signer-key NEW-SECRET-KEY"
            : " --verify-cert SIGNER-CERTIFICATE";
        return $"onecrypto fix {Verb(verb)} {Shell(loc)}{vouch} --to {target}";
    }

    private static string Target(CryptoAsset a, FixVerb verb, Candidate c)
    {
        AlgorithmUse? u = c.Algorithm;

        // OpenSSH has no post-quantum key type, so the only move for an SSH key is Ed25519 (what 'onecrypto fix rotate' accepts).
        if (a.Format.StartsWith("ssh", StringComparison.Ordinal) && verb == FixVerb.Rotate)
        {
            return "ed25519";
        }

        if (c.Reason == FindingReason.Expiry)
        {
            return "same";
        }

        if (verb is FixVerb.ReEncrypt or FixVerb.Reconfigure || u is { Role: AlgorithmRole.KeyEstablishment or AlgorithmRole.PublicKeyEncryption })
        {
            return "x25519-ml-kem-768";
        }

        if (u is { Verdict: PqVerdict.Weak } && a.Format.StartsWith("ssh", StringComparison.Ordinal))
        {
            return "ed25519";
        }

        return u is { Role: AlgorithmRole.KeyPair } && a.Context == UseContext.Encryption ? "x25519-ml-kem-768" : "ml-dsa-65";
    }

    private static string Shell(string s)
    {
        bool plain = s.Length > 0 && s.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '/' or '.' or '_' or '-' or ':' or '@' or '+' or '=' or ',');
        return plain ? s : "'" + s.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }
}
