using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Files;

namespace RecursiveAI.OneCrypto.FilesCli;

/// <summary>Command-line driver for the interop and conformance scripts. Exit code 0 means success; failures print the reason on stderr.</summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            return Run(args);
        }
        catch (Exception e) when (e is AgeException or MinisignFormatException or SigstoreParseException or RecursiveAI.OneCrypto.Wire.Ssh.SshParseException or System.Security.Cryptography.CryptographicException or IOException or ArgumentException or FormatException or NotSupportedException)
        {
            Console.Error.WriteLine($"{e.GetType().Name}: {e.Message}");
            return 2;
        }
    }

    private static int Run(string[] a)
    {
        switch (a.Length > 0 ? a[0] : string.Empty)
        {
            case "age-keygen": // [pq]: prints identity then recipient
            {
                bool pq = a.Length > 1 && a[1] == "pq";
                if (pq)
                {
                    using var id = AgeHybridIdentity.Generate();
                    Console.WriteLine(id.ToString());
                    Console.WriteLine(id.Recipient.ToString());
                }
                else
                {
                    using var id = AgeX25519Identity.Generate();
                    Console.WriteLine(id.ToString());
                    Console.WriteLine(id.Recipient.ToString());
                }

                return 0;
            }

            case "age-encrypt": // [-a] [-p passphrase] [-r recipient]... in out
            {
                var recipients = new List<AgeRecipient>();
                bool armor = false;
                int i = 1;
                for (; i < a.Length - 2; i++)
                {
                    if (a[i] == "-a")
                    {
                        armor = true;
                    }
                    else if (a[i] == "-p")
                    {
                        recipients.Add(new AgeScryptRecipient(a[++i], 10));
                    }
                    else if (a[i] == "-r")
                    {
                        recipients.Add(AgeRecipient.Parse(a[++i]));
                    }
                    else if (a[i] == "-R")
                    {
                        recipients.Add(AgeRecipient.Parse(File.ReadAllText(a[++i])));
                    }
                }

                using FileStream input = File.OpenRead(a[^2]);
                using FileStream output = File.Create(a[^1]);
                AgeFile.Encrypt(input, output, recipients, armor);
                return 0;
            }

            case "age-decrypt": // [-p passphrase] [-i identityfile]... in out
            {
                var ids = new List<AgeIdentity>();
                for (int i = 1; i < a.Length - 2; i++)
                {
                    if (a[i] == "-p")
                    {
                        ids.Add(new AgeScryptIdentity(a[++i]));
                    }
                    else if (a[i] == "-i")
                    {
                        ids.AddRange(AgeIdentity.ParseFile(File.ReadAllText(a[++i])));
                    }
                }

                using FileStream input = File.OpenRead(a[^2]);
                using FileStream output = File.Create(a[^1]);
                AgeFile.Decrypt(input, output, ids);
                return 0;
            }

            case "minisign-verify": // pubkeyfile message sigfile
            {
                MinisignPublicKey pk = MinisignPublicKey.Parse(File.ReadAllText(a[1]));
                MinisignSignature sig = MinisignSignature.Parse(File.ReadAllText(a[3]));
                using FileStream data = File.OpenRead(a[2]);
                MinisignVerification r = MinisignVerifier.Verify(pk, sig, data);
                Console.WriteLine($"{r.Status}: {r.Reason}; trusted comment: {r.TrustedComment}");
                return r.IsValid ? 0 : 1;
            }

            case "minisign-sign": // keyfile passphrase message sigfile trustedcomment
            {
                using MinisignSecretKey sk = MinisignSecretKey.Parse(File.ReadAllText(a[1]), a[2]);
                using FileStream data = File.OpenRead(a[3]);
                File.WriteAllText(a[4], sk.Sign(data, a[5]).ToString());
                return 0;
            }

            case "minisign-keygen": // passphrase pubfile secfile
            {
                using MinisignSecretKey sk = MinisignSecretKey.Generate();
                File.WriteAllText(a[2], sk.PublicKey.ToString());
                File.WriteAllText(a[3], sk.ToFile(a[1]));
                return 0;
            }

            case "signify-verify": // pubkeyfile message sigfile
            {
                SignifyVerification r = SignifyVerifier.Verify(SignifyPublicKey.Parse(File.ReadAllText(a[1])), SignifySignature.Parse(File.ReadAllText(a[3])), File.ReadAllBytes(a[2]));
                Console.WriteLine($"{r.Status}: {r.Reason}");
                return r.IsValid ? 0 : 1;
            }

            case "signify-sign": // keyfile passphrase message sigfile
            {
                using SignifySecretKey sk = SignifySecretKey.Parse(File.ReadAllText(a[1]), a[2]);
                File.WriteAllText(a[4], sk.Sign(File.ReadAllBytes(a[3])).ToString());
                return 0;
            }

            case "signify-keygen": // passphrase pubfile secfile
            {
                using SignifySecretKey sk = SignifySecretKey.Generate();
                File.WriteAllText(a[2], sk.PublicKey.ToString());
                File.WriteAllText(a[3], sk.ToFile(a[1]));
                return 0;
            }

            case "sshsig-sign": // keyfile namespace datafile sigfile
            {
                File.WriteAllText(a[4], Ssh.Sign(File.ReadAllText(a[1]), a[2], File.ReadAllBytes(a[3])));
                return 0;
            }

            case "sshsig-verify": // allowed_signers identity namespace datafile sigfile
            {
                using FileStream data = File.OpenRead(a[4]);
                SshSigVerification r = SshAllowedSigners.Parse(File.ReadAllText(a[1])).Verify(SshSignature.Parse(File.ReadAllText(a[5])), data, a[2], a[3], DateTimeOffset.UtcNow);
                Console.WriteLine($"{r.Status}: {r.Reason}");
                return r.IsValid ? 0 : 1;
            }

            case "sshsig-principals": // allowed_signers sigfile
            {
                foreach (string p in Ssh.FindPrincipals(File.ReadAllText(a[2]), File.ReadAllText(a[1])))
                {
                    Console.WriteLine(p);
                }

                return 0;
            }

            case "sigstore-verify": // [--staging] --bundle FILE (--certificate-identity ID --certificate-oidc-issuer URL | --key FILE) [--trusted-root FILE] FILE_OR_DIGEST
            {
                string? bundle = null, identity = null, issuerUrl = null, keyFile = null, rootFile = null;
                for (int i = 1; i < a.Length - 1; i++)
                {
                    switch (a[i])
                    {
                        case "--bundle": bundle = a[++i]; break;
                        case "--certificate-identity": identity = a[++i]; break;
                        case "--certificate-oidc-issuer": issuerUrl = a[++i]; break;
                        case "--key": keyFile = a[++i]; break;
                        case "--trusted-root": rootFile = a[++i]; break;
                    }
                }

                bool staging = a.Contains("--staging");
                string dir = Environment.GetEnvironmentVariable("SIGSTORE_TRUSTED_ROOTS") ?? ".";
                rootFile ??= Path.Combine(dir, staging ? "staging-trusted_root.json" : "production-trusted_root.json");
                string last = a[^1];
                SigstoreArtifact artifact = last.StartsWith("sha256:", StringComparison.Ordinal) ? SigstoreArtifact.FromSha256(Convert.FromHexString(last[7..])) : SigstoreArtifact.FromBytes(File.ReadAllBytes(last));
                SigstorePolicy policy = keyFile is not null
                    ? SigstorePolicy.ForKey(PublicKeyInfo.Parse(Convert.FromBase64String(string.Concat(File.ReadAllLines(keyFile).Where(l => !l.StartsWith("-----", StringComparison.Ordinal))))))
                    : SigstorePolicy.ForIdentity(identity!, issuerUrl!);
                SigstoreVerification r = SigstoreVerifier.Verify(SigstoreBundle.Parse(File.ReadAllText(bundle!)), artifact, policy, SigstoreTrustedRoot.Parse(File.ReadAllText(rootFile)));
                foreach (SigstoreCheck c in r.Checks.Where(c => c.Status == SigstoreCheckStatus.Failed))
                {
                    Console.Error.WriteLine($"{c.Rule}: {c.Reason}");
                }

                Console.WriteLine(r.IsValid ? "OK" : "FAIL");
                return r.IsValid ? 0 : 1;
            }

            default:
                Console.Error.WriteLine("usage: onecrypto-files <command> ...");
                return 64;
        }
    }
}
