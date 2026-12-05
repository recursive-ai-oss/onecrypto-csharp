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
        catch (Exception e) when (e is AgeException or MinisignFormatException or IOException or ArgumentException or FormatException or NotSupportedException)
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

            default:
                Console.Error.WriteLine("usage: onecrypto-files <command> ...");
                return 64;
        }
    }
}
