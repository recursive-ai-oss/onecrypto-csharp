using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Tests.Ssh;

/// <summary>Test keys, made afresh for each run.</summary>
internal static class SshFixtures
{
    public static readonly string? Keygen = ToolRunner.Find("ssh-keygen");

    public static (ISigningKey Key, SshPublicKey Public) Signer(string kind)
    {
        ISigningKey key;
        switch (kind)
        {
            case "ed25519":
                key = PrivateKey.FromEd25519(Ed25519PrivateKey.FromSeed(RandomNumberGenerator.GetBytes(32)), ownsKey: true);
                break;
            case "rsa":
                key = PrivateKey.FromRsa(RSA.Create(2048), ownsKey: true);
                break;
            default:
                ECCurve curve = kind == "p256" ? ECCurve.NamedCurves.nistP256 : kind == "p384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521;
                key = PrivateKey.FromECDsa(ECDsa.Create(curve), ownsKey: true);
                break;
        }

        return (key, SshPublicKey.FromPublicKeyInfo(key.PublicKey));
    }

    public static SshPublicKey Public(string kind = "ed25519")
    {
        (ISigningKey key, SshPublicKey pub) = Signer(kind);
        key.Dispose();
        return pub;
    }

    public static byte[] Wire(params object[] fields)
    {
        using var w = new SshWriter();
        foreach (object f in fields)
        {
            switch (f)
            {
                case byte b:
                    w.WriteByte(b);
                    break;
                case uint u:
                    w.WriteUInt32(u);
                    break;
                case ulong l:
                    w.WriteUInt64(l);
                    break;
                case string s:
                    w.WriteString(System.Text.Encoding.UTF8.GetBytes(s));
                    break;
                case byte[] bytes:
                    w.WriteString(bytes);
                    break;
                default:
                    throw new ArgumentException(f.GetType().Name);
            }
        }

        return w.ToArray();
    }

    public static string Write(string dir, string name, string content)
    {
        string path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return path;
    }

    public static string Run(string dir, params string[] args)
    {
        (int code, string output) = ToolRunner.Run(Keygen!, dir, args);
        Assert.True(code == 0, output);
        return output;
    }
}
