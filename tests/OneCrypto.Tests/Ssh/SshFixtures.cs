using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Tests.Ssh;

/// <summary>Test keys, made afresh for each run except the kinds macOS reads but does not generate.</summary>
internal static class SshFixtures
{
    /// <summary>A throwaway DSA key (1024/160 bits, PKCS #8), used only by these tests.</summary>
    public static readonly byte[] DsaPkcs8 = Convert.FromBase64String(
        "MIIBSgIBADCCASsGByqGSM44BAEwggEeAoGBALdaMvNYE1LmqAhFNRaaKAu60mgVNEC0vQCc89YoBrBpRGdK7doJepfiZbl0uzVk" +
        "GzKqmXiOxpb2WL28IjfjLHPJ5uv1qqzH4C1rm83GV0AX9ggyt4FmND1tr1poDKBnjqDDmQvslKfO97wCDNEONMV4JxThn4sPJDjX" +
        "hwJ9OzfVAhUA0+MMXWstr6Vlj/NSNgdJZ6+oT8MCgYBNC2n13SxINv/rfkf1hsu+p5KT5H7SqAzqJNncVhDJ45Jbhz1vFLUYJqnQ" +
        "earoEtwlTcyptziMzn57nMwVo1JJzLrZy2zLQrKskGlN7XN7sr0fgnzAYYZaOX9MMePqM52l4TeoyUIXfeguW98LnASHDxnl0CcN" +
        "ikj28/hlMRYvSQQWAhQVL6MRlFbONk7zFLUheCMK6sllyw==");

    /// <summary>A throwaway 768-bit RSA key (PKCS #8), used only by these tests.</summary>
    public static readonly byte[] TinyRsaPkcs8 = Convert.FromBase64String(
        "MIIB5AIBADANBgkqhkiG9w0BAQEFAASCAc4wggHKAgEAAmEA3p4KkKVneaZPi2v7k3y9QuJGje+h04Le1nMmCmx5yipzu1neRo65" +
        "Ge1aeCi3S46yV00zTCSoTsQxD4/tq6ylSc0bM/UrNkk/KmdhRN6XK30SEnKGkLpY1chc5Qr/uEyrAgMBAAECYHnOebNpfXO3hyCf" +
        "RfkOMLRvAPHao24K1oj6Wl8ruXvfvJFPe+qZXziLgYvro1dJTNBW6/IMC7aMPLzWvz95/evWXfDemTObl9So04MpXvGzRUnKj0PT" +
        "O/yGEbSFAe9mMQIxAPU/DOrcabJ2HZ7PZ3vvFFq7ll9Cpdm3hMoUpN7hu6WJfWyojO/W75qevJ3kXaJkSQIxAOhg+bQz3T5gZl/f" +
        "L5SvbY3IQI0TBsNQ9ZCDriCh6YBEapzAgh/yKzrga5+BkUGBUwIwbFV7yUuwTSssDnkkB3UnEqWG2XHBfZk5yWKxKduhXpCLnTIf" +
        "f9r8YNr6Cu1UB2YxAjEAuKuohW7aGiId+X6yn2SymYRU2EgQjdOe81PSY5iIqii02RGb16tqc4W5wa8EMpyFAjBjDMO0e6wvA8s1" +
        "YCwU2GsE97sZpzYo6HaQ9npIp2Rlk/Ji4gy9avx/aY0Pc1xak5A=");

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

    public static DSA Dsa()
    {
#pragma warning disable CA5384 // ssh-dss is what these tests are about
        DSA dsa = DSA.Create();
        dsa.ImportPkcs8PrivateKey(DsaPkcs8, out _);
        return dsa;
#pragma warning restore CA5384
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
