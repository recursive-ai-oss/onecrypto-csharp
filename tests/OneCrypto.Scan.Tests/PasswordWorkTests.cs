using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scan.Tests;

/// <summary>The key derivation a password costs is bounded over a whole scan.</summary>
public sealed class PasswordWorkTests
{
    private const string Password = "test-password";
    private const string NotOpened = "not opened: the scan's work limit is reached";

    private static PrivateKeyInfo Key()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return PrivateKeyInfo.Parse(ec.ExportPkcs8PrivateKey());
    }

    private static byte[] Pkcs8(Pbes2Options options)
    {
        using PrivateKeyInfo key = Key();
        return key.Encrypt(Password, options).Encoded.ToArray();
    }

    private static (InventoryReport Report, long Spent) Scan(long? total, params (string Name, byte[] Data)[] files)
    {
        string dir = Path.Combine(Path.GetTempPath(), "onecrypto-work-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            foreach ((string name, byte[] data) in files)
            {
                File.WriteAllBytes(Path.Combine(dir, name), data);
            }

            var scanner = new InventoryScanner(new ScanOptions { Password = _ => Password });
            long before = total ?? scanner.PasswordWork.Left;
            scanner.PasswordWork.Left = before;
            scanner.ScanPath(dir);
            return (scanner.Build(), before - scanner.PasswordWork.Left);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static bool Opened(CryptoAsset a) => !a.Properties.ContainsKey("keyAlgorithm") && !(a.Properties.TryGetValue("opened", out string? o) && o == "false");

    [Fact]
    public void EachKindOfProtectionIsChargedAndCheaperItemsStillGetTheirTurn()
    {
        byte[] scrypt = Pkcs8(new Pbes2Options { Kdf = Pbes2Kdf.Scrypt, ScryptCost = 1024, ScryptBlockSize = 8, ScryptParallelism = 1 });
        byte[] pbkdf2 = Pkcs8(new Pbes2Options { Iterations = 3000 });

        // 8192 units of scrypt do not fit in 5000; the 3000 iterations after it do.
        (InventoryReport report, long spent) = Scan(5000, ("a.der", scrypt), ("b.der", pbkdf2));
        ScanIssue issue = Assert.Single(report.Issues);
        Assert.Equal((ScanIssueKind.LimitExceeded, NotOpened), (issue.Kind, issue.Reason));
        Assert.Equal(3000, spent);
        Assert.Equal([false, true], report.Assets.Select(Opened));

        Assert.Equal(8192 + 3000, Scan(null, ("a.der", scrypt), ("b.der", pbkdf2)).Spent);
    }

    [Fact]
    public void APkcs12FileIsChargedForItsMacAndEveryPartItDecrypts()
    {
        using PrivateKeyInfo key = Key();
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate certificate = CertificateBuilder.CreateSelfSigned(new CertificateOptions { Subject = DistinguishedName.Parse("CN=Work"), NotBefore = DateTimeOffset.UtcNow.AddDays(-1), NotAfter = DateTimeOffset.UtcNow.AddDays(30) }, X509Signer.FromECDsa(ec));
        Pkcs12File file = Pkcs12File.Create(key, certificate, null, Password, options: new Pkcs12WriteOptions { Encryption = new Pbes2Options { Iterations = 1000 }, MacIterations = 1000 });
        byte[] p12 = file.Encoded.ToArray();

        (InventoryReport all, long spent) = Scan(null, ("k.p12", p12));
        Assert.Empty(all.Issues);
        Assert.Equal(3000, spent);

        // The MAC fits and a later part does not: the file is not opened.
        (InventoryReport cut, _) = Scan(2500, ("k.p12", p12));
        Assert.Equal(NotOpened, Assert.Single(cut.Issues).Reason);
        Assert.Equal("false", Assert.Single(cut.Assets).Properties["opened"]);
    }

    // RFC 8018 §5.2: each hash-sized block of the derived key takes all the iterations.
    [Fact]
    public void APbmac1KeyLongerThanItsHashIsChargedForEveryBlock()
    {
        using PrivateKeyInfo key = Key();
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate certificate = CertificateBuilder.CreateSelfSigned(new CertificateOptions { Subject = DistinguishedName.Parse("CN=Work"), NotBefore = DateTimeOffset.UtcNow.AddDays(-1), NotAfter = DateTimeOffset.UtcNow.AddDays(30) }, X509Signer.FromECDsa(ec));
        Pkcs12File file = Pkcs12File.Create(key, certificate, null, Password,
            options: new Pkcs12WriteOptions { Encryption = new Pbes2Options { Iterations = 1000 }, MacIterations = 1000, Mac = Pkcs12MacKind.Pbmac1 });
        byte[] p12 = file.Encoded.ToArray();
        (InventoryReport all, long spent) = Scan(null, ("k.p12", p12));
        Assert.Empty(all.Issues);
        Assert.Equal(3000, spent);

        // The MAC key's length, 32 octets for HMAC-SHA-256, follows the iteration count of its derivation; 127 takes four blocks. The changed
        // file then fails its MAC, so nothing else is derived.
        int at = p12.AsSpan().LastIndexOf((ReadOnlySpan<byte>)[0x02, 0x02, 0x03, 0xE8, 0x02, 0x01, 0x20]);
        Assert.True(at > 0);
        p12[at + 6] = 127;
        Assert.Equal(4000, Scan(null, ("k.p12", p12)).Spent);
    }
}
