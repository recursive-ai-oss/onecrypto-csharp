using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>A new private key is written under a passphrase, or in the clear only when the caller asks.</summary>
public sealed class KeyProtectionTests
{
    private static readonly DateTimeOffset Now = Workdir.Now;

    private static PrivateKeyInfo NewEc()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return PrivateKeyInfo.FromAsymmetricAlgorithm(key);
    }

    private static FixOutcome Run(Workdir w, FixVerb verb, string file, string? password = null, string? fresh = null, bool clear = false, bool apply = true, FixTarget? target = null) =>
        Fixing.Fix.Run(
            new FixRequest { Verb = verb, Path = w.File(file), Target = target, Now = Now, Apply = apply, Password = _ => password, NewPassphrase = fresh, AllowUnencryptedKey = clear },
            new PgpFixHandler());

    private static void Refused(FixOutcome o)
    {
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.MissingInput, o.Failure);
        Assert.Contains("unencrypted", o.Refusal!, StringComparison.Ordinal);
        Assert.Empty(o.WrittenPaths);
    }

    private static void WrittenClearAndSaidSo(FixOutcome o)
    {
        Assert.True(o.Ran, o.Refusal);
        Assert.Single(o.Result!.Items, static i => i.Description.Contains("--new-passphrase-file", StringComparison.Ordinal));
    }

    private static void Opens(string path, string passphrase)
    {
        string pem = File.ReadAllText(path);
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", pem, StringComparison.Ordinal);
        using PrivateKeyInfo opened = EncryptedPrivateKeyInfo.FromPem(pem).Decrypt(passphrase);
    }

    [Fact]
    public void AClearKeyIsReplacedByAClearOneAndTheReportSaysSo()
    {
        using var w = new Workdir();
        using PrivateKeyInfo old = NewEc();
        File.WriteAllText(w.File("k.pem"), old.ToPem());
        WrittenClearAndSaidSo(Run(w, FixVerb.Reissue, "k.pem", apply: false));
        // A password that opens nothing here does not become the new key's passphrase.
        WrittenClearAndSaidSo(Run(w, FixVerb.Reissue, "k.pem", password: "other"));
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", File.ReadAllText(w.File("k.pq.pem")), StringComparison.Ordinal);
    }

    [Fact]
    public void AProtectedKeyIsReplacedByAProtectedOne()
    {
        using var w = new Workdir();
        using PrivateKeyInfo old = NewEc();
        File.WriteAllText(w.File("k.pem"), EncryptedPrivateKeyInfo.Create(old, "old secret").ToPem());
        FixOutcome o = Run(w, FixVerb.Reissue, "k.pem", password: "old secret");
        Assert.True(o.Ran, o.Refusal);
        Opens(w.File("k.pq.pem"), "old secret");
        Assert.Contains(o.Result!.Items, static i => i.Description.Contains("passphrase-protected", StringComparison.Ordinal));

        File.Delete(w.File("k.pq.pem"));
        o = Run(w, FixVerb.Reissue, "k.pem", password: "old secret", fresh: "new secret");
        Assert.True(o.Ran, o.Refusal);
        Opens(w.File("k.pq.pem"), "new secret");
    }

    [Fact]
    public void ACertificatesNewKeyTakesTheNewPassphrase()
    {
        using var w = new Workdir();
        w.MakePki();
        File.Copy(w.File("leaf.pem"), w.File("c.pem"), overwrite: true);
        WrittenClearAndSaidSo(Run(w, FixVerb.Reissue, "c.pem", apply: false));
        FixOutcome o = Run(w, FixVerb.Reissue, "c.pem", fresh: "new secret");
        Assert.True(o.Ran, o.Refusal);
        Opens(o.WrittenPaths.Single(static p => p.EndsWith(".key.pem", StringComparison.Ordinal)), "new secret");
    }

    [Fact]
    public void AnSshKeyKeepsItsProtection()
    {
        using var w = new Workdir();
        using PrivateKeyInfo info = NewEc();
        File.WriteAllText(w.File("clear"), SshPrivateKey.Create(info, "me@host", default).ToPem());
        File.WriteAllText(w.File("locked"), SshPrivateKey.Create(info, "me@host", "old secret").ToPem());
        Refused(Run(w, FixVerb.Rotate, "locked"));

        FixOutcome o = Run(w, FixVerb.Rotate, "locked", password: "old secret");
        Assert.True(o.Ran, o.Refusal);
        SshPrivateKey made = SshPrivateKey.FromPem(File.ReadAllText(w.File("locked.pq")));
        Assert.True(made.IsEncrypted);
        Assert.Equal(PkcsStatus.Ok, made.TryOpen("old secret", out SshPrivateKeyContents? contents, null));
        contents!.Dispose();

        WrittenClearAndSaidSo(Run(w, FixVerb.Rotate, "clear"));
        Assert.False(SshPrivateKey.FromPem(File.ReadAllText(w.File("clear.pq"))).IsEncrypted);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AnOpenPgpKeyKeepsItsProtection(bool newKey)
    {
        using var w = new Workdir();
        FixTarget target = newKey ? FixTarget.MlDsa65 : FixTarget.X25519MlKem768;
        File.WriteAllBytes(w.File("clear.asc"), Pgp.GenerateKey("Me <me@example.test>", password: null).Export(armor: true));
        File.WriteAllBytes(w.File("locked.asc"), Pgp.GenerateKey("Me <me@example.test>", password: "old secret").Export(armor: true));
        Assert.Equal(FixFailure.MissingInput, Run(w, FixVerb.Rotate, "locked.asc", target: target).Failure);
        WrittenClearAndSaidSo(Run(w, FixVerb.Rotate, "clear.asc", apply: false, target: target));

        foreach ((string file, string? password, string? fresh, string expected) in new[]
        {
            ("locked", (string?)"old secret", (string?)null, "old secret"),
            ("clear", null, "new secret", "new secret"),
        })
        {
            FixOutcome o = Run(w, FixVerb.Rotate, file + ".asc", password, fresh, target: target);
            Assert.True(o.Ran, o.Refusal);
            PgpCertificate made = PgpCertificate.ParseAll(File.ReadAllBytes(w.File(file + ".pq.asc")))[0];
            foreach (PgpKey k in made.Keys)
            {
                Assert.False(PgpSecretKey.TryUnlock(k, [], out _));
                Assert.True(PgpSecretKey.TryUnlock(k, [Encoding.UTF8.GetBytes(expected)], out PgpSecretKey? unlocked));
                unlocked!.Dispose();
            }
        }
    }

    [Theory]
    [InlineData("re-sign", "s.p7m", "--content")]
    [InlineData("re-sign", "s.p7m", "--content", "--apply")]
    [InlineData("reissue", "k.pem", "--new-passphrase-file")]
    [InlineData("reissue", "k.pem", "--out", "--unencrypted-key")]
    public void AnOptionWithoutItsValueIsAUsageError(params string[] args)
    {
        var error = new StringWriter();
        Assert.Equal(2, RecursiveAI.OneCrypto.Cli.Fixes.FixCommand.Run(args, new StringWriter(), error));
        Assert.Contains("needs a value", error.ToString(), StringComparison.Ordinal);
    }
}
