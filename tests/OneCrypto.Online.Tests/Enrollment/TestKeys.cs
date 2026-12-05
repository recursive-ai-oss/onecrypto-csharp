using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>The generated P-256 test keys of <c>testdata/online/enrollment/test-keys</c>, which the recorded sessions were made with.</summary>
internal static class TestKeys
{
    public static string Pem(string name) => File.ReadAllText(Path.Combine(TestFiles.TestData, "online", "enrollment", "test-keys", name + ".pem"));

    public static ISigningKey Load(string name)
    {
        var ec = ECDsa.Create();
        ec.ImportFromPem(File.ReadAllText(Path.Combine(TestFiles.TestData, "online", "enrollment", "test-keys", name + ".pem")));
        return PrivateKey.FromECDsa(ec, ownsKey: true);
    }
}
