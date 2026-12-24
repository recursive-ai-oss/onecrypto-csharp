using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Tests.Pkcs;

// Private keys that carry the curve as explicit parameters (RFC 3279 §2.3.5): read when they are exactly those of P-256, P-384
// or P-521, refused otherwise. The keys are made by tools/gen-ec-explicit-keys.sh.
public class ExplicitEcParametersTests
{
    private static string Read(string name) => File.ReadAllText(Path.Combine(TestFiles.TestData, "ec-explicit", name));

    private static string Oid(string name) => name == "p256" ? "1.2.840.10045.3.1.7" : name == "p384" ? "1.3.132.0.34" : "1.3.132.0.35";

    [Theory]
    [InlineData("p256", "sec1")]
    [InlineData("p256", "pkcs8")]
    [InlineData("p384", "sec1")]
    [InlineData("p384", "pkcs8")]
    [InlineData("p521", "sec1")]
    [InlineData("p521", "pkcs8")]
    public void AKeyOfANistCurveIsReadAsThatCurve(string name, string form)
    {
        string pem = Read($"{name}.{form}.pem");
        string expected = Read(name + ".pub").Trim();

        using PrivateKeyInfo info = PrivateKeyInfo.FromPem(pem);
        Assert.Equal(Oid(name), info.CurveOid);
        Assert.Equal(expected, SshPublicKey.FromPublicKeyInfo(info.GetPublicKey()).ToAuthorizedKey());
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.Encoded);
        Assert.Equal(info.Encoded.ToArray(), again.Encoded.ToArray());

        using LoadedItems items = Crypto.Load(System.Text.Encoding.ASCII.GetBytes(pem));
        ISigningKey signing = items.PrivateKeys.Single().Signing!;
        Assert.Equal(expected, SshPublicKey.FromPublicKeyInfo(signing.PublicKey).ToAuthorizedKey());
        Assert.NotEmpty(signing.Sign("message"u8, SignatureSpec.Ecdsa(System.Security.Cryptography.HashAlgorithmName.SHA256)));
    }

    [Theory]
    [InlineData("brainpoolp256.pkcs8.pem")]
    [InlineData("secp256k1.pkcs8.pem")]
    public void AKeyOfAnotherCurveIsNotUsed(string file)
    {
        using PrivateKeyInfo info = PrivateKeyInfo.FromPem(Read(file));
        Assert.Null(info.CurveOid);
        Refused(info);
    }

    [Theory]
    [InlineData("brainpoolp256.sec1.pem")]
    [InlineData("secp256k1.sec1.pem")]
    public void ASec1KeyOfAnotherCurveIsRefused(string file)
    {
        Assert.Equal(PkcsError.Unsupported, Assert.Throws<PkcsParseException>(() => PrivateKeyInfo.FromEcPrivateKey(PemBody(Read(file)))).Error);
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => PrivateKeyInfo.FromPem(Read(file)));
    }

    // One changed value of the parameters, named by how to find it in the P-256 key.
    [Theory]
    [InlineData("022100FFFFFFFF00000001")] // p
    [InlineData("0420FFFFFFFF00000001")] // a
    [InlineData("04205AC635D8")] // b
    [InlineData("0441046B17D1F2")] // generator
    [InlineData("022100FFFFFFFF00000000")] // order
    [InlineData("020101A144")] // cofactor
    public void AnyChangedParameterIsRefused(string at)
    {
        byte[] good = PemBody(Read("p256.sec1.pem"));
        int i = good.AsSpan().IndexOf(Convert.FromHexString(at));
        Assert.True(i > 0);
        byte[] bad = [.. good];

        // The last byte of the value: its length is the second byte of the element.
        bad[i + 1 + good[i + 1]] ^= 1;
        Assert.Equal(PkcsError.Unsupported, Assert.Throws<PkcsParseException>(() => PrivateKeyInfo.FromEcPrivateKey(bad)).Error);

        // The same inside PKCS#8, where the parameters are in the algorithm identifier.
        byte[] pkcs8 = PemBody(Read("p256.pkcs8.pem"));
        i = pkcs8.AsSpan().IndexOf(Convert.FromHexString(at.EndsWith("A144", StringComparison.Ordinal) ? "020101046D" : at));
        Assert.True(i > 0);
        pkcs8[i + 1 + pkcs8[i + 1]] ^= 1;
        using PrivateKeyInfo info = PrivateKeyInfo.Parse(pkcs8);
        Assert.Null(info.CurveOid);
        Refused(info);
    }

    private static void Refused(PrivateKeyInfo info)
    {
        Assert.Equal(PkcsError.Unsupported, Assert.Throws<PkcsParseException>(() => info.ToECDsa()).Error);
        Assert.Equal(PkcsError.Unsupported, Assert.Throws<PkcsParseException>(() => info.ToECDiffieHellman()).Error);
        Assert.Equal(PkcsError.Unsupported, Assert.Throws<PkcsParseException>(() => info.GetPublicKey()).Error);
        Assert.Throws<CryptoLoadException>(() => Crypto.Load(info.Encoded.ToArray()));
    }

    private static byte[] PemBody(string pem) =>
        Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => l.Length > 0 && l[0] != '-')));
}
