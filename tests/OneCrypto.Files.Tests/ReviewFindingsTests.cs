using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace RecursiveAI.OneCrypto.Files.Tests;

/// <summary>Cases found by an adversarial read of the file-format code; each fails on the code as it was before the fix.</summary>
public class ReviewFindingsTests
{
    private const string EmptyRoot = "{\"mediaType\":\"application/vnd.dev.sigstore.trustedroot+json;version=0.1\",\"tlogs\":[],\"certificateAuthorities\":[],\"ctlogs\":[],\"timestampAuthorities\":[]}";

    private static (string Bundle, PublicKeyInfo Key) DsseBundle(string payloadType, byte[] payload)
    {
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] sig = ec.SignData(SigstoreVerifier.Pae(payloadType, payload), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        string json = "{\"mediaType\":\"application/vnd.dev.sigstore.bundle.v0.3+json\",\"verificationMaterial\":{\"publicKey\":{\"hint\":\"k\"}},"
            + $"\"dsseEnvelope\":{{\"payload\":\"{Convert.ToBase64String(payload)}\",\"payloadType\":\"{payloadType}\",\"signatures\":[{{\"sig\":\"{Convert.ToBase64String(sig)}\",\"keyid\":\"\"}}]}}}}";
        return (json, PublicKeyInfo.Parse(ec.ExportSubjectPublicKeyInfo()));
    }

    private static string Statement(byte[] artifact) =>
        "{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{\"name\":\"a\",\"digest\":{\"sha256\":\"" + Convert.ToHexStringLower(SHA256.HashData(artifact)) + "\"}}],\"predicateType\":\"https://example.test/p\",\"predicate\":{}}";

    private static SigstoreVerification Verify(string bundle, PublicKeyInfo key, byte[] artifact) =>
        SigstoreVerifier.Verify(SigstoreBundle.Parse(bundle), SigstoreArtifact.FromBytes(artifact), SigstorePolicy.ForKey(key), SigstoreTrustedRoot.Parse(EmptyRoot), requireTransparencyLog: false);

    [Fact]
    public void ADsseEnvelopeOnlyVerifiesTheArtifactItsStatementNames()
    {
        byte[] artifact = "the artifact that was built"u8.ToArray();
        (string bundle, PublicKeyInfo key) = DsseBundle("application/vnd.in-toto+json", Encoding.UTF8.GetBytes(Statement(artifact)));
        Assert.True(Verify(bundle, key, artifact).IsValid);

        // The signer is right and the signature is valid, but the statement is about another file.
        SigstoreVerification other = Verify(bundle, key, "some other file"u8.ToArray());
        Assert.False(other.IsValid);
        Assert.Equal("artifact-digest", other.FirstFailure!.Rule);
    }

    [Fact]
    public void ADssePayloadThatIsNotAStatementMustBeTheArtifactItself()
    {
        byte[] artifact = "plain payload"u8.ToArray();
        (string bundle, PublicKeyInfo key) = DsseBundle("text/plain", artifact);
        Assert.True(Verify(bundle, key, artifact).IsValid);
        Assert.False(Verify(bundle, key, "another payload"u8.ToArray()).IsValid);
    }

    [Fact]
    public void ADsseStatementWithoutSubjectsVerifiesNothing()
    {
        (string bundle, PublicKeyInfo key) = DsseBundle("application/vnd.in-toto+json", "{\"_type\":\"https://in-toto.io/Statement/v1\"}"u8.ToArray());
        Assert.False(Verify(bundle, key, "x"u8.ToArray()).IsValid);
    }

    private static string SignifySecret(uint rounds)
    {
        // pkalg "Ed", kdfalg "BK", rounds (big endian), salt, checksum, key number, 64 bytes of secret.
        byte[] b = new byte[104];
        "EdBK"u8.CopyTo(b);
        b[4] = (byte)(rounds >> 24);
        b[5] = (byte)(rounds >> 16);
        b[6] = (byte)(rounds >> 8);
        b[7] = (byte)rounds;
        return "untrusted comment: signify secret key\n" + Convert.ToBase64String(b) + "\n";
    }

    [Theory]
    [InlineData(0x80000000u)]
    [InlineData(0xFFFFFFFFu)]
    public void ASignifySecretKeyWithAnImpossibleRoundCountIsATypedLimitError(uint rounds)
    {
        MinisignFormatException e = Assert.Throws<MinisignFormatException>(() => SignifySecretKey.Parse(SignifySecret(rounds), "pw"));
        Assert.Equal(SignifyFormatError.LimitExceeded, e.Error);
    }

    [Theory]
    [InlineData(ulong.MaxValue, ulong.MaxValue)]
    [InlineData(ulong.MaxValue, 1UL << 20)]
    [InlineData(1UL << 62, ulong.MaxValue)]
    public void AMinisignSecretKeyWithAnImpossibleCostIsATypedLimitError(ulong ops, ulong mem)
    {
        // pkalg "Ed", kdfalg "Sc", checksum alg "B2", 32 bytes of salt, ops, mem, then the 104 protected bytes.
        byte[] b = new byte[6 + 32 + 16 + 104];
        "EdScB2"u8.CopyTo(b);
        BitConverter.TryWriteBytes(b.AsSpan(38, 8), ops);
        BitConverter.TryWriteBytes(b.AsSpan(46, 8), mem);
        string file = "untrusted comment: minisign encrypted secret key\n" + Convert.ToBase64String(b) + "\n";
        MinisignFormatException e = Assert.Throws<MinisignFormatException>(() => MinisignSecretKey.Parse(file, "pw"));
        Assert.Equal(SignifyFormatError.LimitExceeded, e.Error);
    }

    [Fact]
    public void AnAgePassphraseIdentityTakesOnlyAWorkFactorScryptCanRun()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new AgeScryptIdentity("pw", 31));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AgeScryptIdentity("pw", 0));
        using var ok = new AgeScryptIdentity("pw", 30);
        Assert.Equal(30, ok.MaxWorkFactor);
    }

    // Found by fuzzing: a trusted comment ending in carriage returns lost one at every write and re-read, so the text that was parsed
    // was not the text that a later reader would see.
    [Theory]
    [InlineData("abc\r\r\r")]
    [InlineData("a\rb")]
    public void ACommentWithABareCarriageReturnIsRefused(string trusted)
    {
        string signature = Convert.ToBase64String([(byte)'E', (byte)'d', .. new byte[72]]);
        string global = Convert.ToBase64String(new byte[64]);
        string text = $"untrusted comment: x\n{signature}\ntrusted comment: {trusted}\n{global}\n";
        Assert.False(MinisignSignature.TryParse(text, out _));
        Assert.True(MinisignSignature.TryParse(text.Replace(trusted, "abc", StringComparison.Ordinal), out _));
    }
}
