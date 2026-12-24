using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>The content a caller supplies is what gets checked; content the message carries as well has to be the same (RFC 5652 §5.2).</summary>
public class SuppliedContentTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] s_file = "the caller's file"u8.ToArray();
    private static readonly byte[] s_other = "something else"u8.ToArray();

    public enum Supplied
    {
        CarriesOther,
        CarriesTheSame,
        CarriesItOnly,
        Detached,
        CarriesOtherThanAnEmptyFile,
    }

    private static CadesSignOptions Options() => new() { SigningTime = Kit.Now, Certificates = Kit.Chain };

    // The message of a case, and the file the caller supplies with it.
    private static async Task<(SignedData Message, byte[]? File)> Make(Supplied c)
    {
        CmsSignerSpec spec = CadesRoundTripTests.Spec(KeyKind.P256);
        byte[] signed = c is Supplied.CarriesOther or Supplied.CarriesOtherThanAnEmptyFile ? s_other : s_file;
        SignedData message = await CadesSigner.SignAsync(signed, spec, c == Supplied.Detached ? Options().AsDetached() : Options());
        return (message, c switch { Supplied.CarriesItOnly => null, Supplied.CarriesOtherThanAnEmptyFile => [], _ => s_file });
    }

    private static bool Accepted(Supplied c) => c is Supplied.CarriesTheSame or Supplied.CarriesItOnly or Supplied.Detached;

    private static CadesVerifyOptions Verify(byte[]? file = null) => new()
    {
        TrustAnchors = [Kit.Anchor],
        Intermediates = Kit.Chain,
        ReferenceTime = Kit.Now.AddDays(1),
        Revocation = CadesRoundTripTests.Revocation(),
        DetachedContent = file,
    };

    private static ValidationPolicy Policy() => new()
    {
        Name = "test", TrustSource = new StaticTrustSource("test", [Kit.Anchor]), ExtraCertificates = Kit.Chain, ExtraRevocation = CadesRoundTripTests.Revocation(),
    };

    [Theory]
    [InlineData(Supplied.CarriesOther)]
    [InlineData(Supplied.CarriesTheSame)]
    [InlineData(Supplied.CarriesItOnly)]
    [InlineData(Supplied.Detached)]
    [InlineData(Supplied.CarriesOtherThanAnEmptyFile)]
    public async Task HeldInMemory(Supplied c)
    {
        (SignedData message, byte[]? file) = await Make(c);
        CadesVerdict expected = Accepted(c) ? CadesVerdict.Valid : CadesVerdict.Invalid;
        Assert.Equal(expected, CadesVerifier.Verify(message, Verify(file)).Verdict);
        Assert.Equal(expected, CadesVerifier.Verify(message.Encoded, Verify(file)).Verdict);
        SignatureValidationInput view = Assert.Single(CadesReader.ToValidationInputs(message, file));
        Assert.Equal(Accepted(c), SignatureValidator.Validate(view, Policy(), Kit.Now.AddDays(1)).IsValid);
    }

    [Theory]
    [InlineData(Supplied.CarriesOther)]
    [InlineData(Supplied.CarriesTheSame)]
    [InlineData(Supplied.Detached)]
    [InlineData(Supplied.CarriesOtherThanAnEmptyFile)]
    public async Task Streamed(Supplied c)
    {
        (SignedData message, byte[]? file) = await Make(c);
        CadesVerdict expected = Accepted(c) ? CadesVerdict.Valid : CadesVerdict.Invalid;
        Assert.Equal(expected, (await CadesVerifier.VerifyDetachedAsync(message, new MemoryStream(file!), Verify())).Verdict);
        Assert.Equal(expected, (await CadesVerifier.VerifyDetachedAsync(message.Encoded, new MemoryStream(file!), Verify())).Verdict);
    }

    [Fact]
    public async Task AnEmptyFileBesideASignatureOfOtherContentIsNotValidInAContainer()
    {
        CmsSignerSpec spec = CadesRoundTripTests.Spec(KeyKind.P256);
        AsicContainer c = await AsicSigner.SignSimpleAsync("a.txt", ReadOnlyMemory<byte>.Empty, spec, Options());
        AsicReport good = await AsicVerifier.VerifyAsync(c.Write(), new AsicVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation() });
        Assert.Equal(CadesVerdict.Valid, good.Verdict);

        (SignedData other, _) = await Make(Supplied.CarriesOther);
        AsicContainer bad = c.With(new AsicEntry("META-INF/signature.p7s", other.Encoded.ToArray()));
        AsicReport report = await AsicVerifier.VerifyAsync(bad.Write(), new AsicVerifyOptions { TrustAnchors = [Kit.Anchor], Intermediates = Kit.Chain, ReferenceTime = Kit.Now.AddDays(1), Revocation = CadesRoundTripTests.Revocation() });
        Assert.Equal(CadesVerdict.Invalid, report.Verdict);
        Assert.Equal(CadesVerdict.Invalid, Assert.Single(report.Signatures).Cades!.Verdict);
        SignatureValidationInput view = Assert.Single(await AsicVerifier.ToValidationInputsAsync(bad));
        Assert.False(SignatureValidator.Validate(view, Policy(), Kit.Now.AddDays(1)).IsValid);
    }

    [Theory]
    [InlineData(Supplied.CarriesOther, false)]
    [InlineData(Supplied.CarriesTheSame, false)]
    [InlineData(Supplied.Detached, true)]
    public async Task APdfSignatureIsDetached(Supplied c, bool valid)
    {
        (SignedData message, byte[]? file) = await Make(c);
        PadesSignatureView view = new() { SubFilter = "ETSI.CAdES.detached", Contents = message.Encoded, OpenSignedData = () => new MemoryStream(file!), Position = 1 };
        SignatureValidationResult result = Assert.Single(PadesValidator.ValidateAll([view], null, Policy(), Kit.Now.AddDays(1)));
        Assert.True(result.IsValid == valid, result + " " + result.Reason);
    }

    [Theory]
    [InlineData(CadesLevel.Timestamped)]
    [InlineData(CadesLevel.LongTermArchive)]
    public async Task AugmentingRefusesContentThatIsNotWhatTheMessageCarries(CadesLevel level)
    {
        CadesAugmentOptions To(byte[]? file) => new() { Level = level, Timestamp = Kit.Tsa(Kit.Now), ValidationData = Kit.Validation(Kit.Now, CadesRoundTripTests.Revocation()), DetachedContent = file };
        foreach (Supplied c in new[] { Supplied.CarriesOther, Supplied.CarriesOtherThanAnEmptyFile })
        {
            (SignedData message, byte[]? file) = await Make(c);
            if (c == Supplied.CarriesOther)
            {
                Assert.Equal(CadesError.InvalidArgument, (await Assert.ThrowsAsync<CadesException>(async () => await CadesAugmenter.AugmentAsync(message, To(file)))).Reason);
                await Assert.ThrowsAsync<CadesException>(async () => await CadesAugmenter.AugmentAsync(message.Encoded, To(file)));
                Assert.Throws<CadesException>(() => CadesArchive.ContentHash(message, message.Signers[0], HashAlgorithmName.SHA256, file!));
            }

            Assert.Equal(CadesError.InvalidArgument, (await Assert.ThrowsAsync<CadesException>(async () => await CadesAugmenter.AugmentDetachedAsync(message, new MemoryStream(file!), To(null)))).Reason);
        }

        foreach (Supplied c in new[] { Supplied.CarriesTheSame, Supplied.CarriesItOnly, Supplied.Detached })
        {
            (SignedData message, byte[]? file) = await Make(c);
            SignedData raised = await CadesAugmenter.AugmentAsync(message, To(file));
            Assert.Equal(CadesVerdict.Valid, CadesVerifier.Verify(raised, Verify(file)).Verdict);
            if (file is not null)
            {
                await CadesAugmenter.AugmentDetachedAsync(message, new MemoryStream(file), To(null));
            }
        }
    }
}
