using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.X509;

// RFC 8017 section 8.2.2 step 1: a signature at or above the modulus is refused. The platform on macOS reduces it modulo n and accepts it
// (Wycheproof "the signature is not reduced"), so the library checks the range itself before the platform sees the signature.
public class RsaUnreducedSignatureTests
{
    [Fact]
    public void ASignatureShiftedByTheModulusIsRefusedOnEveryPlatform()
    {
        using RSA rsa = RSA.Create(2048);
        RSAParameters p = rsa.ExportParameters(false);
        BigInteger n = new(p.Modulus, isUnsigned: true, isBigEndian: true);
        Assert.True(PublicKeyInfo.TryParse(rsa.ExportSubjectPublicKeyInfo(), out PublicKeyInfo? key));
        AlgorithmIdentifier alg = AlgorithmIdentifier.WithNull(KnownOids.Sha256WithRsa);

        int shifted = 0;
        for (int i = 0; i < 40 && shifted < 2; i++)
        {
            byte[] message = [(byte)i, 1, 2, 3];
            byte[] sig = rsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            Assert.True(key!.VerifySignature(alg, message, sig).IsValid);

            BigInteger s = new BigInteger(sig, isUnsigned: true, isBigEndian: true) + n; // the same signature mod n, in its unreduced form
            byte[] unreduced = s.ToByteArray(isUnsigned: true, isBigEndian: true);
            if (unreduced.Length != sig.Length)
            {
                continue; // s + n needs a longer encoding: refused by length anyway; look for one of the modulus length
            }

            shifted++;
            Assert.False(key.VerifySignature(alg, message, unreduced).IsValid);
        }

        Assert.True(shifted > 0, "no signature had an unreduced form of the modulus length");
    }
}
