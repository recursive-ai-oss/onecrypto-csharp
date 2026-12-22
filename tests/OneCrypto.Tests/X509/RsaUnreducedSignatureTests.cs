using System.Numerics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.X509;

// RFC 8017 section 8.2.2 step 1: a signature at or above the modulus is refused. The platform on macOS reduces it modulo n and accepts it
// (Wycheproof "the signature is not reduced"), so the library checks the range itself before the platform sees the signature.
public class RsaUnreducedSignatureTests
{
    // A test key generated for this test with `openssl genrsa`, kept because its modulus begins 0x8: most signatures s then have s + n
    // within 256 bytes. With a key made on each run the modulus could sit so near 2^2048 that none did.
    private const string SmallModulusTestKey = """
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCKZLIE+hAhYqe+
        DREHtng7dXj5ZsC+BtjokjVhCMiR2rh2bcYZq2Qwh1aljfb0EcfEp9tTC8an7pzD
        Wjz/BtYnvqRFYXenVdbIuNfDbXsQQ/291Dgog/OliMP7+uZR1utvA3TvLwYUTtve
        zSzY4jfZZMsHfmXkDlwutcMe1oxXA8w0vLErDyl/AaRCBfh3fpxNhkzMidlKXhBt
        EnZl7aRFpDXdGfAqupYww/DQoGR4adAEq2yZ/pEhpK3JJGn2Y+ZTR4pgocfZNnF0
        +xGxZkC9CriTxjKq65UVcieoXVww4UaWW93Xr2V8m+RgxSqDUyLCmgg6D6rTWTUH
        r4wQ9acZAgMBAAECggEAI+Bdy+99jgISxTCC+TJi8dsOvOzXy4tf4M7CWsDZqgH+
        7uifQdlOFEyJeEqYugX/+SmgsGMtoSw45GW4yU4e51fDIx9U0wLsNsXAXW+8xucx
        WOwykMJAP+n4EJMm8RFboEBPqI/SriIRWq1q0mC2pLs97NfmFxxn5k4FYrGw2P+H
        8IwS7zFjQJrEc5QHKSq5e0U5KiZYfmRJqabsD3K1qz/YWAYdTLpi20Vic1goZsXJ
        FYajvlTaymnqJ+Wrsg1PxzkVhcrAZSGSTiTCd1ZJ3OnDwcLEfGY4CkCPS9KdskMQ
        cHo+LVri01Hp9WFo/beKRvyo/oy6rTXYS44sQK8XpwKBgQC+OSWenDtMPrLMl9qo
        pLNtnwytcrgnxjCs80445yYkJHiBfq5O+mWK02OvCkdLu4K0ZiTl2LCslUwg+TWa
        urEFxiSDdzqUqG5hCm3pVft/eMjbyVByjvJe6O3vR5bxs5siDKQIILiHKJyuCvwC
        SV/GXUTyIrAF94q2IvlFx8AQiwKBgQC6P3ymmxaUSK2TLrGWfXEl5Zs11pNW3tKr
        ijZPb5BfOpsC7bJFjej3ik43kAxjfAJQyE5ZLKfa7kNXMfQiezQJQ89R4KblzWpL
        zdOo5uBSLmvwCj40oOyOKDpkqFHi5KFBtZBJQ2AxJaDxG5CCq8CQ+7K8KVqjUKbx
        FrdRMJ7XawKBgQCy0nQsFACmn3ZkYQjcauCGV/OKBoNaWLUfkSZi1eGELojea2Gf
        u0LD7A8U2RvG9QJdZnyfWkJUK5HCmaQrzf9mRyvCLs5yO5hwP2at6PehkMF55Flt
        KDZuxJgQzgL3OvnGW43EWkY+QQ5xir/3wlR33OxYmAVTxq6upFgjojFLGwKBgDlo
        olqUiXQxptcsWG8jwYHF8X654navfk6D7tOzdtPzs55GeGH6KSpMRmnYDAmKSwht
        hcD1A9R3BujUrAUI5vRII5qAXdGN7Mrq6egxKkoKpxi5f40nYWM8QSuPupXulUo0
        1gHPM9JSX/aR4Yx1toi6HNDlClw22w6LSvxKuVt7AoGAH6YdG7xN8aacmvghoEfV
        Vt9lMrbS2ljb9bjNTC7qNApkG0pxalOOneYVIkHwcpmQXI4cKsWmQNLGjQY45WSP
        u5AwlYa41C5QSrNs8VvUkINGi4Dgbk5ULtx6+wXPaSYSYnNSA22RUAYWkzCvpkDx
        41wcoPpRrorkSnVwZcQURSg=
        -----END PRIVATE KEY-----
        """;

    [Fact]
    public void ASignatureShiftedByTheModulusIsRefusedOnEveryPlatform()
    {
        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(SmallModulusTestKey);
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
