using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Smoke;

/// <summary>
/// CAdES and ASiC in an app that has to be trimmed or AOT-compiled: a B-B signature made and verified, and an ASiC-S container written,
/// read back through OneArchive and verified, with a throwaway self-signed signer.
/// </summary>
internal static class CadesAsicSmoke
{
    public static async Task<bool> Run()
    {
        DateTimeOffset at = DateTimeOffset.UtcNow;
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec, ownsKey: false);
        Certificate cert = CertificateBuilder.CreateSelfSigned(
            new CertificateOptions { Subject = DistinguishedName.FromString("CN=ades smoke"), NotBefore = at.AddDays(-1), NotAfter = at.AddDays(30) }, X509Signer.FromKey(key));
        var spec = new CmsSignerSpec { Certificate = cert, Key = key };
        var options = new CadesSignOptions { SigningTime = at, Certificates = [cert] };
        byte[] content = "CAdES and ASiC smoke"u8.ToArray();

        SignedData cms = await CadesSigner.SignAsync(content, spec, options);
        CadesReport r = CadesVerifier.Verify(cms, new CadesVerifyOptions { TrustAnchors = [TrustAnchor.FromCertificate(cert)], ReferenceTime = at.AddMinutes(1), RequireRevocation = false });
        if (CadesReader.LevelOf(cms, cms.Signers[0]) != CadesLevel.Basic || r.Signers.Count != 1 || r.Verdict == CadesVerdict.Invalid)
        {
            Console.Error.WriteLine("CAdES B-B did not verify");
            return false;
        }

        AsicContainer c = await AsicSigner.SignSimpleAsync("doc.txt", content, spec, options);
        AsicReport ar = await AsicVerifier.VerifyAsync(c.Write(), new AsicVerifyOptions { TrustAnchors = [TrustAnchor.FromCertificate(cert)], ReferenceTime = at.AddMinutes(1), RequireRevocation = false });
        if (ar.Kind != AsicKind.Simple || ar.Signatures.Count != 1 || ar.Verdict == CadesVerdict.Invalid)
        {
            Console.Error.WriteLine("ASiC-S did not verify");
            return false;
        }

        return true;
    }
}
