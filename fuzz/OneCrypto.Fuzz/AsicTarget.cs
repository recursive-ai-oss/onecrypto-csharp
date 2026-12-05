using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Tests;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Fuzz;

/// <summary>
/// The ASiC container reader and verifier: a (mutated) ZIP file with the mimetype entry, data objects, ASiCManifest files and CAdES
/// signatures or time-stamp tokens. A read may only fail with a typed finding, a verification may only return a report, and nothing may
/// escape. The reference time is fixed so a run does not depend on the clock.
/// </summary>
internal static class AsicTarget
{
    private static readonly DateTimeOffset At = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

    // Small limits keep a run fast and make the limit paths reachable from mutated headers.
    private static readonly AsicLimits Limits = new() { MaxEntries = 64, MaxEntryBytes = 1 << 20, MaxTotalBytes = 4 << 20 };

    public static void Run(ReadOnlySpan<byte> data)
    {
        byte[] zip = data.ToArray();
        if (!AsicContainer.TryRead(zip, Limits, out AsicContainer? container, out AsicFinding? failure) || container is null)
        {
            if (failure is null)
            {
                throw new InvalidOperationException("TryRead returned false without a finding");
            }

            return;
        }

        // A container that was read must write back to something that reads again.
        byte[] again = container.Write();
        if (!AsicContainer.TryRead(again, null, out _, out _))
        {
            throw new InvalidOperationException("a container that was read does not write back to a readable file");
        }

        var options = new AsicVerifyOptions { ReferenceTime = At, Limits = Limits, RequireRevocation = false };
        AsicReport report = AsicVerifier.Verify(zip, options);
        if (report.Signatures is null || report.Findings is null)
        {
            throw new InvalidOperationException("a report without its lists");
        }

        _ = AsicVerifier.ToValidationInputsAsync(container).AsTask().GetAwaiter().GetResult();
    }

    public static IEnumerable<byte[]> Seeds()
    {
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ISigningKey key = PrivateKey.FromECDsa(ec, ownsKey: false);
        Certificate cert = CertificateBuilder.CreateSelfSigned(
            new CertificateOptions { Subject = DistinguishedName.FromString("CN=asic fuzz seed"), NotBefore = At.AddDays(-1), NotAfter = At.AddDays(30) }, X509Signer.FromKey(key));
        var spec = new CmsSignerSpec { Certificate = cert, Key = key };
        var options = new CadesSignOptions { SigningTime = At, Certificates = [cert] };
        byte[] doc = "ASiC fuzz seed document\n"u8.ToArray();

        yield return AsicSigner.SignSimpleAsync("doc.txt", doc, spec, options).AsTask().GetAwaiter().GetResult().Write();
        yield return AsicSigner.SignExtendedAsync([new("a.txt", doc), new("dir/b.txt", doc)], spec, options).AsTask().GetAwaiter().GetResult().Write();

        // An ASiC-E with a long-term chain (ASiCArchiveManifest and its token), renewed once, so mutations reach the archive manifest reader and the chain checks.
        XadesKit kit = XadesKit.Shared;
        using TestIdentity id = kit.Signer("p256");
        var archiveSpec = new CmsSignerSpec { Certificate = id.Certificate, Key = id.Key };
        AsicContainer chained = AsicSigner.SignExtendedAsync([new("a.txt", doc), new("b.txt", doc)], archiveSpec, new CadesSignOptions { SigningTime = kit.Now, Certificates = kit.Chain }).AsTask().GetAwaiter().GetResult();
        CadesTimestampFunction stamp = async (request, ct) => await kit.Tsa(kit.Now.AddMinutes(5))(request, ct);
        for (int i = 0; i < 2; i++)
        {
            chained = AsicArchive.AddAsync(chained, new AsicArchiveOptions { Timestamp = stamp }).AsTask().GetAwaiter().GetResult();
            yield return chained.Write();
        }

        // The same document under a XAdES signature, so mutations reach the signatures file reader as well.
        byte[] xades = XadesSigner.Sign(XadesSignRequest.Detached("doc.txt", doc, "text/plain"), new XadesSignOptions { SigningTime = At, SignerCertificate = cert, Chain = [cert] }, key);
        string xml = System.Text.Encoding.UTF8.GetString(xades);
        xml = xml.StartsWith("<?xml", StringComparison.Ordinal) ? xml[(xml.IndexOf("?>", StringComparison.Ordinal) + 2)..] : xml;
        yield return new AsicContainer(
        [
            new AsicEntry("mimetype", System.Text.Encoding.ASCII.GetBytes(AsicContainer.SimpleMimeType)),
            new AsicEntry("doc.txt", doc),
            new AsicEntry("META-INF/signatures.xml", System.Text.Encoding.UTF8.GetBytes("<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">" + xml + "</asic:XAdESSignatures>")),
        ]).Write();
    }
}
