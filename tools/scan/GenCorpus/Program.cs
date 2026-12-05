using System.Linq;
// Writes the parts of the scan corpus that need library code: signed PDFs made with the corpus keys.
//   dotnet run --project tools/scan/GenCorpus -- <corpus dir>
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;
using RecursiveAI.OneCrypto.Pdf;
using OnePdf;
using RecursiveAI.OneMail.Conversion.Stores;

string corpus = Path.GetFullPath(args.Length > 0 ? args[0] : "testdata/scan");
Directory.CreateDirectory(Path.Combine(corpus, "pdf"));

// "pq" writes only the post-quantum assets the library makes itself, so the other corpus files stay as they are.
WritePostQuantumAssets();
if (args.Length > 1 && args[1] == "pq")
{
    return;
}

string[] objects =
[
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    "<< /Length 42 >>\nstream\nBT /F1 18 Tf 40 700 Td (corpus) Tj ET\nendstream",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
];
var sb = new StringBuilder("%PDF-1.7\n");
var offsets = new List<int>();
for (int i = 0; i < objects.Length; i++)
{
    offsets.Add(sb.Length);
    sb.Append(i + 1).Append(" 0 obj\n").Append(objects[i]).Append("\nendobj\n");
}

int xref = sb.Length;
sb.Append("xref\n0 ").Append(objects.Length + 1).Append("\n0000000000 65535 f \n");
foreach (int o in offsets)
{
    sb.Append(o.ToString("D10", System.Globalization.CultureInfo.InvariantCulture)).Append(" 00000 n \n");
}

sb.Append("trailer\n<< /Size ").Append(objects.Length + 1).Append(" /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");
byte[] pdf = Encoding.Latin1.GetBytes(sb.ToString());
File.WriteAllBytes(Path.Combine(corpus, "pdf", "unsigned.pdf"), pdf);

Sign("x509/rsa2048-sha256.pem", "keys/rsa2048-sha256.key.pem", "signed-rsa2048.pdf");
Sign("x509/ec-p256.pem", "keys/ec-p256.key.pem", "signed-ecdsa-p256.pdf");
Console.WriteLine("pdf corpus written to " + corpus);

// Outlook stores holding the mail messages: the mbox as a PST, each message as an MSG file.
string mailDir = Path.Combine(corpus, "mail");
if (File.Exists(Path.Combine(mailDir, "all.mbox")))
{
    string pst = Path.Combine(mailDir, "all.pst");
    File.Delete(pst);
    var converter = new StoreConverter();
    await converter.ConvertAsync(Path.Combine(mailDir, "all.mbox"), ConvertFormat.Pst, pst);
    Console.WriteLine("pst written: " + new FileInfo(pst).Length + " bytes");
    string msgDir = Path.Combine(mailDir, "msg");
    if (Directory.Exists(msgDir)) Directory.Delete(msgDir, true);
    await new StoreConverter().ConvertAsync(Path.Combine(mailDir, "all.mbox"), ConvertFormat.Msg, msgDir);

    Console.WriteLine("msg files: " + (Directory.Exists(msgDir) ? Directory.GetFiles(msgDir).Length : 0));
}

void Sign(string certFile, string keyFile, string name)
{
    using LoadedItems cert = Crypto.Load(Path.Combine(corpus, certFile));
    using LoadedItems key = Crypto.Load(Path.Combine(corpus, keyFile));
    using var doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true });
    using var ms = new MemoryStream();
    doc.SignPades(ms, key.PrivateKeys[0].Signing!, cert.Certificates[0], null, new PadesSignOptions());
    File.WriteAllBytes(Path.Combine(corpus, "pdf", name), ms.ToArray());
}

// Certificates and a CMS message made by this library: composite ML-KEM, HSS/LMS and XMSS^MT certificates, and ML-KEM and composite KEMRecipientInfo messages.
void WritePostQuantumAssets()
{
    using LoadedItems issuerCert = Crypto.Load(Path.Combine(corpus, "x509/ec-p256.pem"));
    using LoadedItems issuerKey = Crypto.Load(Path.Combine(corpus, "keys/ec-p256.key.pem"));
    var issuer = RecursiveAI.OneCrypto.X509Signer.FromKey(issuerKey.PrivateKeys[0].Signing!);
    var when = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

    Certificate Issue(string cn, PublicKeyInfo key, KeyUsages usage) => CertificateBuilder.Create(
        new CertificateOptions
        {
            Subject = DistinguishedName.Create((KnownOids.Organization, "Corpus"), (KnownOids.CommonName, cn)),
            PublicKey = key,
            NotBefore = when,
            NotAfter = when.AddYears(10),
            Extensions = [Extension.Create(new BasicConstraints(false, null), critical: true), Extension.Create(new KeyUsageExtension(usage), critical: true)],
        },
        issuerCert.Certificates[0],
        issuer);

    void Pem(string relative, string text) => File.WriteAllText(Path.Combine(corpus, relative), text);

    // Composite ML-KEM-768 with X25519, and ML-KEM-768 on its own (the library's CMS replaces the file OpenSSL 3.6 used to make).
    using CompositeMlKemPrivateKey composite = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
    using PrivateKeyInfo compositeInfo = PrivateKeyInfo.FromCompositeMlKemPrivateKey(composite);
    Certificate compositeCert = Issue("mlkem768-x25519.example.test", compositeInfo.GetPublicKey(), KeyUsages.KeyEncipherment);
    Pem("x509/mlkem768-x25519.pem", compositeCert.ToPem());
    Pem("keys/mlkem768-x25519.key.pem", compositeInfo.ToPem());
    byte[] payload = Encoding.ASCII.GetBytes("cms kem payload\n");
    File.WriteAllBytes(Path.Combine(corpus, "cms/enveloped-mlkem768-x25519-aes256cbc.p7m"), EnvelopedData.Create(payload, [CmsRecipient.Kem(compositeCert)]).Encoded.ToArray());
    using LoadedItems mlkemCert = Crypto.Load(Path.Combine(corpus, "x509/mlkem768.pem"));
    File.WriteAllBytes(Path.Combine(corpus, "cms/enveloped-mlkem768-aes256cbc.p7m"), EnvelopedData.Create(payload, [CmsRecipient.Kem(mlkemCert.Certificates[0])]).Encoded.ToArray());

    // Stateful hash-based signature certificates, self-issued: the state store is in memory because the keys are thrown away.
    var store = new InMemorySignatureStateStore();
    using HssPrivateKey hss = HssPrivateKey.Generate([new LmsParameters(LmsType.Sha256M32H5, LmotsType.Sha256N32W4)], store);
    Pem("x509/hss-lms.pem", SelfSigned("hss-lms.example.test", PrivateKey.FromHss(hss)).ToPem());
    using XmssMtPrivateKey xmssmt = XmssMtPrivateKey.Generate(XmssMtType.Sha2H20D2N256, new InMemorySignatureStateStore());
    Pem("x509/xmssmt.pem", SelfSigned("xmssmt.example.test", PrivateKey.FromXmssMt(xmssmt)).ToPem());
    using XmssPrivateKey xmss = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
    Pem("x509/xmss.pem", SelfSigned("xmss.example.test", PrivateKey.FromXmss(xmss)).ToPem());

    Certificate SelfSigned(string cn, ISigningKey key) => CertificateBuilder.CreateSelfSigned(
        new CertificateOptions
        {
            Subject = DistinguishedName.Create((KnownOids.Organization, "Corpus"), (KnownOids.CommonName, cn)),
            NotBefore = when,
            NotAfter = when.AddYears(10),
            Extensions = [Extension.Create(new BasicConstraints(false, null), critical: true), Extension.Create(new KeyUsageExtension(KeyUsages.DigitalSignature), critical: true)],
        },
        RecursiveAI.OneCrypto.X509Signer.FromKey(key));
}
