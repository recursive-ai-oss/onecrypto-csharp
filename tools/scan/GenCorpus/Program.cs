// Writes the parts of the scan corpus that need library code: signed PDFs made with the corpus keys.
//   dotnet run --project tools/scan/GenCorpus -- <corpus dir>
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Pdf;
using OnePdf;

string corpus = Path.GetFullPath(args.Length > 0 ? args[0] : "testdata/scan");
Directory.CreateDirectory(Path.Combine(corpus, "pdf"));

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

void Sign(string certFile, string keyFile, string name)
{
    using LoadedItems cert = Crypto.Load(Path.Combine(corpus, certFile));
    using LoadedItems key = Crypto.Load(Path.Combine(corpus, keyFile));
    using var doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true });
    using var ms = new MemoryStream();
    doc.SignPades(ms, key.PrivateKeys[0].Signing!, cert.Certificates[0], null, new PadesSignOptions());
    File.WriteAllBytes(Path.Combine(corpus, "pdf", name), ms.ToArray());
}
