#:project ../src/OneCrypto/OneCrypto.csproj

// Task 4: make a development CA and issue a TLS server certificate from it.
// Usage: dotnet run samples/04-dev-ca.cs -- [folder] [--cnsa2]
// Writes ca.pem, server.pem (certificate and chain) and server.key into the folder. Add --classical for keys today's TLS stacks accept.
using System.Linq;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Policy;

CryptoPolicy policy = args.Contains("--cnsa2") ? CryptoPolicy.Cnsa2 : args.Contains("--classical") ? CryptoPolicy.Permissive : CryptoPolicy.Standard;
string folder = args.FirstOrDefault(x => !x.StartsWith("--", StringComparison.Ordinal)) ?? Path.Combine(Path.GetTempPath(), "onecrypto-sample-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(folder);

// The two lines.
using PkiIdentity ca = Pki.CreateCa("Dev CA", policy);
using PkiIdentity server = Pki.IssueTlsServer(ca, ["localhost", "127.0.0.1"], policy);

File.WriteAllText(Path.Combine(folder, "ca.pem"), ca.Certificate.ToPem());
File.WriteAllText(Path.Combine(folder, "server.pem"), server.CertificatesToPem());
File.WriteAllText(Path.Combine(folder, "server.key"), server.PrivateKeyToPem());

var report = Pki.Validate(server.Certificate, [ca.Certificate], policy: policy);
Console.WriteLine($"CA key:     {ca.Certificate.PublicKey.Algorithm.Oid}");
Console.WriteLine($"server key: {server.Certificate.PublicKey.Algorithm.Oid}, valid until {server.Certificate.NotAfter:yyyy-MM-dd}");
Console.WriteLine($"chain verdict: {report.Verdict}");
Console.WriteLine($"written to {folder}");
return 0;
