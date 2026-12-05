#:project ../src/OneCrypto.OpenPgp/OneCrypto.OpenPgp.csproj

// Task 2: sign a file with a detached signature and verify it (OpenPGP here; SSHSIG and minisign are in the .Files samples).
// Usage: dotnet run samples/02-detached-signature.cs -- [file] [--cnsa2]
using System.Linq;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Policy;

CryptoPolicy policy = args.Contains("--cnsa2") ? CryptoPolicy.Cnsa2 : CryptoPolicy.Standard;
string? path = args.FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal));
byte[] file = path is null ? "release-1.0.tar.gz contents\n"u8.ToArray() : File.ReadAllBytes(path);

PgpCertificate me = Pgp.GenerateKey("Release Signer <release@example.org>", policy);

// The two lines.
byte[] signature = Pgp.SignDetached(file, me, armor: true, policy: policy);
PgpReadResult result = Pgp.VerifyDetached(file, signature, [me], policy);

Console.WriteLine(System.Text.Encoding.ASCII.GetString(signature).Split('\n')[0]);
Console.WriteLine($"valid: {result.HasValidSignature} ({result.Signatures.Count} signature)");

// Any change to the file is caught.
byte[] changed = [.. file, (byte)'!'];
bool changedVerifies = Pgp.VerifyDetached(changed, signature, [me], policy).HasValidSignature;
Console.WriteLine($"changed file verifies: {changedVerifies}");
return result.HasValidSignature && !changedVerifies ? 0 : 1;
