#:project ../src/OneCrypto.OpenPgp/OneCrypto.OpenPgp.csproj

// Task 1: encrypt and decrypt a file with OpenPGP.
// Usage: dotnet run samples/01-openpgp-encrypt-file.cs -- [file] [--cnsa2]
// With no file it makes a small one. --cnsa2 asks for the CNSA 2.0 policy: the same code then makes ML-DSA-87 and ML-KEM-1024 keys.
using System.Linq;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Policy;

CryptoPolicy policy = args.Contains("--cnsa2") ? CryptoPolicy.Cnsa2 : CryptoPolicy.Standard;
string? path = args.FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal));
byte[] file = path is null ? "Meet at noon.\n"u8.ToArray() : File.ReadAllBytes(path);

PgpCertificate alice = Pgp.GenerateKey("Alice <alice@example.org>", policy);

// The two lines: the recipient's certificate and the policy decide the format and ciphers.
byte[] encrypted = Pgp.Encrypt(file, alice, policy: policy);
PgpOpenedMessage opened = Pgp.Decrypt(encrypted, alice, policy: policy);

Console.WriteLine($"keys: {string.Join(", ", alice.Keys.Select(k => k.Algorithm))}");
Console.WriteLine($"{file.Length} bytes -> {encrypted.Length} bytes encrypted -> {opened.Content.Length} bytes decrypted, identical: {opened.Content.AsSpan().SequenceEqual(file)}");
return opened.Content.AsSpan().SequenceEqual(file) ? 0 : 1;
