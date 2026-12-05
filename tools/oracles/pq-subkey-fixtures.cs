// Writes the throwaway test keys in testdata/openpgp/pq-subkey: a version 4 and a version 6 Ed25519 key, each with an added
// ML-KEM-768 + X25519 encryption subkey (RFC 9980). Fresh random keys every run.
//   dotnet run tools/oracles/pq-subkey-fixtures.cs -- testdata/openpgp/pq-subkey
#:project ../../src/OneCrypto.OpenPgp/OneCrypto.OpenPgp.csproj
using RecursiveAI.OneCrypto.OpenPgp;

var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
string output = args.Length > 0 ? args[0] : ".";
foreach ((string name, PgpKeyProfile profile) in new[] { ("v4", PgpKeyProfile.Rfc4880Curve25519), ("v6", PgpKeyProfile.Rfc9580) })
{
    PgpCertificate key = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = now, Profile = profile, UserIds = ["Alice <alice@example.org>"] });
    using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
    PgpCertificate more = PgpKeyEditor.AddSubkey(key, primary, PgpSubkeyKind.PostQuantumEncryption, now.AddDays(1), null);
    File.WriteAllBytes(Path.Combine(output, $"{name}-pqsub.sec.asc"), more.Export(armor: true));
    File.WriteAllBytes(Path.Combine(output, $"{name}-pqsub.pub.asc"), more.ExportPublic(armor: true));
}
