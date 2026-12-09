#:project ../src/OneCrypto.Files/OneCrypto.Files.csproj

// Task 8: verify a Sigstore bundle against an identity, offline.
//   dotnet run samples/08-sigstore-verify.cs -- <artifact> <bundle.sigstore.json> <trusted_root.json> <identity> <oidc-issuer>
// The trusted root is the public-good instance's root as the Sigstore TUF repository distributes it; refresh it yourself, nothing is fetched here.
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Files;

SigstoreVerification result;
try
{
    result = Sigstore.Verify(File.ReadAllText(args[1]), File.ReadAllBytes(args[0]), args[3], args[4], File.ReadAllText(args[2]));
}
catch (SigstoreParseException e)
{
    // A bundle or trusted root that cannot be read is a failed verification, not a crash.
    Console.WriteLine($"not verified: {e.Message}");
    return 1;
}

foreach (SigstoreCheck check in result.Checks)
{
    Console.WriteLine($"{check.Status,-8} {check.Rule}: {check.Reason}");
}

return result.IsValid ? 0 : 1;
