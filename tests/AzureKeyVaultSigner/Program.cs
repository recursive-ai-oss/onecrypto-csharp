// The "other process" of a two-phase signature made with a key in Azure Key Vault: it reads a serialised prepared state, asks the vault to sign the
// digest the state names, and writes the raw signature. It never sees the document and completes nothing. The service principal comes from the
// environment (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET); nothing is printed.
//   usage: AzureKeyVaultSigner <key identifier URL> <state file> <signature file>
using Azure.Identity;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;

if (args.Length != 3)
{
    Console.Error.WriteLine("usage: AzureKeyVaultSigner <key identifier> <state file> <signature file>");
    return 2;
}

if (!PreparedSignature.TryDecode(File.ReadAllBytes(args[1]), out PreparedSignature? state, out string? error))
{
    Console.Error.WriteLine(error);
    return 3;
}

string? tenant = Environment.GetEnvironmentVariable("AZURE_TENANT_ID");
string? client = Environment.GetEnvironmentVariable("AZURE_CLIENT_ID");
string? secret = Environment.GetEnvironmentVariable("AZURE_CLIENT_SECRET");
if (tenant is null || client is null || secret is null)
{
    Console.Error.WriteLine("the service principal is not in the environment");
    return 4;
}

try
{
    using AzureKeyVaultKey key = await AzureKeyVaultKeys.OpenAsync(new Uri(args[0]), new ClientSecretCredential(tenant, client, secret));
    if (!key.PublicKey.Equals(state!.PublicKey))
    {
        Console.Error.WriteLine("the vault key is not the key the state was prepared for");
        return 5;
    }

    File.WriteAllBytes(args[2], await key.SignDigestAsync(state.ToSign, state.Spec));
}
catch (AzureKeyVaultException ex)
{
    Console.Error.WriteLine(ex.Outcome + " " + ex.StatusCode);
    return 6;
}

return 0;
