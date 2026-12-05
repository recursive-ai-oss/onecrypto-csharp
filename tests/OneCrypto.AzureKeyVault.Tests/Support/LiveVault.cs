using Azure.Core;
using Azure.Identity;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>
/// The sandbox vault, reached only when the environment carries its settings (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_KEYVAULT_URL, AZURE_KEY_RSA, AZURE_KEY_EC).
/// Without them every live test is skipped. Nothing here prints, logs or writes a setting.
/// </summary>
internal static class LiveVault
{
    private static readonly string[] Settings = ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_KEYVAULT_URL", "AZURE_KEY_RSA", "AZURE_KEY_EC"];

    public static bool Available => Settings.All(static n => !string.IsNullOrEmpty(Environment.GetEnvironmentVariable(n)));

    public static void RequireOrSkip() => Assert.SkipUnless(Available, "the sandbox vault settings are not in the environment");

    public static Uri VaultUri => new(Environment.GetEnvironmentVariable("AZURE_KEYVAULT_URL")!);

    public static string RsaName => Environment.GetEnvironmentVariable("AZURE_KEY_RSA")!;

    public static string EcName => Environment.GetEnvironmentVariable("AZURE_KEY_EC")!;

    public static TokenCredential Credential() => new ClientSecretCredential(
        Environment.GetEnvironmentVariable("AZURE_TENANT_ID")!,
        Environment.GetEnvironmentVariable("AZURE_CLIENT_ID")!,
        Environment.GetEnvironmentVariable("AZURE_CLIENT_SECRET")!);

    public static Uri KeyUri(string name) => new($"{VaultUri.GetLeftPart(UriPartial.Authority)}/keys/{name}");
}
