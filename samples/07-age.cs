#:project ../src/OneCrypto.Files/OneCrypto.Files.csproj

// Task 7: age with a passphrase or to recipients.
//   dotnet run samples/07-age.cs -- keygen                       prints an identity (secret) and its recipient
//   dotnet run samples/07-age.cs -- encrypt <file> <recipient>   writes <file>.age
//   dotnet run samples/07-age.cs -- decrypt <file.age> <identity-file>
//   dotnet run samples/07-age.cs -- encrypt-pass <file> <passphrase>  /  decrypt-pass <file.age> <passphrase>
using RecursiveAI.OneCrypto;

switch (args[0])
{
    case "keygen":
        (string identity, string recipient) = Age.GenerateIdentity(); // post-quantum hybrid; Age.GenerateClassicalIdentity() for older age
        Console.WriteLine(identity);
        Console.WriteLine(recipient);
        break;
    case "encrypt":
        File.WriteAllBytes(args[1] + ".age", Age.Encrypt(File.ReadAllBytes(args[1]), args[2]));
        break;
    case "decrypt":
        File.WriteAllBytes(args[1].EndsWith(".age") ? args[1][..^4] : args[1] + ".out", Age.Decrypt(File.ReadAllBytes(args[1]), File.ReadAllText(args[2])));
        break;
    case "encrypt-pass":
        File.WriteAllBytes(args[1] + ".age", Age.EncryptWithPassphrase(File.ReadAllBytes(args[1]), args[2]));
        break;
    case "decrypt-pass":
        File.WriteAllBytes(args[1].EndsWith(".age") ? args[1][..^4] : args[1] + ".out", Age.DecryptWithPassphrase(File.ReadAllBytes(args[1]), args[2]));
        break;
}
