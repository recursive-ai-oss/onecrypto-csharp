#:project ../src/OneCrypto.Files/OneCrypto.Files.csproj

// Task 2 (SSHSIG and minisign lines): sign and verify a detached signature.
//   dotnet run samples/02b-detached-ssh-minisign.cs -- ssh-sign <openssh-private-key> <file>            writes <file>.sig
//   dotnet run samples/02b-detached-ssh-minisign.cs -- ssh-verify <allowed_signers> <identity> <file>     checks <file>.sig, namespace "file"
//   dotnet run samples/02b-detached-ssh-minisign.cs -- minisign-verify <minisign.pub> <file>             checks <file>.minisig
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Files;

byte[] data = File.ReadAllBytes(args[^1]);
switch (args[0])
{
    case "ssh-sign":
        File.WriteAllText(args[^1] + ".sig", Ssh.Sign(File.ReadAllText(args[1]), "file", data));
        return 0;
    case "ssh-verify":
        SshSigVerification s = Ssh.Verify(File.ReadAllText(args[^1] + ".sig"), data, File.ReadAllText(args[1]), args[2], "file");
        Console.WriteLine(s.IsValid ? "valid" : "invalid: " + s.Reason);
        return s.IsValid ? 0 : 1;
    default:
        MinisignVerification m = Minisign.Verify(File.ReadAllText(args[1]), File.ReadAllText(args[^1] + ".minisig"), data);
        Console.WriteLine(m.IsValid ? "valid: " + m.TrustedComment : "invalid: " + m.Reason);
        return m.IsValid ? 0 : 1;
}
