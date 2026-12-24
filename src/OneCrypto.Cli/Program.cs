using RecursiveAI.OneCrypto.Cli.Sop;

namespace RecursiveAI.OneCrypto.Cli;

/// <summary>The <c>onecrypto</c> tool. <c>onecrypto sop ...</c> is the Stateless OpenPGP interface; <c>onecrypto pgp authenticate</c> runs the web of trust; <c>onecrypto scan</c> inventories cryptography and writes a CycloneDX CBOM and a fix list; the <c>inspect</c> and convenience verbs are added as the libraries they sit on arrive.</summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            return Run(args);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            // The last resort: whatever no command answered for is said in one line.
            Console.Error.WriteLine($"onecrypto: {e.Message}");
            return 1;
        }
    }

    private static int Run(string[] args)
    {
        if (SopHelp.IsHelpRequest(args))
        {
            Console.Out.Write(SopHelp.ForTool());
            return 0;
        }

        if (args.Length > 0 && args[0] is "sop" or "sopv")
        {
            using Stream stdin = Console.OpenStandardInput();
            using Stream stdout = Console.OpenStandardOutput();
            var io = new SopIo(stdin, stdout, Console.Error, Environment.GetEnvironmentVariable);
            return SopApp.Run(args[1..], io, sopvOnly: args[0] == "sopv");
        }

        if (args.Length > 1 && args[0] == "pgp" && args[1] == "authenticate")
        {
            return PgpAuthenticate.Run(args[2..], Console.Out, Console.Error);
        }

        if (args.Length > 0 && args[0] == "scan")
        {
            return Scan.ScanCommand.Run(args[1..], Console.Out, Console.Error);
        }

        if (args.Length > 0 && args[0] == "fix")
        {
            return Fixes.FixCommand.Run(args[1..], Console.Out, Console.Error);
        }

        Console.Error.WriteLine(args.Length == 0
            ? "onecrypto: no command given. Run 'onecrypto --help' for the commands."
            : $"onecrypto: unknown command '{args[0]}'. Run 'onecrypto --help' for the commands.");
        return 2;
    }
}
