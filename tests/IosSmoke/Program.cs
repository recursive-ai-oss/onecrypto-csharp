using Foundation;
using OneCrypto.Smoke;
using UIKit;

namespace OneCrypto.IosSmoke;

/// <summary>
/// Starts an application that runs the phone smoke on a background thread with a large stack (the post-quantum signatures keep big
/// buffers on it), prints every line to the console and exits with 0 on <c>SMOKE-RESULT PASS</c> and 1 otherwise.
/// </summary>
public static class Program
{
    public static void Main(string[] args) => UIApplication.Main(args, null, typeof(AppDelegate));
}

[Register("AppDelegate")]
public sealed class AppDelegate : UIApplicationDelegate
{
    public override bool FinishedLaunching(UIApplication application, NSDictionary? launchOptions)
    {
        var thread = new Thread(Run, 32 * 1024 * 1024);
        thread.Start();
        return true;
    }

    private static void Run()
    {
        int code = 1;
        try
        {
            TextWriter console = Console.Out;
            code = MobileSmoke.RunAll(console) ? 0 : 1;
            console.Flush();
        }
        catch (Exception e)
        {
            Console.WriteLine("SMOKE-RESULT FAIL " + e);
        }

        Environment.Exit(code);
    }
}
