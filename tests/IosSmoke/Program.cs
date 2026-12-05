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
    public static void Main(string[] args)
    {
        Console.WriteLine("SMOKE-START");

        // Started here rather than from the application delegate: the smoke needs no user interface, and newer iOS releases can end an
        // app that has no scene before it reaches the delegate.
        new Thread(SmokeApplication.Run, 32 * 1024 * 1024).Start();
        UIApplication.Main(args, null, typeof(SmokeApplication));
    }
}

[Register("SmokeApplication")]
public sealed class SmokeApplication : UIApplicationDelegate
{
    public override bool FinishedLaunching(UIApplication application, NSDictionary? launchOptions)
    {
        NSProcessInfo.ProcessInfo.BeginActivity(NSActivityOptions.UserInitiated, "phone smoke");
        return true;
    }

    internal static void Run()
    {
        int code = 1;
        try
        {
            // The app's standard output is not reachable from outside the simulator, so the result goes to a file in the app's Documents
            // folder as well, which the run script reads.
            string file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "smoke.log");
            using var log = new StreamWriter(file, append: false) { AutoFlush = true };
            using var both = new TeeWriter(log, Console.Out);
            code = MobileSmoke.RunAll(both) ? 0 : 1;
        }
        catch (Exception e)
        {
            Console.WriteLine("SMOKE-RESULT FAIL " + e);
        }

        Environment.Exit(code);
    }
}

/// <summary>
/// A foreground window keeps the app active. Without a scene iOS suspends the process shortly after launch, which freezes the smoke
/// thread at an arbitrary point (it looks like a hang in whichever step is running).
/// </summary>
[Register("SmokeScene")]
public sealed class SmokeScene : UIResponder, IUIWindowSceneDelegate
{
    [Export("window")]
    public UIWindow? Window { get; set; }

    [Export("scene:willConnectToSession:options:")]
    public void WillConnect(UIScene scene, UISceneSession session, UISceneConnectionOptions connectionOptions)
    {
        if (scene is UIWindowScene windowScene)
        {
            Window = new UIWindow(windowScene) { RootViewController = new UIViewController() };
            Window.MakeKeyAndVisible();
        }
    }
}

/// <summary>Writes to two writers.</summary>
internal sealed class TeeWriter(TextWriter first, TextWriter second) : TextWriter
{
    public override System.Text.Encoding Encoding => first.Encoding;

    public override void Write(char value)
    {
        first.Write(value);
        second.Write(value);
    }

    public override void Flush()
    {
        first.Flush();
        second.Flush();
    }
}
