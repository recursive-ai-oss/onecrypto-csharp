using Android.App;
using Android.OS;
using Android.Util;
using OneCrypto.Smoke;

namespace OneCrypto.AndroidSmoke;

/// <summary>
/// Runs the phone smoke on a background thread with a large stack (the post-quantum signatures keep big buffers on it) and writes each
/// line to logcat under the tag <c>OneCrypto</c>. The last line is <c>SMOKE-RESULT PASS</c> or <c>SMOKE-RESULT FAIL</c>.
/// </summary>
[Activity(Label = "OneCrypto smoke", MainLauncher = true)]
public sealed class MainActivity : Activity
{
    private const string Tag = "OneCrypto";

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        var thread = new Thread(Run, 32 * 1024 * 1024);
        thread.Start();
    }

    private void Run()
    {
        try
        {
            using var writer = new LogcatWriter();
            MobileSmoke.RunAll(writer);
        }
        catch (Exception e)
        {
            Log.Error(Tag, "SMOKE-RESULT FAIL " + e);
        }
    }

    /// <summary>Splits what the smoke writes into lines and sends each to logcat.</summary>
    private sealed class LogcatWriter : TextWriter
    {
        private readonly System.Text.StringBuilder _line = new();

        public override System.Text.Encoding Encoding => System.Text.Encoding.UTF8;

        public override void Write(char value)
        {
            if (value == '\n')
            {
                // logcat drops empty messages; a marker keeps blank lines so the availability section stays byte-identical.
                Log.Info(Tag, _line.Length == 0 ? "<blank>" : _line.ToString());
                _line.Clear();
            }
            else if (value != '\r')
            {
                _line.Append(value);
            }
        }

        public override void Flush()
        {
            if (_line.Length > 0)
            {
                Log.Info(Tag, _line.ToString());
                _line.Clear();
            }
        }

        protected override void Dispose(bool disposing)
        {
            Flush();
            base.Dispose(disposing);
        }
    }
}
