using System.Diagnostics;
using System.Globalization;

namespace OneCrypto.Timing;

/// <summary>
/// Controls with a small extra cost planted in the fixed class, to show how small a difference a run can see on the machine it
/// runs on. The work is a chain of dependent multiplications; the fixed class does a few more of them. Every one of these must be
/// flagged. Run one with <c>timing run planted/short-4ns</c>.
/// </summary>
internal static class PlantedLeakTargets
{
    public static IEnumerable<TimingTarget> Targets() =>
    [
        // About as long as the symmetric-cipher targets (1 us).
        new Target("short-1ns", 1_000, 1),
        new Target("short-4ns", 1_000, 4),
        new Target("short-16ns", 1_000, 16),

        // About as long as a finite-field Diffie-Hellman agreement or a sntrup761 inversion (2 ms).
        new Target("long-10us", 2_000_000, 10_000),
        new Target("long-40us", 2_000_000, 40_000),
    ];

    private sealed class Target(string operation, double baseNs, double extraNs) : TimingTarget
    {
        private int _base;
        private int _extra;
        private int[] _turns = [];
        private ulong _sink;

        public override string Primitive => "planted";

        public override string Operation => operation;

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            if (_base == 0)
            {
                Calibrate();
            }

            if (_turns.Length < classes.Length)
            {
                _turns = new int[classes.Length];
            }

            // The loop count is picked by arithmetic, so the only difference between the classes is how long the loop runs.
            for (int i = 0; i < classes.Length; i++)
            {
                _turns[i] = _base + (_extra * (1 - (int)classes[i]));
            }
        }

        public override void Run(int index) => _sink = Chain(_sink, _turns[index]);

        private static ulong Chain(ulong x, int turns)
        {
            for (int i = 0; i < turns; i++)
            {
                x = (x * 0x2545F4914F6CDD1DUL) + 1;
            }

            return x;
        }

        private void Calibrate()
        {
            const int Turns = 20_000_000;
            double best = double.MaxValue;
            for (int round = 0; round < 5; round++)
            {
                long start = Stopwatch.GetTimestamp();
                _sink = Chain(_sink, Turns);
                best = Math.Min(best, Stopwatch.GetElapsedTime(start).TotalNanoseconds / Turns);
            }

            _base = Math.Max(1, (int)Math.Round(baseNs / best));
            _extra = Math.Max(1, (int)Math.Round(extraNs / best));
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"planted/{operation}: {best:F3} ns a turn, {_base} turns, {_extra} extra ({_extra * best:F2} ns)"));
        }
    }
}
