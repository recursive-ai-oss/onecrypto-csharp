#!/usr/bin/env python3
"""The timing targets on a Linux machine that is shared with other work, pinned to one thread, inside a time limit.

  tools/timing-shared.py <outdir> [--n N] [--long-n N] [--minutes M] [--only Primitive/operation] [--passes P] [--no-vectors]

Run from anywhere, with the .NET 10 SDK on PATH. The process under test is pinned to one hardware thread of the physical core that
is least busy at the start; nothing reserves that core, so the use of both of its threads is recorded for every target, with the
part that was ours. Results from such a run are not publishable ones (docs/timing.md).

Each pass runs the self-check and the planted small leaks, then every target with its A/A control next to it, then the controls
again. Targets that would not fit in the time left are skipped and listed. <outdir>/results.tsv gets a line as each finishes,
<outdir>/not-measured.txt what is still missing. The scalar-against-vector figures come last, if time is left.
--only runs one target with the targets grouped with it, between the controls.
Exit code 1 when a target of the library (not a planted control) reached |t| 4.5.
"""
import argparse, json, os, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (target, seconds it took for 200,000 measurements on an Apple M2; only used to decide what still fits). Each inner list stays
# together: a target and its controls. Cheapest first, so that a pass cut short loses as few targets as possible.
def groups():
    out = []
    for primitive in ("ChaCha20", "Poly1305", "AES-CTR"):
        data, key = {"Poly1305": ("tag-data-1000B", "tag-key-1000B")}.get(primitive, ("xor-data-1000B", "xor-key-1000B"))
        out.append([(f"{primitive}/{data}", 5), (f"{primitive}/control-{data}", 5), (f"{primitive}/pair-{data}", 5)])
        out.append([(f"{primitive}/{key}", 5), (f"{primitive}/control-{key}", 5)])
    for data in ("umac64-data-1000B", "umac128-data-5000B"):
        out.append([(f"UMAC/{data}", 3), (f"UMAC/control-{data}", 3), (f"UMAC/pair-{data}", 3)])
    for step in ("poly64-step-x100", "poly128-step-x100"):
        out.append([(f"UMAC/{step}", 3), (f"UMAC/pair-{step}", 3)])
    for key in ("umac64-key-1000B", "umac128-key-5000B"):
        out.append([(f"UMAC/{key}", 3), (f"UMAC/control-{key}", 3)])
    out.append([("sntrup761/sort", 26)])
    out.append([("sntrup761/encapsulate-input", 50)])
    out.append([("sntrup761/decapsulate-key", 98), ("sntrup761/control-decapsulate-key", 97)])
    out.append([("sntrup761/decapsulate-valid-vs-invalid", 91)])
    out.append([("sntrup761/invert-mod-3", 346)])
    out.append([("sntrup761/invert-mod-q", 447)])
    out.append([("FFDH/agree-2048", 441), ("FFDH/agree-2048-control", 441), ("FFDH/agree-2048-sparse", 441)])
    out.append([("sntrup761/keygen", 805)])
    return out

SHORT = [("planted/short-1ns", 4), ("planted/short-4ns", 4), ("planted/short-16ns", 4)]
LONG = [("planted/long-10us", 45), ("planted/long-40us", 45)]  # at --long-n
CONTROL_SECONDS = 20 + sum(s for _, s in SHORT + LONG)


def cpu_ticks():
    ticks = {}
    with open("/proc/stat") as f:
        for line in f:
            if line.startswith("cpu") and line[3].isdigit():
                name, *v = line.split()
                v = [int(x) for x in v[:8]]
                ticks[int(name[3:])] = (sum(v) - v[3] - v[4], sum(v))  # busy (not idle, not iowait), all
    return ticks


def busy(before, after, cpu):
    total = after[cpu][1] - before[cpu][1]
    return 100.0 * (after[cpu][0] - before[cpu][0]) / total if total else 0.0


def siblings(cpu):
    with open(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list") as f:
        text = f.read().strip()
    cpus = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        cpus += range(int(first), int(last or first) + 1)
    return tuple(cpus)


def choose_thread():
    allowed = os.sched_getaffinity(0)
    before = cpu_ticks()
    time.sleep(10)
    after = cpu_ticks()
    cores = sorted({siblings(c) for c in allowed}, key=lambda core: (sum(busy(before, after, c) for c in core), core))
    core = cores[0]
    thread = min((c for c in core if c in allowed), key=lambda c: (busy(before, after, c), c))
    return thread, core, {c: round(busy(before, after, c), 1) for c in core}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("--n", type=int, default=200_000)
    p.add_argument("--long-n", type=int, default=20_000)
    p.add_argument("--minutes", type=float, default=112)
    p.add_argument("--passes", type=int, default=2)
    p.add_argument("--only")
    p.add_argument("--no-vectors", action="store_true")
    a = p.parse_args()
    start = time.monotonic()
    deadline = start + a.minutes * 60
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    chosen = groups()
    if a.only:
        chosen = [g for g in chosen if a.only in [name for name, _ in g]]
        if not chosen:
            sys.exit(f"no such target: {a.only}")

    env = dict(os.environ, DOTNET_TieredCompilation="0", DOTNET_TieredPGO="0", DOTNET_ReadyToRun="0")
    bin_dir = os.path.join(ROOT, ".cache", "timing-shared")
    project = os.path.join(ROOT, "tests", "Timing", "OneCrypto.Timing.csproj")
    subprocess.run(["dotnet", "build", "-c", "Release", project, "-o", bin_dir, "-v", "quiet", "-clp:NoSummary"], check=True, cwd=ROOT)
    dll = os.path.join(bin_dir, "OneCrypto.Timing.dll")
    listed = subprocess.run(["dotnet", dll, "list"], check=True, capture_output=True, text=True).stdout.split()
    missing = [name for g in chosen for name, _ in g if name not in listed] + [name for name, _ in SHORT + LONG if name not in listed]
    if missing:
        sys.exit(f"the harness has no target {missing}")

    thread, core, at_start = choose_thread()
    with open("/proc/cpuinfo") as f:
        model = next((l.split(":", 1)[1].strip() for l in f if l.startswith("model name")), "unknown")
    machine = {"cpu": model, "cpus": os.cpu_count(), "core_threads": core, "pinned_thread": thread, "busy_at_start": at_start,
               "n": a.n, "long_n": a.long_n, "minutes": a.minutes, "shared_machine": True}
    with open(os.path.join(out, "machine.json"), "w") as f:
        json.dump(machine, f, indent=2)
    print(f"pinned to cpu {thread} of core {core}; busy at start {at_start}", flush=True)

    plan = []
    for number in range(1, a.passes + 1):
        plan += [(number, "selfcheck", 20, a.n)] + [(number, n, s, a.n) for n, s in SHORT] + [(number, n, s, a.long_n) for n, s in LONG]
        plan += [(number, name, seconds, a.n) for g in chosen for name, seconds in g]
        plan += [(number, "selfcheck@end", 20, a.n)] + [(number, n + "@end", s, a.n) for n, s in SHORT] + [(number, n + "@end", s, a.long_n) for n, s in LONG]

    remaining = [f"pass {number} {name}" for number, name, _, _ in plan]

    def save_remaining():
        with open(os.path.join(out, "not-measured.txt"), "w") as f:
            f.write("".join(line + "\n" for line in remaining))

    save_remaining()
    results = os.path.join(out, "results.tsv")
    columns = ["pass", "target", "n", "max_t", "verdict", "diff_ns", "detectable_ns", "detectable_pct", "cropped_mean_ns", "seconds",
               "busy_thread_pct", "ours_pct", "others_thread_pct", "busy_sibling_pct", "load1"]
    with open(results, "w") as f:
        f.write("\t".join(columns) + "\n")

    over = []
    spent = estimated = 0.0
    sibling = [c for c in core if c != thread]
    for number, name, seconds, n in plan:
        target = name.removesuffix("@end")
        control = target == "selfcheck" or target.startswith("planted/")
        fixed_cost = target.startswith("planted/long")
        expect = seconds if fixed_cost else 4 + seconds * n / 200_000
        ratio = spent / estimated if estimated > 60 else 1.0
        # The closing controls of a pass keep their time.
        reserve = 0 if control else CONTROL_SECONDS * max(1.0, ratio)
        left = deadline - time.monotonic()
        if expect * ratio + reserve > left:
            print(f"skip pass {number} {name}: needs about {expect * ratio:.0f} s, {left:.0f} s left", flush=True)
            continue

        stem = os.path.join(out, f"pass{number}-{name.replace('/', '-')}")
        command = ["dotnet", dll] + (["selfcheck"] if target == "selfcheck" else ["run", target]) + ["--n", str(n), "--out", stem + ".json"]
        before, began = cpu_ticks(), time.monotonic()
        with open(stem + ".log", "w") as log:
            child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env, preexec_fn=lambda: os.sched_setaffinity(0, {thread}))
            timer_end = began + left
            while True:
                pid, status, usage = os.wait4(child.pid, os.WNOHANG)
                if pid:
                    break
                if time.monotonic() > timer_end:
                    child.kill()
                    pid, status, usage = os.wait4(child.pid, 0)
                    break
                time.sleep(0.2)
            child.returncode = os.waitstatus_to_exitcode(status)
        wall = time.monotonic() - began
        after = cpu_ticks()
        if not os.path.exists(stem + ".json"):
            print(f"not measured: pass {number} {name} (exit {child.returncode} after {wall:.0f} s, see {os.path.basename(stem)}.log)", flush=True)
            continue

        if not fixed_cost:
            spent, estimated = spent + wall, estimated + expect
        ours = 100.0 * (usage.ru_utime + usage.ru_stime) / wall
        on_thread = busy(before, after, thread)
        usage_columns = [f"{wall:.0f}", f"{on_thread:.1f}", f"{ours:.1f}", f"{max(0.0, on_thread - ours):.1f}",
                         f"{busy(before, after, sibling[0]):.1f}" if sibling else "", f"{os.getloadavg()[0]:.1f}"]
        with open(stem + ".json") as f:
            for r in json.load(f)["results"]:
                label = f"{r['primitive']}/{r['operation']}" + ("@end" if name.endswith("@end") else "")
                mean = r["croppedMeanNs"]
                row = [str(number), label, str(r["measurements"]), f"{r['maxAbsT']:.2f}", r["verdict"],
                       f"{r['croppedDifferenceNs']:.2f}", f"{r['detectableNs']:.3f}",
                       f"{100 * r['detectableNs'] / mean:.4f}" if mean else "", f"{mean:.1f}"] + usage_columns
                with open(results, "a") as t:
                    t.write("\t".join(row) + "\n")
                print(" ".join(row[:5]) + f" diff={row[5]}ns detectable={row[6]}ns ({row[7]}%) {row[9]}s others={row[12]}% sibling={row[13]}%", flush=True)
                if not control and r["verdict"] == "leak":
                    over.append(f"pass {number} {label} |t|={r['maxAbsT']:.2f}")
                    print(f"OVER 4.5: {over[-1]}", flush=True)
        remaining.remove(f"pass {number} {name}")
        save_remaining()

    if not a.no_vectors and not a.only:
        left = deadline - time.monotonic()
        if left < 360:
            print(f"vector figures not measured: {left:.0f} s left", flush=True)
        else:
            vectors = os.path.join(out, "vectors")
            # Built before pinning; the script's own build then has nothing to do.
            subprocess.run(["dotnet", "build", "-c", "Release", os.path.join(ROOT, "bench", "OneCrypto.Benchmarks", "OneCrypto.Benchmarks.csproj"),
                            "-o", os.path.join(ROOT, ".cache", "vector-figures"), "-v", "quiet", "-clp:NoSummary"], check=True, cwd=ROOT)
            try:
                with open(os.path.join(out, "vectors.log"), "w") as log:
                    subprocess.run(["bash", os.path.join(ROOT, "tools", "vector-figures.sh"), os.path.relpath(vectors, ROOT)], stdout=log,
                                   stderr=subprocess.STDOUT, env=dict(env, PERF_NO_WQ="1", PERF_CLASS="heavy"), check=True, cwd=ROOT,
                                   timeout=deadline - time.monotonic(), preexec_fn=lambda: os.sched_setaffinity(0, {thread}))
                print("vector figures: done, on a shared machine", flush=True)
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
                print(f"vector figures not complete: {type(e).__name__}", flush=True)

    print(f"elapsed {time.monotonic() - start:.0f} s; not measured: {len(remaining)}; over 4.5: {over or 'none'}", flush=True)
    for line in remaining:
        print("  not measured: " + line, flush=True)
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main())
