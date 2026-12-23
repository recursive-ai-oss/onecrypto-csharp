# Timing tests

Constant-time evidence for secret-handling code, in the style of Reparaz, Balasch and Verbauwhede, "Dude, is my code constant
time?" (DATE 2017). Project: `tests/Timing`. Runner: `tools/timing.sh`.

## Method

- Two input classes: a fixed secret and a fresh random secret per call (key-secret targets: see "Key-secret targets"). The class sequence is drawn from the CSPRNG before
  the run, so calls interleave at random.
- Each call is timed with `Stopwatch.GetTimestamp`. Inputs are prepared in batches outside the timed region; the timed region
  allocates nothing. A warm-up of at least half a second runs first so tiered compilation has settled; the runner also sets
  `DOTNET_TieredCompilation=0`, `DOTNET_TieredPGO=0` and `DOTNET_ReadyToRun=0` for full-opt JIT.
- The analysis runs Welch's t-test on the raw data and on 100 percentile crops (the k-th keeps the fastest
  1 − 0.5^(10(k+1)/100) of the calls), and reports the largest |t| and which crop gave it.
- Verdict: max |t| < 4.5 passes; anything else is reported as a leak.
- Presets: `short` (200 000 calls) for gating merges, `full` (5 000 000) for milestones, `--n` to choose.
- Timing runs are meaningless on a loaded machine. Publishable runs are exclusive benchmark jobs (`PERF_CLASS=bench`); day-to-day runs are indicative heavy jobs.
  `tools/perf-run.sh` also records CPU, cores and load before, during and after.

## Writing a target

Add a file under `tests/Timing/` with a static method returning your targets, and add it to the list in `Targets.cs`.
For one secret byte string going into one call:

```csharp
TimingTarget.FromBytes("X25519", "scalar-multiply", 32, secret => s_sink ^= Run(secret));
```

For anything with more structure, subclass `TimingTarget`: `Prepare` builds the inputs for a batch from the class sequence
(fixed secret or fresh random one), `Run(i)` is the timed call and must not allocate. Keep the result in a field so the JIT
cannot remove the call.

## Self-check

`timing selfcheck` runs an early-exit byte compare (must be flagged) and `CryptographicOperations.FixedTimeEquals` (must
pass). It is the proof that the harness sees leaks on the machine it runs on.

## Results and publishable runs

`tools/timing.sh <outdir> …` writes `timing.json`, `machine.txt`, `load.log` and `publishable.txt` under `<outdir>` (relative
to the repository root). A run is marked `publishable: NO` when it was not class `bench`, or when, on Linux, the share of all CPUs that were busy (sampled from `/proc/stat` every 5 s, iowait counted idle) averaged more
than 8% or any one sample exceeded 15% (`PERF_MAX_BUSY`, `PERF_MAX_BUSY_SAMPLE`), or on macOS when the CPU was less than 90% idle just
before it. The load average is recorded beside each sample but does not decide: it also counts processes waiting on disk, so on a
32-thread host a quiet machine can show a load of 4 to 6. The limits leave room for the run's own thread (one busy thread of 32 is
3.1%) and a few helpers; a sample over the limit also logs the busiest processes outside the run (`others:` lines in `load.log`) so a
busy slot can be explained. Only publishable runs count as evidence.

## Runs on a shared machine

`tools/timing-shared.py <outdir>` runs the ChaCha20, Poly1305, AES-CTR, UMAC, sntrup761 and Diffie-Hellman (2048-bit) targets on a
Linux machine that is doing other work. Such a run is **not a publishable one** and is reported as what it is.

- The process under test is pinned to one hardware thread of the physical core that is least busy at the start. Nothing reserves
  that core, so for every target the use of both its threads is recorded, with the part that was ours.
- Planted leaks run at the start and end of every pass beside the self-check (`tests/Timing/PlantedLeakTargets.cs`): 1, 4 and
  16 ns added to the fixed class of a 1 us operation, and 10 and 40 us added to that of a 2 ms one (the last two at 20,000
  measurements). They show what the run could see. If they go unseen, the run has measured nothing.
- Every target reports its detectable size, `4.5 * sqrt(var0 / n0 + var1 / n1)`: the difference of class means that would have
  reached the limit with the spread measured, over the calls no slower than the 90th percentile of all calls; in ns and as a share
  of the mean of those calls. The verdict takes the largest |t| over many crops, so this describes the run's sensitivity and does
  not bound it.
- The run stops inside its time limit and lists what it did not measure.

## Key-secret targets

When the secret is a key, the cost of building the key object (schedule, tables, pinned buffers) is not what is under test, but
the object's memory is what the operation reads. A first design kept a pool of 128 objects holding the fixed key and 128 holding
distinct random keys, and drew from them. It could not be made reliable: the A/A control flagged on x64, and on Apple M2
the Camellia and AES-KW key kinds flagged at |t| 8 to 15 (mean difference about 0.1 percent) while their controls passed.
Pool objects of one class differ from the other in more than the key (identical schedules in 128 places against 128 different
ones, placement, cache footprint), so a flag could not be attributed to the key.

The current design keeps everything but the key value equal:

- **One fresh key object per call, built in an untimed hook.** `TimingTarget.Before(i)` runs right before each timed `Run(i)`.
  A key target disposes the previous object, fills one reusable key buffer, builds a new object from it (and, for the AEADs and
  AES-KW, the message under that key), and `Run` only decrypts, encrypts or unwraps. Both classes therefore allocate the same
  objects in the same pattern, run the same constructor, and time a call on an object that was built a moment ago.
- **The class selects the key bytes with a mask, not a branch.** `FillKey` draws fresh random bytes for every call and then
  blends the fixed key over them with an all-ones or all-zero byte mask. Both classes execute the same instructions and branch
  history before the timed call. An earlier version copied the fixed key with an `if` for the fixed class only; with that,
  Twofish-128 decrypt-key on Apple M2 flagged in three of four runs (|t| 3.2 to 6.3; the sign of the mean difference changed
  with each run's fixed key) while its control stayed at or below 2.9, and the flags were gone once the branch became a mask.
- **An A/A control per key target.** The control uses the same code with the mask forced to zero, so both classes are fresh
  random keys. A key kind counts only if its control passes; a flagging control means the host, not the code, and the run is
  repeated.
- ChaCha20-Poly1305 uses the same hook and mask (one reusable key buffer). The curves take a fresh random scalar or seed per call
  in the random class and have no object to rebuild, so they have no control.

`tools/timing-keys.sh <outdir> [N]` runs the key-secret targets. `TIMING_ONLY=key` keeps only the key-related operations;
`TIMING_PRIMITIVES` chooses primitives, or `Primitive/operation` entries. Blowfish builds its key object in 0.5 to 1.3 ms, so each of
its targets takes 15 to 25 minutes at N = 1,000,000 and runs as its own job.

## Groups for stage-close runs

`tools/timing-groups.sh run <group> <outdir> [N]` runs one group of key-secret and glue targets through the queue (an indicative heavy
job; `PERF_CLASS=bench` for a publishable exclusive run, 20 minute limit). `list` prints the groups. Every group fits a 20 minute slot
on both reference machines; N is 1,000,000 calls per target except where noted. Blowfish builds a key object in 0.5 to 1.4 ms, so its four
targets run as two independent halves of 500,000 calls each (suffix `-1`, `-2`), and both halves must pass. The RSA PKESK target is a
platform residual with no timing claim and costs 2.7 ms a call on arm64, so it runs at 300,000.

Measured wall time per group (build excluded), indicative heavy jobs on a shared host: x64 Ryzen 9 7950X3D, 1-minute load 7 to 18,
mean CPU busy 33 to 41%; arm64 Apple M2, 65 to 85% idle at start.

| Group | Members | N | x64 | arm64 |
|---|---|---|---|---|
| `small-and-glue` | Camellia-128/256, CAST5, IDEA, Twofish-128/256, AES-OCB/EAX/KW, ChaCha20-Poly1305, OpenPgpSessionKey (five checksum targets), OpenPgpSecretKeyUnlock, CmsCbc | 1M | 6.7 min | 5.2 min |
| `curves` | Ed25519, Ed448, X25519, X448 | 1M | 9.7 min | 8.5 min |
| `glue-pkesk-rsa` | OpenPgpSessionKey/pkesk-rsa (no claim) | 300k | 3.3 min | 15.6 min |
| `blowfish-dk-1`, `-2` | Blowfish decrypt-key | 500k | 4.9, 5.0 min | 11.1, 11.1 min |
| `blowfish-ck-1`, `-2` | Blowfish control-decrypt-key | 500k | 4.7, 4.8 min | 11.1, 11.1 min |
| `blowfish-ks-1`, `-2` | Blowfish key-setup | 500k | 5.0, 5.0 min | 10.8, 11.1 min |
| `blowfish-cks-1`, `-2` | Blowfish control-key-setup, decrypt-data | 500k | 5.0, 5.2 min | 11.2, 11.2 min |

The longest slot is 15.6 min (arm64, RSA PKESK). Running them all end to end takes about 64 min on x64 and 2 h 10 min on arm64.

## Twofish key setup on x64: no constant-time claim, investigation open

The 0.3-close run flagged Twofish-128 key-setup (6.79) and Twofish-256 decrypt-key (12.72) on x64; the other Twofish targets and the
controls passed. What the follow-up runs show (N = 1,000,000 each; indicative, shared host):

- **Twofish-256 decrypt-key does not reproduce.** Max |t| over eight runs with the current harness is 2.97 (Twofish-128: 3.70) and
  1.46 to 2.97 in the other runs; the data and control targets also pass everywhere. The single 12.72 was a noisy shared-host run.
- **Key-setup flags on x64 only, and not consistently.** Fixed key against random keys: Twofish-128 flagged in 2 of 5 and 2 of 8
  runs (max 9.29), Twofish-256 in 2 of 5 and 0 of 8 (max 5.05). The A/A control (random keys in both classes) never flagged (0 of 26, max 3.30).
  arm64: 0 of 21 flagged (max 3.54), controls 0 of 21.
- **The JIT output has nothing key-dependent.** `DOTNET_JitDisasm` of `TwofishEngine..ctor`, `ReedSolomon` and `H` (full opts, x64): every
  conditional jump tests a loop counter, a span bound or a key length; the GF(2^8) multiply is `shrx`, `neg`, `and`, `xor`.
- **Two further controls.** `pair-key-setup` times two different keys, each repeated in its own class. On x64 it flagged in 5 of 8 runs
  for each of Twofish-128 and Twofish-256 (max 15.76), so a repeated constant differs from another repeated constant, not only from random keys. `lowbits-key-setup` times keys
  with every byte 0 or 1 against uniformly random keys, with no key repeated: 0 of 16 flagged (max 4.08), arm64 0 of 16.

What this settles and what it does not: no flag appears when no key repeats, and the code has no key-dependent branch or index, which
points at an effect of presenting the same bytes again and again to the timed constructor rather than at the key's value. But the pair
control shows that effect differs from one constant to another, and a key-dependent time would look the same, so the cause is not
isolated. Twofish key setup therefore carries **no constant-time claim on x64** until it is resolved. Twofish decrypt (data and key kinds) passes and is claimed as before.

Machines: x64 AMD Ryzen 9 7950X3D, .NET 10.0.402; arm64 Apple M2, .NET 10.0.403. The first x64 run used the earlier key-setup harness (Twofish-128 decrypt-key 1.39, key-setup 2.56, control 1.62; Twofish-256 1.49, 3.93, 2.19, all passing). One Ed448 sign flag (6.18) on arm64, taken while other jobs loaded the machine, did not repeat in two quiet runs (1.50, 1.35).

## x64 follow-up: causes of the five release-run flags (indicative)

Five targets flagged on x64 only in the 0.3 release runs. Each was repeated on x64 (AMD Ryzen 9 7950X3D, 2 reserved cores, .NET 10.0.402,
N = 1,000,000 per run, indicative heavy jobs) and on arm64 (Apple M2). What each one turned out to be:

- **Key setup of Camellia-128 and Twofish (the lowbits, pair and pair-swapped controls): the platform's wipe, not the key schedule.**
  The timed call used to build the key object and dispose it, and disposing zeroes key-derived words with `CryptographicOperations.ZeroMemory`.
  A controlled bisection (skipping parts of the schedule, the decrypt-key derivation, the vector tables and the wipe in turn, 6 to 8 runs each)
  removed the Camellia-128 lowbits flag (|t| 4 to 7 in 6 of 6 runs) only when the wipe was skipped (1.35 to 2.50, 6 of 6 pass). A target with no
  cipher in it, `Wipe/zero-416B-lowbits` (the platform's zeroing of a 416-byte pinned buffer filled with 0/1 bytes against uniform bytes),
  flagged on x64 in 8 of 8 runs (3.41 to 15.20) and the same with uniform bytes in both classes never did (max 2.00); on arm64 it
  does not flag in 6 runs. Controls without any cipher (a SHA-256 of the key, and a vector-instruction mix with a masked GF(2^8) multiply) passed
  everything (|t| < 3.4 over 8 and 6 runs), so the key-setup instructions are not what differs. The harness now disposes the previous
  object in the untimed `Before` hook, so the timed call is the key schedule alone. After the change, over 8 runs: Camellia-128 key-setup,
  pair, pair-swapped and lowbits max |t| 3.25, 3.07, 2.71 and 2.88; Twofish-128 and Twofish-256 key-setup, pair, pair-swapped and lowbits max 3.86;
  arm64 (6 runs) max 3.50. The wipe's own timing on x64 depends on the bytes it overwrites; that is a property of the platform's memset on this
  processor, reported by the `Wipe/*` targets (flags expected on x64, not claimed) and not something the library can change while it
  still has to zero its key material.
- **ChaCha20-Poly1305 encrypt data (managed fallback): ours, fixed.** Bisected by timing the stream XOR and Poly1305 alone (each passed, 12 of 12),
  then together. The cipher wrote its keystream and ciphertext with byte stores that the authenticator then read back with overlapping
  4-byte loads at odd offsets, and on this processor the cost of those partly-forwarded loads depended on the data. Before: 8 of 20
  runs of `encrypt-data-1000B` flagged on x64 (up to 10.74), and the fixed-against-fixed `pair` control flagged in 4 of 12 (up to 34.54), so it was value-dependent but with
  no secret-dependent branch or index. Now the keystream and ciphertext are written as 8-byte words, and Poly1305 reads each block as two 8-byte loads. Output is
  unchanged (RFC 8439 and Wycheproof vector tests, 8 of 8). After, over 12 runs: encrypt-data 3.69 max, pair 2.67, control 2.84, 0 of 12 flagged
  in each. Key-secret ChaCha targets passed in these runs (max 3.04 on arm64, 4.52 in one x64 group run), but the later publishable x64 run flagged two of them and the x64 key-secret claim is withdrawn (see below). arm64 is unchanged (6 runs, max 2.49).
- **IDEA decrypt data: not the cipher.** Over 30 + 20 + 12 x64 runs, `decrypt-data` flagged 5 times (up to 8.40); the A/A control `control-decrypt-data`
  never in 80 runs (max 3.07). The same cipher on sixteen times as many blocks per call (`decrypt-data-x16`), where a data-dependent time would add up, flagged 0 of 20 (max 3.31) and its control
  0 of 20, and the `pair-decrypt-data` (two fixed inputs) flagged twice in 70 (max 8.42, one repeated in both halves), so an input value does not decide it either. The
  differences are 0.1 ns in 340 ns and do not grow with the work. The Mul is masked arithmetic (JIT output has no data-dependent jump). The flag is an effect of repeating one input that
  the fixed class does, not the cipher; the claim target for IDEA data on x64 is `decrypt-data-x16`. arm64: 0 of 6 flagged (max 2.28) for each IDEA data target.
- **Twofish key setup on x64:** same cause as Camellia (the wipe); the `pair-swapped` control (the pair test with the keys' roles exchanged) flagged where the
  pair did not (up to 6.87) before the change, which showed the flag followed the class, not the key.

What changed in the harness: the key-setup targets dispose in the untimed hook; `FromBytes` and the data targets blend the fixed value in with a byte mask, as
the key targets do, so both classes run the same instructions before the timed call; new controls `pair-swapped-key-setup`, `pair-*-data`,
`control-*-data`, the `Wipe/*` targets, and the cipher-free `HashControl`, `VectorControl` and `CamelliaNoAes-128` key setups and `HarnessData`
(SHA-256 and XOR loop) for telling the machine from the code. Every result now also carries the same statistic on each half of the run
(`halves=a/b`), and `replicated` when both halves reach 3.2 (the half-run equivalent of 4.5 for a steady difference); the verdict itself is unchanged (|t| < 4.5
passes). A single flagged run in about a hundred targets is expected from chance: a group run of 102 targets showed three (4.52, 4.83, 5.10; only one replicated within
its run), of which ChaCha `decrypt-wrong-tag-key-100B` and `OpenPgpSecretKeyUnlock` are key-secret targets that were clean in the other runs of this unit. `selfcheck` is unchanged:
leaky 8713 (both halves above 6000) and `FixedTimeEquals` 1.40.

## Results: 0.4 release runs

The `small-and-glue` group (102 targets, N = 1,000,000) was re-run after the changes above as exclusive benchmark jobs.

- **arm64** (Apple M2, .NET 10.0.403, 96.5% idle before the run, publishable): every target passes, max |t| 3.92. Camellia-128 key setup and its
  pair, pair-swapped and lowbits controls 1.66 to 2.01; Twofish-128/256 key setup and controls 1.38 to 2.09; ChaCha20-Poly1305 `encrypt-data-1000B` 1.43;
  IDEA `decrypt-data-x16` 1.83.
- **x64** (AMD Ryzen 9 7950X3D, .NET 10.0.402): three runs, **none publishable**. Each had one 5-second sample above the 15% limit (59.7%, 47.6%,
  58.6%; mean busy 5.8%, 4.0%, 5.6%), in each case a full-core compiler process outside the run. Indicatively, every target touched by the changes
  passed in all three runs (Camellia-128 key setup and controls 1.32 to 2.93, Twofish key setup and controls 1.32 to 3.01, ChaCha20-Poly1305
  `encrypt-data-1000B` 1.29 to 2.36, IDEA `decrypt-data-x16` 2.41 to 3.72). Each run also flagged one or two other targets, a different one each time:
  IDEA `decrypt-data` 6.85 (the target replaced by `decrypt-data-x16`), Twofish-128 `pair-decrypt-data` 18.34, and ChaCha20-Poly1305
  `decrypt-wrong-tag-key-100B` 9.46 and `encrypt-key-1000B` 8.67. These runs are not evidence under the publishability rule, so no claim
  changes on x64; the sporadic flags are kept open for the next quiet publishable runs.
- **x64, fourth run** (publishable: mean CPU busy 3.3%, worst sample 3.9%): 100 of 102 targets pass, including every target touched by the
  changes above. Two ChaCha20-Poly1305 key-secret targets flag, both replicated across halves: `encrypt-key-17B` 6.49 (means 343.8 / 344.0 ns)
  and `decrypt-wrong-tag-key-100B` 8.43 (295.8 / 295.9 ns); the same two flagged in the third (unpublishable) run. Under the rule that every
  publishable run must pass, **the ChaCha20-Poly1305 key-secret claim is withdrawn on x64** and kept on arm64; the five targets above stay
  arm64-only as well, since one publishable run of the group is not the repeat they need. Investigation open. The managed ChaCha20-Poly1305
  is a fallback used only where the platform has no ChaCha20-Poly1305.

## Results: 0.3 release runs (publishable)

Every group of `tools/timing-groups.sh` ran as an exclusive benchmark job that passed the publishability check. x64: AMD Ryzen 9 7950X3D, Linux, .NET 10.0.402, mean CPU busy 3.3–3.5% during each run. arm64: Apple M2, macOS, .NET 10.0.403, at least 95.9% idle before each run. Values are the maximum |t| over the uncropped data and 100 crops; the threshold is 4.5, and **bold** marks a run over it. Blowfish targets ran as two halves of 500,000 (shown a / b), and both must pass. The `small-and-glue` group was run twice more on x64 after its first run flagged; a target is claimed on a machine only when every publishable run of it passes there.

Outcome:

- **Claimed on x64 and arm64:** every target below that is not listed next. This covers Ed25519/Ed448 signing, X25519/X448, Camellia-256, CAST5, Blowfish, Twofish decryption, AES-OCB/EAX/KW, the OpenPGP session-key checksum glue, OpenPGP secret-key unlock and the CMS CBC padding check.
- **Claimed on arm64 only; x64 pending** (causes found and fixed or isolated, see "x64 follow-up"; see "Results: 0.4 release runs"):
  - ChaCha20-Poly1305 key-secret targets (withdrawn on x64 in 0.4: two flags in the publishable 0.4 run);
  - Twofish-128 and -256 key setup (see above);
  - Camellia-128 key setup: the low-bits key control flags in all three x64 runs, with a 5–15 ns difference in about 700 ns, while the fixed-against-random target passes;
  - ChaCha20-Poly1305 encryption with secret data: flags in two of three x64 runs, with a mean difference of at most 1.1 ns in 3 µs;
  - IDEA decryption with secret data: flags in one of three x64 runs, with a 0.1 ns difference.

  None of these code paths has a secret-dependent branch or index. No claim is made on x64 until a publishable x64 run passes.
- **No claim:** the RSA PKCS #1 session-key path (`pkesk-rsa`), a residual in the platform's RSA decryption (below).

| Target | N | x64 | x64 re-runs | arm64 |
|---|---|---|---|---|
| Blowfish/control-decrypt-key | 500,000 | 1.66 / 1.88 |  | 2.20 / 1.83 |
| Blowfish/control-key-setup | 500,000 | 1.25 / 1.45 |  | 2.78 / 2.25 |
| Blowfish/decrypt-data | 500,000 | 1.90 / 1.20 |  | 2.11 / 1.35 |
| Blowfish/decrypt-key | 500,000 | 1.40 / 2.71 |  | 2.26 / 1.88 |
| Blowfish/key-setup | 500,000 | 1.80 / 3.72 |  | 2.71 / 1.68 |
| Ed25519/sign | 1,000,000 | 1.94 |  | 1.81 |
| Ed448/sign | 1,000,000 | 1.68 |  | 1.71 |
| X25519/scalar-multiply | 1,000,000 | 2.53 |  | 1.74 |
| X25519/base-multiply | 1,000,000 | 2.02 |  | 1.16 |
| X448/scalar-multiply | 1,000,000 | 1.94 |  | 2.09 |
| X448/base-multiply | 1,000,000 | 1.66 |  | 1.63 |
| OpenPgpSessionKey/pkesk-rsa-bad-padding-vs-bad-checksum | 300,000 | **197.02** |  | **195.39** |
| AES-EAX/decrypt-data-40B | 1,000,000 | 1.01 | 1.43 ; 1.92 | 1.56 |
| AES-EAX/decrypt-data-2100B | 1,000,000 | 2.21 | 2.93 ; 2.72 | 1.56 |
| AES-EAX/decrypt-key-40B | 1,000,000 | 0.99 | 1.72 ; 1.75 | 0.95 |
| AES-EAX/control-key-40B | 1,000,000 | 1.42 | 1.38 ; 1.73 | 1.80 |
| AES-KW/unwrap-data-32B | 1,000,000 | 2.27 | 1.52 ; 1.19 | 0.93 |
| AES-KW/unwrap-key-32B | 1,000,000 | 3.35 | 3.43 ; 1.87 | 0.61 |
| AES-KW/control-key-32B | 1,000,000 | 1.58 | 2.30 ; 3.23 | 2.07 |
| AES-OCB/decrypt-data-40B | 1,000,000 | 1.36 | 1.58 ; 2.16 | 0.96 |
| AES-OCB/decrypt-data-2100B | 1,000,000 | 1.82 | 1.85 ; 1.59 | 1.74 |
| AES-OCB/decrypt-key-40B | 1,000,000 | 2.42 | 2.55 ; 1.45 | 1.82 |
| AES-OCB/control-key-40B | 1,000,000 | 1.82 | 1.79 ; 1.44 | 1.35 |
| CAST5/decrypt-data | 1,000,000 | 2.43 | 1.60 ; 2.61 | 1.93 |
| CAST5/decrypt-key | 1,000,000 | 1.96 | 1.71 ; 2.29 | 1.83 |
| CAST5/key-setup | 1,000,000 | 1.82 | 2.44 ; 1.79 | 2.07 |
| CAST5/control-key-setup | 1,000,000 | 2.43 | 2.24 ; 1.64 | 2.54 |
| CAST5/pair-key-setup | 1,000,000 | 1.94 | 1.55 ; 1.99 | 1.63 |
| CAST5/lowbits-key-setup | 1,000,000 | 2.29 | 1.78 ; 3.26 | 2.49 |
| CAST5/control-decrypt-key | 1,000,000 | 1.87 | 1.69 ; 2.23 | 1.96 |
| Camellia-128/decrypt-data | 1,000,000 | 2.26 | 1.22 ; 1.91 | 0.69 |
| Camellia-128/decrypt-key | 1,000,000 | 1.15 | 1.42 ; 1.30 | 2.16 |
| Camellia-128/encrypt-data | 1,000,000 | 1.72 | 2.16 ; 2.01 | 1.71 |
| Camellia-128/encrypt-key | 1,000,000 | 3.97 | 0.99 ; 1.33 | 2.09 |
| Camellia-128/key-setup | 1,000,000 | 2.42 | 1.62 ; 2.98 | 2.13 |
| Camellia-128/control-key-setup | 1,000,000 | 2.28 | 2.37 ; 1.71 | 2.43 |
| Camellia-128/pair-key-setup | 1,000,000 | 1.92 | 2.85 ; 2.10 | 1.68 |
| Camellia-128/lowbits-key-setup | 1,000,000 | **5.86** | **4.90** ; **5.19** | 1.73 |
| Camellia-128/control-decrypt-key | 1,000,000 | 1.79 | 1.58 ; 1.60 | 2.47 |
| Camellia-128/control-encrypt-key | 1,000,000 | 1.31 | 1.02 ; 1.46 | 1.37 |
| Camellia-256/decrypt-data | 1,000,000 | 2.18 | 1.31 ; 0.74 | 1.07 |
| Camellia-256/decrypt-key | 1,000,000 | 1.50 | 2.39 ; 0.89 | 1.12 |
| Camellia-256/encrypt-data | 1,000,000 | 1.96 | 0.94 ; 1.47 | 1.25 |
| Camellia-256/encrypt-key | 1,000,000 | 2.43 | 2.07 ; 1.87 | 1.12 |
| Camellia-256/key-setup | 1,000,000 | 2.43 | 1.87 ; 2.62 | 2.31 |
| Camellia-256/control-key-setup | 1,000,000 | 2.08 | 2.29 ; 2.26 | 1.70 |
| Camellia-256/pair-key-setup | 1,000,000 | 3.93 | 1.53 ; 2.44 | 1.96 |
| Camellia-256/lowbits-key-setup | 1,000,000 | 1.90 | 2.00 ; 2.06 | 1.58 |
| Camellia-256/control-decrypt-key | 1,000,000 | 2.05 | 3.17 ; 1.48 | 1.31 |
| Camellia-256/control-encrypt-key | 1,000,000 | 2.33 | 1.35 ; 1.96 | 2.21 |
| ChaCha20-Poly1305/encrypt-key-1000B | 1,000,000 | 1.12 | 2.08 ; 2.59 | 1.19 |
| ChaCha20-Poly1305/encrypt-data-1000B | 1,000,000 | **6.54** | **5.46** ; 3.80 | 2.13 |
| ChaCha20-Poly1305/encrypt-key-17B | 1,000,000 | 1.01 | 1.43 ; 2.19 | 1.03 |
| ChaCha20-Poly1305/decrypt-wrong-tag-key-100B | 1,000,000 | 1.69 | 2.00 ; 1.35 | 1.99 |
| ChaCha20-Poly1305/control-encrypt-key-1000B | 1,000,000 | 1.97 | 1.81 ; 1.84 | 2.78 |
| ChaCha20-Poly1305/control-encrypt-key-17B | 1,000,000 | 1.31 | 0.86 ; 1.62 | 1.19 |
| ChaCha20-Poly1305/control-decrypt-wrong-tag-key-100B | 1,000,000 | 1.07 | 0.64 ; 1.20 | 2.21 |
| CmsCbc/cbc-bad-padding-shape | 1,000,000 | 1.13 | 1.94 ; 1.89 | 1.97 |
| IDEA/decrypt-data | 1,000,000 | 2.51 | **6.24** ; 1.07 | 0.55 |
| IDEA/decrypt-key | 1,000,000 | 2.59 | 1.97 ; 2.03 | 2.71 |
| IDEA/key-setup | 1,000,000 | 3.57 | 1.87 ; 1.72 | 1.86 |
| IDEA/control-key-setup | 1,000,000 | 1.94 | 1.98 ; 1.85 | 1.97 |
| IDEA/pair-key-setup | 1,000,000 | 1.99 | 1.12 ; 1.84 | 1.74 |
| IDEA/lowbits-key-setup | 1,000,000 | 1.82 | 1.81 ; 2.08 | 1.56 |
| IDEA/control-decrypt-key | 1,000,000 | 1.59 | 2.49 ; 1.37 | 1.50 |
| OpenPgpSecretKeyUnlock/unlock-aead-v6-secret-bytes | 1,000,000 | 1.89 | 2.46 ; 1.88 | 2.36 |
| OpenPgpSecretKeyUnlock/unlock-cfb-sha1-v4-secret-bytes | 1,000,000 | 2.19 | 1.48 ; 3.11 | 1.08 |
| OpenPgpSessionKey/checksum-padded-ecdh-bad-padding-vs-bad-checksum | 1,000,000 | 1.49 | 0.36 ; 1.77 | 2.04 |
| OpenPgpSessionKey/checksum-padded-ecdh-key-bytes-control | 1,000,000 | 2.29 | 1.45 ; 1.09 | 2.17 |
| OpenPgpSessionKey/checksum-padded-ecdh-key-bytes | 1,000,000 | 2.30 | 2.60 ; 0.96 | 2.39 |
| OpenPgpSessionKey/checksum-unpadded-v6-key-bytes-control | 1,000,000 | 1.69 | 1.60 ; 0.99 | 2.41 |
| OpenPgpSessionKey/checksum-unpadded-v6-key-bytes | 1,000,000 | 1.39 | 2.47 ; 2.24 | 3.00 |
| Twofish-128/decrypt-data | 1,000,000 | 3.12 | 2.64 ; 2.46 | 1.64 |
| Twofish-128/decrypt-key | 1,000,000 | 1.54 | 2.35 ; 2.03 | 1.58 |
| Twofish-128/key-setup | 1,000,000 | 1.52 | 2.84 ; 3.72 | 1.24 |
| Twofish-128/control-key-setup | 1,000,000 | 2.21 | 2.69 ; 1.90 | 1.80 |
| Twofish-128/pair-key-setup | 1,000,000 | **7.06** | 1.54 ; 1.91 | 2.13 |
| Twofish-128/lowbits-key-setup | 1,000,000 | 2.09 | 2.51 ; 2.84 | 1.67 |
| Twofish-128/control-decrypt-key | 1,000,000 | 2.32 | 1.94 ; 1.50 | 2.25 |
| Twofish-256/decrypt-data | 1,000,000 | 2.14 | 1.73 ; 2.41 | 1.32 |
| Twofish-256/decrypt-key | 1,000,000 | 3.24 | 2.17 ; 1.81 | 1.53 |
| Twofish-256/key-setup | 1,000,000 | **6.57** | 4.46 ; 3.34 | 1.22 |
| Twofish-256/control-key-setup | 1,000,000 | 1.72 | 1.61 ; 2.69 | 2.08 |
| Twofish-256/pair-key-setup | 1,000,000 | 3.10 | 2.31 ; **4.56** | 0.62 |
| Twofish-256/lowbits-key-setup | 1,000,000 | 4.29 | 2.89 ; 2.58 | 1.02 |
| Twofish-256/control-decrypt-key | 1,000,000 | 2.76 | 1.27 ; 2.32 | 0.93 |


## Earlier indicative results

N = 1,000,000 calls per target, full-opt JIT, run as shared-host jobs (not exclusive), so every number is indicative. Values are the
maximum |t| over the uncropped data and 100 crops; the pass threshold is 4.5. x64: AMD Ryzen 9 7950X3D, Linux, .NET 10.0.402 (the
host was busy, load 10 to 20, during part of the runs). arm64: Apple M2, macOS, .NET 10.0.403. "Setup" is the key schedule itself,
timed, with a fixed or a random key. Every key kind and control below passes on both machines.

| Primitive / operation | x64 key | x64 control | arm64 key | arm64 control |
|---|---|---|---|---|
| Camellia-128 decrypt-key | 1.80 | 2.13 | 1.31 | 3.36 |
| Camellia-128 encrypt-key | 1.58 | 2.39 | 1.45 | 0.75 |
| Camellia-128 key-setup | 3.21 | | 1.56 | |
| Camellia-256 decrypt-key | 2.84 | 2.06 | 1.05 | 1.58 |
| Camellia-256 encrypt-key | 1.71 | 2.28 | 1.52 | 1.97 |
| Camellia-256 key-setup | 1.42 | | 1.68 | |
| CAST5 decrypt-key / key-setup | 2.13 / 1.65 | 1.33 | 2.26 / 2.75 | 1.64 |
| IDEA decrypt-key / key-setup | 1.24 / 2.25 | 1.56 | 1.22 / 1.19 | 1.60 |
| Blowfish decrypt-key / key-setup | 1.93 / 1.70 | 2.14 | 1.73 / 2.19 | 1.24 |
| Twofish-128 decrypt-key / key-setup | 2.00 / 2.23 | 1.02 | 1.47 / 2.59 | 2.02 |
| Twofish-256 decrypt-key / key-setup | 1.64 / 2.30 | 1.36 | 1.60 / 1.65 | 1.23 |
| AES-OCB decrypt-key | 1.81 | 2.61 | 2.10 | 1.53 |
| AES-EAX decrypt-key | 1.86 | 2.08 | 1.96 | 1.74 |
| AES-KW unwrap-key | 2.98 | 1.95 | 2.53 | 0.77 |
| ChaCha20-Poly1305 encrypt-key, 1000 B | 3.24 | 1.35 | 3.20 | 2.47 |
| ChaCha20-Poly1305 encrypt-key, 17 B | 2.11 | 2.76 | 1.31 | 2.69 |
| ChaCha20-Poly1305 decrypt-wrong-tag-key, 100 B | 2.09 | 0.95 | 1.80 | 1.63 |
| Ed25519 sign | 2.55 | | 2.71 | |
| Ed448 sign | 1.76 | | 2.25 | |
| X25519 scalar-multiply / base-multiply | 1.16 / 2.60 | | 2.23 / 2.96 | |
| X448 scalar-multiply / base-multiply | 1.28 / 2.50 | | 1.96 / 2.59 | |

The Blowfish key-setup and the curve rows on x64 come from builds that differ from the final one only in the key-kind hook, which
those targets do not use. Data-secret targets are untouched by this design and keep their last results (all pass).

Before and after on the signals that started this work (maximum |t|, key kind with its control in brackets):

| Signal | Pool design | Per-call object |
|---|---|---|
| Apple M2, Camellia-256 decrypt-key | 15.48 (2.24) | 1.05 (1.58) |
| Apple M2, Camellia-256 encrypt-key | 14.28 (2.24) | 1.52 (1.97) |
| Apple M2, Camellia-128 decrypt-key | 8.11 (2.32) | 1.31 (3.36) |
| Apple M2, AES-KW unwrap-key | 9.34 (1.48) | 2.53 (0.77) |
| Ryzen, Camellia-128 decrypt-key | 10.23 (8.95) | 1.80 (2.13) |
| Ryzen, Blowfish decrypt-key | 14.10 (20.59) | 1.93 (2.14) |

### What the old signals were

None of the Camellia and AES-KW signals reproduces with a fresh object per call and a masked key select. No source file under
`src/` changed for these results, so the earlier flags came from how the harness built its two classes. The pool design was not
taken apart further: which of its differences (identical schedules, placement, footprint) caused the Camellia and AES-KW flags
is not isolated. The class-dependent copy branch was isolated for Twofish-128 (above). AES-KW runs on the platform's AES and passes.

## Results: decryption paths (indicative)

N = 200,000 calls per target, full-opt JIT, x64 Ryzen 9 7950X3D, .NET 10.0.402, shared-host heavy jobs (1-minute load 10 to 24), so not publishable.

| Target | max \|t\| | Fixed / random mean | Verdict |
|---|---|---|---|
| OpenPgpSessionKey checksum-unpadded-v6-key-bytes (control) | 2.36 (2.97) | 92.9 / 92.7 ns | pass |
| OpenPgpSessionKey checksum-padded-ecdh-key-bytes (control) | 3.11 (1.58) | 135.7 / 134.9 ns | pass |
| OpenPgpSessionKey checksum-padded-ecdh-bad-padding-vs-bad-checksum | 1.77 | 130.5 / 130.3 ns | pass |
| CmsCbc cbc-bad-padding-shape (bad against good padding, D12) | 1.08 | 1321.7 / 1321.2 ns | pass |
| OpenPgpSessionKey pkesk-rsa-bad-padding-vs-bad-checksum (D1) | 40.87 | 697.5 / 708.5 us | platform residual, no claim |

The earlier x64 flags on the key-bytes targets (7.73, 6.25) came from how the harness built its classes: the fixed class was built from
identical arrays and the random class from fresh bytes behind a branch. The messages are now built by a byte-mask blend with an A/A control
for each, and both targets pass with no source change to `FromChecksummed`, which has no branch, index or early exit on the bytes.

The RSA packet target differs by 11 us in 700 us (1.5%). The RSA private-key operation is the platform's. Bad PKCS #1 padding makes the
platform's `Decrypt` throw, which our reader catches; valid padding with a wrong checksum does not throw. The difference matches the cost
of one caught exception and is in the platform's call, not in our checksum glue. Both outcomes return the same failure with the same
message; the timing difference between them is a documented residual for RSA PKCS #1 session keys and no constant-time claim is made for
that path.

## Argon2id

Argon2i is the data-independent variant and has a timing target. Argon2id has no constant-time claim as a whole: only the first two
slices of its first pass are addressed from public values, and the rest picks reference blocks from block contents (RFC 9106 §3.4),
so password-dependent timing is expected. Measured once on Apple M2 (one pass, 64 KiB): |t| 12.05. The public API cannot time the
data-independent part alone, so there is no Argon2id target. Argon2d and scrypt are data-dependent by design and have none either.

## OpenPGP secret-key unlock

`OpenPgpSecretKeyUnlock` times the check that decides whether a secret-key packet opened: fixed secret bytes against random ones, through the AEAD (version 6) and the SHA-1 checked CFB (version 4) unlock paths. Indicative runs (heavy class beside other work, N = 1,000,000, full-opt JIT):

| Machine | AEAD v6 max \|t\| | CFB v4 max \|t\| |
|---|---|---|
| x64 (1-minute load up to 80) | 2.60 | 3.02 |
| arm64 (Apple M2) | 1.68 | 0.78 |

Both pass (threshold 4.5). The Argon2id step that derives the key is data-dependent by design and is not covered by the claim.

## Stateful hash-based signatures (indicative)

Targets in `tests/Timing/HashSigTargets.cs`; the secret is the seed, the control feeds the same call two fixed-versus-random classes of a
public value. Threshold 4.5. Short runs with the call counts shown, full-opt JIT, as `heavy` leases (not publishable).

| Target | N | x64 max \|t\| (control) | arm64 max \|t\| (control) |
|---|---|---|---|
| LM-OTS sign, SHA-256 w=4 | 40,000 | 2.69 (1.60) | 2.69 (1.33) |
| LM-OTS key generation, SHA-256 w=2 | 30,000 | 1.73 (2.44) | 2.84 (2.86) |
| LM-OTS sign, SHAKE256 n=24 w=2 | 12,000 | 2.22 (1.49) | 2.38 (1.40) |
| WOTS+ sign, SHA-256 | 20,000 | 2.00 (1.87) | 2.31 (2.26) |
| WOTS+ key generation, SHA-256 | 10,000 | 0.65 (1.69) | 2.69 (1.80) |
| WOTS+ sign, SHAKE256 n=24 | 4,000 | 1.45 (2.03) | 2.40 (2.35) |
| LMS key generation, SHA-256 n=24 h=5 w=1 | 2,500 | 2.07 (1.96) | 0.97 (1.05) |

x64: AMD Ryzen 9 7950X3D under other load; arm64: Apple M2, 8 cores, load average about 2 to 4. Every target passes on both. The call counts are
far below the 200,000 of the short preset for the slow targets, so the evidence is weaker than for the curves; the milestone run uses the
full preset. The compiled code of `Chain` and `PrivateElement` was inspected on x64: conditional jumps only on loop counters, length checks
and the hash kind.
## ML-KEM

Targets in `tests/Timing/MlKemTargets.cs` for the three parameter sets. The classes differ only in a secret:

- `decapsulate-key-valid-ct`, `decapsulate-key-invalid-ct`: decapsulation under keys that share one public encapsulation key, so the matrix sampling (whose length depends on the public seed rho) is identical in both classes. The Fixed class has the real secret vector and implicit-rejection value, the Random class fresh random ones (the expanded key is imported with the checks of section 7.3, which look only at the public part). With a valid ciphertext the Fixed class accepts and the Random class rejects, so that target also covers the selection between the two outcomes; with an invalid ciphertext both reject.
- `pair-decapsulate-valid-vs-invalid-ct`: one fixed key; the Fixed class decapsulates a valid ciphertext, the Random class that ciphertext with its last bit flipped.
- `encapsulate-message`: fixed public key, secret message m.
- `keygen-secret-stage-sigma`: the part of key generation that handles the secret (sampling s and e from sigma, the NTTs, the products, the encodings), with the matrix and rho fixed. A first version timed whole key generation and decapsulation under keys with different seeds; it flagged both (max |t| 557 for key generation, 11 and 96 for decapsulation) because the sampling of the public matrix takes a number of Keccak blocks that depends on rho, and rho differs between random keys but not between repeats of the fixed one. That is public data by design, so the targets were changed to hold rho fixed rather than to be read around.
- `control-decapsulate-key-valid-ct`: both classes random.

Run with `tools/timing.sh` or directly: `OneCrypto.Timing run ML-KEM-768 --n 100000` from the repository root, with `DOTNET_TieredCompilation=0`.

**Results, indicative** (`class: heavy`, shared machines, 100,000 measurements per class; threshold 4.5):

| Machine | Targets | Max abs t | Result |
|---|---|---|---|
| x64 Linux, 32 threads, load 1 to 10, .NET 10.0.402 | 16 targets over the three sets, plus the control | 2.82 (control 1.90) | all pass |
| arm64 macOS, Apple silicon, load 4 to 10, .NET 10.0.403 | the same | 3.20 (control 1.61) | all pass |

The compiled form of `Decaps` on x64 was read for conditional jumps: those that remain are length checks and loop counters, and the selection of the shared secret compiles to a negate, or, shift, subtract and and/or masks over all 32 bytes. The other methods of the private-key path were written to the same rules but their compiled forms were not individually read; the timing results are the evidence for them.
## SLH-DSA signing and key generation (indicative runs)

Targets: `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHA2-128f` and `SLH-DSA-SHA2-192f`, operations `sign-sk-seed`, `sign-sk-prf` and `keygen-sk-seed`, plus `sign-sk-seed-control` (the same call with both classes drawing fresh random seeds). Signing runs through the internal interface on a key assembled in place; message, randomiser, PK.seed and PK.root are fixed.
SK.seed and SK.prf are measured apart because the hypertree path comes from H_msg over R = PRF_msg(SK.prf, ...): with SK.seed varying and SK.prf fixed the path is the same in both classes. Heavy-class runs, 5,000 signatures per target (100,000 for key generation), `DOTNET_TieredCompilation=0`; they are indicative, not publishable.

| Target | x64 (Ryzen 9 7950X3D, load 9 to 14) | arm64 (Apple M2, load 3 to 4) |
|---|---|---|
| SHAKE-128f sign-sk-seed | 1.67 | **9.18, flagged and replicated** (control 1.70) |
| SHAKE-128f sign-sk-seed-control | 1.38 | 1.70 |
| SHAKE-128f sign-sk-prf | 1.98 | 2.97 |
| SHA2-128f sign-sk-seed | 1.82 | 3.62 |
| SHA2-128f sign-sk-seed-control | not run | 2.13 |
| SHA2-128f sign-sk-prf | not run | 1.07 |
| SHA2-192f sign-sk-seed | not run | 1.35 |
| SHAKE-128f keygen-sk-seed | not run | 1.73 |
| SHA2-128f keygen-sk-seed | not run | 1.60 |

The arm64 SHAKE-128f sign-sk-seed flag is a 0.03% difference (fixed class 31,193 us, random 31,184 us on a 31 ms call) that held in two halves (6.64 and 6.88) and in a second run; an earlier run of four targets at once on a loaded machine flagged it too, together with two other signing targets that did not repeat when run in pairs. The control passes, so the harness is not inventing it, and the cause is not found. It is not claimed.
## ML-DSA (indicative)

Targets: `ML-DSA-44|65|87/keygen-from-secrets` (secret: the sampled vectors s1 and s2; rho, K and the output buffers are fixed) and `ML-DSA-44|65|87/sign-attempt-key` (secret: the expanded signing key; one attempt: decoding the key, the NTT of the secrets, the mask, w, the commitment hash, c, z, the r0 check, c t0 and the hint), each with an A/A control in which both classes are random. The attempt target gives every call a fresh message representative and every key the same rho, so the fixed class does not repeat one computation and train the branch predictor on the two places where public data decides the work (matrix expansion from rho and SampleInBall from the commitment hash).
Not measured and not claimed: sampling s1 and s2 from the seed and the number of attempts of a whole signing call.

Two measurement lessons, recorded because both looked like leaks and were not arithmetic:

- Timing the whole key derivation from a seed showed |t| 83 (ML-DSA-44) and 102 (ML-DSA-65) even with random-class seeds chosen to read exactly as many half-bytes as the fixed seed: a repeated seed repeats the branch pattern of the rejection sampling and the predictor learns it (fixed 208.6 us, random 217.8 us for ML-DSA-65). The sampling branch is the one FIPS 204 accepts (it reads discarded candidates only), so the target starts from sampled vectors.
- One attempt with one fixed message representative and keys with different rho flagged ML-DSA-44 (|t| 16 at N=60,000 and 7.2 at N=40,000, a 0.02% mean difference) for the same reason; with a fresh message representative per call and one rho, it passes.

Results (heavy leases, short runs, full-opt JIT with `DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0`, threshold |t| > 4.5; indicative, not exclusive machines):

| target | x64 (Linux, shared host): N, max abs t | arm64 (Apple M2, macOS): N, max abs t |
|---|---|---|
| ML-DSA-44 keygen-from-secrets / control | 150,000: 1.48 / 1.21 | 100,000: 1.91 / 1.27 |
| ML-DSA-44 sign-attempt-key / control | 150,000: 2.52 / 1.82 | 100,000: 2.22 / 1.47 |
| ML-DSA-65 keygen-from-secrets / control | 60,000: 2.37 / 3.23 | 100,000: 1.84 / 1.76 |
| ML-DSA-65 sign-attempt-key / control | 40,000: 1.59 / 1.47 | 100,000: 2.21 / 1.40 |
| ML-DSA-87 keygen-from-secrets / control | 40,000: 2.80 / 1.35 | 100,000: 1.71 / 1.52 |
| ML-DSA-87 sign-attempt-key / control | 40,000: 2.16 / 3.29 | 100,000: 2.17 / 1.28 |

The x64 runs were on shared Linux hosts under other load (load average 5 to 30 during them), so they are indicative. The publishable runs at 1,000,000 measurements are part of the stage gate.

### The arm64 SHAKE-128f sign-sk-seed flag, re-examined

The flag above came from the code before the permutation was reworked. Re-run on the same Apple M2 with the reworked Keccak (quiet machine, load 1.9 to 2.3, one process, `DOTNET_TieredCompilation=0`, 4,000 signatures per target, heavy-class lease, node job j_2wc9rphh8q, lease l_bw4syx6hvr): `sign-sk-seed` max abs t 2.31 (halves 3.25 and 1.34; fixed 26,031 us, random 26,033 us), `sign-sk-seed-control` 2.29, and the new `sign-sk-seed-pair` 1.61, which gives each class its own fixed seed so that neither class repeats data the other does not. All pass. Signing is also faster (26.0 ms against 31.2 ms, runs on different days under different load), so the code the flag was seen on no longer exists in that form. What this establishes: the flag does not reproduce with the current code. What it does not establish: its cause. The same target was not re-run on the old code on the same day (the baseline run was not obtained before the lease ended), so a code-layout or harness origin is not separated from a one-off. No claim is made from the old measurement, and none of the targets on the current code flags.

Keccak-only targets, so that a per-call difference in the sponge would show without the 26 ms call around it (Apple M2, load about 2, 200,000 measurements each, heavy-class, node job j_j3ajywskzn on lease l_r24115b868): `Keccak/shake256-prf-secret-16B-x500` (500 SHAKE256 calls per measurement, each over PK.seed, an address and the 16-byte secret) max abs t 1.36 and control 2.33 on the old permutation, 2.18 and 1.29 on the new, in default tiering; with `DOTNET_TieredCompilation=0`, 1.52 and 3.25 (old), 2.54 and 1.34 (new). `Keccak/shake256-secret-1000B-out-32B` 1.87 (control 2.16), `Keccak/control-shake128-secret-32B-out-300B` 2.20, the earlier SHA-3/SHAKE targets 0.72 to 2.31, and `Keccak4/permute-secret-state` 0.97 (control 1.48). Not yet run on x64 for the new targets.

## Results: 0.5 release gate (publishable)

Targets run by `tools/timing-pq.sh <group> <outdir>` with full-opt JIT (`DOTNET_TieredCompilation=0`), as exclusive benchmark jobs. Threshold 4.5; a control with both classes random sits beside each secret target. Every target in the table passes (largest value 3.83); nothing is claimed for a target not in it.

- **x64:** AMD Ryzen 9 7950X3D, .NET 10.0.403, CPU busy during each run 5.3% to 5.5% on average, worst 5-second sample 6.3%. Groups: ML-KEM (incl. implicit rejection, the key interface, composite ML-KEM-768 + X25519, the RFC 9980 combiner and unwrap) 300,000 calls; ML-DSA 100,000; ML-DSA-65 two-phase SignMu 30,000; LM-OTS, WOTS+ and LMS 6,000; Keccak 60,000.
- **arm64:** Apple M2, .NET 10.0.403, 91.9% to 93.5% idle before each run, whole machine. The call counts are lower than on x64 so that each group fits 20 minutes: ML-KEM 250,000 calls; ML-DSA 40,000; two-phase 30,000; hashsig 6,000; Keccak 60,000; SLH-DSA-SHAKE-128f 1,500 signatures per target.
- **SLH-DSA on x64** (4,000 signatures per target; exclusive bench leases, CPU busy mean 4.7% to 5.4%, worst 5 s sample 12.3%): SHAKE-128f in full; SHA2-128f `sign-sk-prf` and `keygen-sk-seed` (the earlier SHA2-128f group, three of five targets, is not used); SHA2-192f `sign-sk-seed`, `-control` and `-matched` only, from the job log, because the lease's hard stop killed the group before `sign-sk-prf` and `keygen-sk-seed` ran and before the load verdict file was written (load log mean about 5%). **Not run:** SLH-DSA-SHA2-192f `sign-sk-prf` and `keygen-sk-seed`, SLH-DSA-SHA2-128f `sign-sk-seed`, `-control` and `-matched` on x64, and the SHA2 sets on arm64. Nothing is claimed for them. The earlier indicative SLH-DSA figures above stand as indicative only.
- **The SHAKE-128f `sign-sk-seed-pair` flag (9.62 on x64) was public work, not a secret.** The pair target gave each class its own fixed SK.seed, and the seed changes the roots the upper hypertree layers sign; a layer's WOTS+ chain steps are the digit sum of its signed value, which the signature reveals. `sign-sk-seed-matched` uses two SK.seeds picked offline so the total chain steps over all layers are equal (the FORS work is the same by construction): SHAKE-128f max abs t 0.90 (means 25.528 ms and 25.534 ms). The pair target stays informational under the name `sign-sk-seed-pair-public-variation`.

| Target | x64 N | x64 max abs t | arm64 N | arm64 max abs t |
|---|---|---|---|---|
| LM-OTS sign-seed-sha256-w4 | 6,000 | 2.92 | 6,000 | 2.07 |
| LM-OTS sign-seed-shake256-n24-w2 | 6,000 | 1.69 | 6,000 | 1.29 |
| LM-OTS keygen-seed-sha256-w2 | 6,000 | 1.56 | 6,000 | 2.10 |
| LM-OTS control-sign-seed-sha256-w4 | 6,000 | 1.41 | 6,000 | 2.43 |
| LM-OTS control-sign-seed-shake256-n24-w2 | 6,000 | 2.29 | 6,000 | 1.57 |
| LM-OTS control-keygen-seed-sha256-w2 | 6,000 | 1.94 | 6,000 | 1.71 |
| LMS keygen-seed-sha256-n24-h5-w1 | 6,000 | 2.01 | 6,000 | 1.68 |
| LMS control-keygen-seed-sha256-n24-h5-w1 | 6,000 | 1.33 | 6,000 | 2.40 |
| WOTS+ sign-secret-seed-sha256 | 6,000 | 2.30 | 6,000 | 1.80 |
| WOTS+ sign-secret-seed-shake256-n24 | 6,000 | 1.70 | 6,000 | 2.68 |
| WOTS+ keygen-secret-seed-sha256 | 6,000 | 0.99 | 6,000 | 1.57 |
| WOTS+ control-sign-secret-seed-sha256 | 6,000 | 2.26 | 6,000 | 1.46 |
| WOTS+ control-sign-secret-seed-shake256-n24 | 6,000 | 3.27 | 6,000 | 2.04 |
| WOTS+ control-keygen-secret-seed-sha256 | 6,000 | 1.36 | 6,000 | 1.53 |
| Keccak sha3-224-secret-40B | 60,000 | 1.64 | 60,000 | 1.26 |
| Keccak sha3-256-secret-200B | 60,000 | 1.99 | 60,000 | 2.17 |
| Keccak sha3-512-secret-64B | 60,000 | 1.32 | 60,000 | 1.39 |
| Keccak shake128-secret-32B-out-300B | 60,000 | 2.68 | 60,000 | 0.69 |
| Keccak shake256-secret-57B-out-114B | 60,000 | 2.51 | 60,000 | 1.25 |
| Keccak control-shake128-secret-32B-out-300B | 60,000 | 1.50 | 60,000 | 1.49 |
| Keccak shake256-secret-1000B-out-32B | 60,000 | 1.50 | 60,000 | 1.57 |
| Keccak control-shake256-secret-1000B-out-32B | 60,000 | 1.98 | 60,000 | 1.23 |
| Keccak shake256-prf-secret-16B-x500 | 60,000 | 1.88 | 60,000 | 2.74 |
| Keccak control-shake256-prf-secret-16B-x500 | 60,000 | 2.09 | 60,000 | 2.38 |
| Keccak4 permute-secret-state | 60,000 | 1.96 | 60,000 | 1.35 |
| Keccak4 control-permute-secret-state | 60,000 | 1.13 | 60,000 | 2.15 |
| ML-DSA-44 keygen-from-secrets | 100,000 | 1.64 | 40,000 | 1.68 |
| ML-DSA-44 keygen-from-secrets-control | 100,000 | 1.84 | 40,000 | 2.38 |
| ML-DSA-44 sign-attempt-key | 100,000 | 2.23 | 40,000 | 1.53 |
| ML-DSA-44 sign-attempt-key-control | 100,000 | 2.96 | 40,000 | 1.09 |
| ML-DSA-65 keygen-from-secrets | 100,000 | 2.50 | 40,000 | 1.64 |
| ML-DSA-65 keygen-from-secrets-control | 100,000 | 2.61 | 40,000 | 3.34 |
| ML-DSA-65 sign-attempt-key | 100,000 | 1.80 | 40,000 | 2.39 |
| ML-DSA-65 sign-attempt-key-control | 100,000 | 2.57 | 40,000 | 2.12 |
| ML-DSA-87 keygen-from-secrets | 100,000 | 1.29 | 40,000 | 3.83 |
| ML-DSA-87 keygen-from-secrets-control | 100,000 | 2.18 | 40,000 | 1.46 |
| ML-DSA-87 sign-attempt-key | 100,000 | 1.92 | 40,000 | 1.82 |
| ML-DSA-87 sign-attempt-key-control | 100,000 | 1.20 | 40,000 | 1.90 |
| Composite ML-KEM-768+X25519 decapsulate-valid-vs-invalid-ct | 100,000 | 2.81 | 250,000 | 1.36 |
| ML-KEM-1024 decapsulate-key-valid-ct | 300,000 | 1.59 | 250,000 | 1.85 |
| ML-KEM-1024 decapsulate-key-invalid-ct | 300,000 | 2.04 | 250,000 | 2.03 |
| ML-KEM-1024 keygen-secret-stage-sigma | 300,000 | 0.88 | 250,000 | 3.46 |
| ML-KEM-1024 encapsulate-message | 300,000 | 1.06 | 250,000 | 1.39 |
| ML-KEM-1024 pair-decapsulate-valid-vs-invalid-ct | 300,000 | 2.16 | 250,000 | 2.23 |
| ML-KEM-512 decapsulate-key-valid-ct | 300,000 | 3.32 | 250,000 | 1.66 |
| ML-KEM-512 decapsulate-key-invalid-ct | 300,000 | 2.36 | 250,000 | 2.68 |
| ML-KEM-512 keygen-secret-stage-sigma | 300,000 | 1.49 | 250,000 | 2.59 |
| ML-KEM-512 encapsulate-message | 300,000 | 2.58 | 250,000 | 1.87 |
| ML-KEM-512 pair-decapsulate-valid-vs-invalid-ct | 300,000 | 2.13 | 250,000 | 1.74 |
| ML-KEM-768 key interface decrypt-valid-vs-invalid-ct | 300,000 | 1.17 | 250,000 | 2.32 |
| ML-KEM-768 decapsulate-key-valid-ct | 300,000 | 2.40 | 250,000 | 2.29 |
| ML-KEM-768 decapsulate-key-invalid-ct | 300,000 | 1.71 | 250,000 | 1.56 |
| ML-KEM-768 keygen-secret-stage-sigma | 300,000 | 2.32 | 250,000 | 1.73 |
| ML-KEM-768 encapsulate-message | 300,000 | 1.78 | 250,000 | 1.60 |
| ML-KEM-768 control-decapsulate-key-valid-ct | 300,000 | 2.16 | 250,000 | 2.57 |
| ML-KEM-768 pair-decapsulate-valid-vs-invalid-ct | 300,000 | 2.74 | 250,000 | 1.88 |
| OpenPgpKemCombiner mlkem768-x25519-combine-unwrap | 300,000 | 1.74 | 250,000 | 2.06 |
| OpenPgpKemCombiner mlkem768-x25519-combine-unwrap-control | 300,000 | 2.90 | 250,000 | 1.32 |
| ML-DSA-65 two-phase sign-mu-fixed-vs-random-mu | 30,000 | 1.98 | 30,000 | 1.51 |
| SLH-DSA-SHAKE-128f sign-sk-seed | 4,000 | 2.88 | 1,500 | 1.82 |
| SLH-DSA-SHAKE-128f sign-sk-seed-control | 4,000 | 1.87 | 1,500 | 1.80 |
| SLH-DSA-SHAKE-128f sign-sk-seed-pair (informational, public variation) | 4,000 | 9.62 | 1,500 | 3.73 |
| SLH-DSA-SHAKE-128f sign-sk-prf | 4,000 | 3.24 | 1,500 | 1.00 |
| SLH-DSA-SHAKE-128f keygen-sk-seed | 4,000 | 2.20 | 1,500 | 2.17 |
| SLH-DSA-SHAKE-128f sign-sk-seed-matched | 4,000 | 0.90 | not run |  |
| SLH-DSA-SHA2-128f sign-sk-prf | 4,000 | 1.82 | not run |  |
| SLH-DSA-SHA2-128f keygen-sk-seed | 4,000 | 1.56 | not run |  |
| SLH-DSA-SHA2-192f sign-sk-seed (job log; no load verdict file) | 4,000 | 0.93 | not run |  |
| SLH-DSA-SHA2-192f sign-sk-seed-control (job log) | 4,000 | 1.83 | not run |  |
| SLH-DSA-SHA2-192f sign-sk-seed-matched (job log) | 4,000 | 1.87 | not run |  |

## Age recipients (indicative)

Targets in `tests/Timing/AgeTargets.cs`:

- `age X25519 identity/unwrap-fixed-vs-random-secret`: the identity secret is the only difference between the classes; the stanza is addressed to a third key, so the unwrap fails the same way in both.
- `X-Wing (age mlkem768x25519)/decapsulate-valid-vs-near-miss-ct`: one fixed, already expanded key; a valid encapsulated key against one with a flipped bit in the ML-KEM part, so the implicit-rejection selection, the X25519 step and the combiner are what is measured.

A fixed against a random identity secret for the hybrid recipient was measured first and flagged (max |t| 122 at N=100,000, mean 178.5 against 182.2 microseconds). It is not a leak claim either way: the identity secret is a seed that determines the ML-KEM public seed rho, the matrix sampling that follows depends on rho (public), and a repeated seed repeats that sampling's branch pattern, the same effect recorded for ML-KEM and ML-DSA above. The target was replaced by the pair above, which holds rho fixed; the X25519 part is covered by the X25519 target and ML-KEM by its own targets. A first pair target that went through the whole stanza unwrap flagged too (|t| 53, 1% mean difference) because a valid stanza returns the file key and a near-miss fails the AEAD, an outcome that age reveals anyway; it was dropped for that reason.

Results (heavy lease on a shared Linux x64 host, AMD Ryzen 9 7950X3D, 4 cores, load average 26 to 36 during the runs, .NET 10.0.403, `DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0`, threshold |t| > 4.5; indicative, not an exclusive machine):

| target | N per class | max abs t | mean fixed / random | result |
|---|---|---|---|---|
| age X25519 identity, fixed vs random secret | 100,000 | 1.85 | 71.5 / 72.7 us | pass |
| X-Wing decapsulate, valid vs near-miss | 100,000 | 1.75 | 97.8 / 97.6 us | pass |
| self-check (leaky compare / `FixedTimeEquals`) | 100,000 | 986.5 / 2.08 | flagged / clean | harness sees a leak |

Not measured: arm64, a publishable exclusive run, and the JIT disassembly of the unwrap glue (the secret-dependent work is in the core X25519 and ML-KEM methods whose compiled form is recorded above).

## Results: 1.0 release gate, x64 (publishable)

Run by `tools/gate-rows.sh` as exclusive benchmark jobs with full-opt JIT, AMD Ryzen 9 7950X3D (24 schedulable cores), .NET 10.0.403, threshold 4.5, a control beside each secret target. Group `timing-classical`: CPU busy during the run mean 5.1%, worst 5-second sample 8.3% (limits 8% / 15%). The RSA PKESK residual target is left out (no timing claim).

- **Every target of the group passes except one**: 14 primitives with all their operations (Camellia-128/256, CAST5, IDEA, Twofish-128/256, AES-OCB/EAX/KW, ChaCha20-Poly1305, OpenPgpSecretKeyUnlock, CmsCbc, Argon2i) at 1,000,000 calls, Ed25519, Ed448, X25519 and X448 at 500,000 (largest values 1.79, 0.83, 2.78, 2.86), Blowfish (five targets) at 100,000 calls, the five OpenPGP session-key checksum targets at 1,000,000 (largest 2.02). Largest value among the passing targets: 3.77 (CAST5), 3.75 (Twofish-256), 3.2 (AES-OCB).
- **ChaCha20-Poly1305 `decrypt-wrong-tag-key-100B`** flagged: max |t| 44.9 at 1,000,000 calls (means 306.99 and 307.89 ns, control 2.0); two re-runs in the same lease gave 5.43 and 9.89 (controls 1.25 and 1.65, means within 0.1 ns). This target times the managed fallback, whose x64 key-secret claim was already withdrawn (see the earlier results). On Linux the platform has ChaCha20-Poly1305, so the fallback does not run there in production. Nothing is claimed for the fallback on x64; it stays in the investigation list.
- **SLH-DSA SHA2, x64**: SHA2-128f `sign-sk-prf` 2.81, `keygen-sk-seed` 2.29, `sign-sk-seed` 1.49, `-control` 2.29, `-matched` 2.44 (4,000 signatures each). SHA2-192f at fewer calls than the 0.5 runs (the lease ended first): `sign-sk-prf` 1.68 (1,500), `keygen-sk-seed` 1.62 (1,500), `sign-sk-seed-control` 1.80 (1,000), `sign-sk-seed-matched` 1.88 (1,000); SHA2-192f `sign-sk-seed` 2.48 at 4,000 signatures (control 2.22, matched 1.94) from a later bench lease. The earlier five of these come from the same lease, run by hand after the group was cancelled, so there is no `publishable.txt` for them (the machine was otherwise idle).
- **Age and glue, x64** (300,000 calls): age X25519 identity unwrap 1.56 (means 51,788 / 51,822 ns), X-Wing decapsulate 1.55.
- **KEMRecipientInfo glue on x64** is not re-run (the 0.5 result, 1.17, stands: the ML-KEM key-interface code did not change); arm64 is in the next section.

## Results: 1.0 release gate, arm64 (publishable)

Apple M2 (8 cores), .NET 10.0.403, exclusive benchmark lease, `tools/gate-rows.sh`, full-opt JIT, threshold 4.5, a control beside each secret target. 91.4% to 92.0% idle before each run (limit 90%).

- **Classical group: no flag.** 114 target results (the x64 list above, same call counts except Blowfish at 60,000), largest value 3.83. Includes Ed25519, Ed448, X25519, X448, Argon2i, OCB/EAX/AES-KW, ChaCha20-Poly1305 (the fallback targets, which run on this platform path too), Camellia, the legacy ciphers, the OpenPGP session-key and secret-key unlock glue and CmsCbc.
- **SLH-DSA SHA2, 1,500 signatures per target, no flag**: SHA2-128f `sign-sk-prf` 2.20, `keygen-sk-seed` 1.11, `sign-sk-seed` 1.73, `-control` 2.04, `-matched` 2.25; SHA2-192f `sign-sk-prf` 3.66, `keygen-sk-seed` 2.11, `sign-sk-seed` 3.08, `-control` 1.23, `-matched` 2.77.
- **Age and glue, 300,000 calls**: age X25519 identity unwrap 2.63, X-Wing decapsulate 2.40, ML-KEM-768 key interface decrypt (the call KEMRecipientInfo uses) 3.25.
- x64 SHA2-192f `sign-sk-seed` at 4,000 signatures (bench lease, same machine as above): 2.48, `-control` 2.22, `-matched` 1.94.

## Results: stream primitives, sntrup761 and finite-field Diffie-Hellman (arm64)

Targets: `tests/Timing/StreamTargets.cs` (ChaCha20, Poly1305, AES-CTR, UMAC: secret keys and secret messages),
`Sntrup761Targets.cs` and `FiniteFieldDhTargets.cs`, run with `tools/timing-stream.sh`, full-opt JIT, limit max abs t 4.5.

**Machine.** Apple M2, macOS, .NET 10.0.404, exclusive benchmark sessions. A run is counted only when the CPU was at least 90%
idle just before it.

**Result.** Our timing tests found no difference: every counted result is under the limit, on every target, in every pass that was
made. The largest max abs t was 2.76 in the first pass and 2.66 in the second (200,000 measurements), and 3.08 and 2.75 for the
four larger Diffie-Hellman sizes (20,000). This is a statistical test of these inputs on one machine; it is evidence, not a proof
about the code. **x64 was not measured.**

**Counts.** 200,000 measurements per target for everything, Diffie-Hellman at 2048 bits included. At 3072, 4096, 6144 and 8192
bits the count is 20,000, because at 200,000 these sizes take most of a day. A smaller count can miss a small difference: the
smallest difference the test can see grows as one over the square root of the count, so at 20,000 it is about three times what it
is at 200,000.

| Target | N | pass 1 max abs t | pass 2 max abs t |
|---|---|---|---|
| ChaCha20/xor-data-1000B | 200,000 | 1.21 | 1.91 |
| ChaCha20/control-xor-data-1000B | 200,000 | 1.91 | 1.60 |
| ChaCha20/pair-xor-data-1000B | 200,000 | 2.46 | 2.58 |
| ChaCha20/xor-key-1000B | 200,000 | 1.65 | 0.77 |
| ChaCha20/control-xor-key-1000B | 200,000 | 1.68 | 1.22 |
| Poly1305/tag-data-1000B | 200,000 | 1.63 | 1.22 |
| Poly1305/control-tag-data-1000B | 200,000 | 1.85 | 1.28 |
| Poly1305/pair-tag-data-1000B | 200,000 | 1.46 | 1.21 |
| Poly1305/tag-key-1000B | 200,000 | 1.89 | 2.40 |
| Poly1305/control-tag-key-1000B | 200,000 | 1.90 | 0.75 |
| AES-CTR/xor-data-1000B | 200,000 | 1.13 | 0.82 |
| AES-CTR/control-xor-data-1000B | 200,000 | 2.76 | 1.30 |
| AES-CTR/pair-xor-data-1000B | 200,000 | 1.24 | 1.69 |
| AES-CTR/xor-key-1000B | 200,000 | 1.13 | 0.83 |
| AES-CTR/control-xor-key-1000B | 200,000 | 0.84 | 0.96 |
| UMAC/umac64-data-1000B | 200,000 | 1.57 | 1.29 |
| UMAC/control-umac64-data-1000B | 200,000 | 1.54 | 0.89 |
| UMAC/pair-umac64-data-1000B | 200,000 | 1.86 | 1.90 |
| UMAC/umac128-data-5000B | 200,000 | 0.80 | 1.86 |
| UMAC/control-umac128-data-5000B | 200,000 | 2.07 | 0.83 |
| UMAC/pair-umac128-data-5000B | 200,000 | 1.96 | 1.13 |
| UMAC/poly64-step-x100 | 200,000 | 1.33 | 1.33 |
| UMAC/pair-poly64-step-x100 | 200,000 | 1.44 | 1.78 |
| UMAC/poly128-step-x100 | 200,000 | 0.69 | 1.60 |
| UMAC/pair-poly128-step-x100 | 200,000 | 2.59 | 1.34 |
| UMAC/umac64-key-1000B | 200,000 | 1.14 | 1.23 |
| UMAC/umac128-key-5000B | 200,000 | 1.00 | 1.21 |
| UMAC/control-umac64-key-1000B | 200,000 | 1.05 | 1.36 |
| UMAC/control-umac128-key-5000B | 200,000 | 2.16 | 1.30 |
| sntrup761/sort | 200,000 | 1.35 | 2.53 |
| sntrup761/invert-mod-3 | 200,000 | 1.55 | 2.66 |
| sntrup761/invert-mod-q | 200,000 | 2.04 | 1.69 |
| sntrup761/keygen | 200,000 | 1.50 | 1.89 |
| sntrup761/encapsulate-input | 200,000 | 1.56 | 2.47 |
| sntrup761/decapsulate-key | 200,000 | 1.11 | 1.93 |
| sntrup761/control-decapsulate-key | 200,000 | 2.08 | 1.51 |
| sntrup761/decapsulate-valid-vs-invalid | 200,000 | 1.55 | 1.54 |
| FFDH/agree-2048 | 200,000 | 2.59 | 2.13 |
| FFDH/agree-2048-sparse | 200,000 | 2.42 | 1.97 |
| FFDH/agree-2048-control | 200,000 | 2.01 | 2.03 |
| FFDH/agree-3072 | 20,000 | 2.49 | 2.71 |
| FFDH/agree-3072-sparse | 20,000 | 1.78 | 1.53 |
| FFDH/agree-3072-control | 20,000 | 2.26 | 2.60 |
| FFDH/agree-4096 | 20,000 | 1.76 | 2.27 |
| FFDH/agree-4096-sparse | 20,000 | 1.39 | 2.75 |
| FFDH/agree-4096-control | 20,000 | 1.51 | 1.59 |
| FFDH/agree-6144 | 20,000 | 2.04 | 1.34 |
| FFDH/agree-6144-sparse | 20,000 | 1.84 | not measured |
| FFDH/agree-6144-control | 20,000 | 2.69 | not measured |
| FFDH/agree-8192 | 20,000 | 2.42 | not measured |
| FFDH/agree-8192-sparse | 20,000 | 1.89 | not measured |
| FFDH/agree-8192-control | 20,000 | 3.08 | not measured |

Self-check in counted runs: the early-exit compare was flagged every time (max abs t 4755 to 4806) and `FixedTimeEquals` passed
(1.40 to 1.78).

**Controls.** The key-secret targets, the four symmetric primitives' message targets, `sntrup761/decapsulate-key` and each
Diffie-Hellman size have an identical-input (A/A) control beside them. These have none: the UMAC `poly64` and `poly128` step
targets and their pairs, and `sntrup761` `sort`, `invert-mod-3`, `invert-mod-q`, `keygen`, `encapsulate-input` and
`decapsulate-valid-vs-invalid`. A flag on one of them could not have been told apart from a disturbance of the machine by a
control; none was flagged. The `pair-` targets compare two fixed inputs.

**Not measured, lost and repeated.**

- x64: none of these targets.
- Second pass, not measured: `agree-6144-sparse`, `agree-6144-control`, `agree-8192`, `agree-8192-sparse` and
  `agree-8192-control`. So 8192 bits has one pass only, and at 6144 bits only the secret-exponent target has two.
- First pass, `agree-3072`, `agree-4096` and `agree-6144` with their `-sparse` and `-control` targets (nine values): the session
  reached its time limit and the raw result files were lost when the machine removed its working folder. The values are those the
  job printed, to two decimals, with its verdict that the run was publishable; no means or load records survive for them. That
  session's self-check output was not read either (the job stops if the self-check fails, and it went on). It printed one further
  result line that was never read; `agree-8192` was run again.
- Second pass of the 200,000 set: the self-check and `sntrup761/invert-mod-q` started with the CPU 87% idle, so those results are
  not counted (both showed no difference), and `agree-2048-sparse` was cut off at the time limit before `agree-2048-control`
  started. The four were run in a further session, which also made one extra self-check, passing, that was set aside while the
  session waited for the machine to become idle.

## Finite-field Diffie-Hellman (indicative)

Targets `FFDH/agree-<bits>` (`tests/Timing/FiniteFieldDhTargets.cs`), for 2048, 3072, 4096, 6144 and 8192 bits: the secret is the 512-bit private
exponent, the group and peer value are the same in both classes. Each size has a fixed-against-random target, a `-sparse` one whose
fixed exponent is all zero windows but one, and an A/A `-control`. Run with `timing run FFDH --only agree-2048 --n 60000`.

Run so far: 2048 bits only. Heavy lease (4 cores) on a shared Linux x64 host, AMD Ryzen 9 7950X3D, load average 12 to 16, .NET
10.0.403, full-opt JIT, threshold 4.5. Indicative, not publishable.

| target | N | max abs t | mean fixed / random | result |
|---|---|---|---|---|
| `agree-2048` | 60,000 | 1.76 | 1.983 / 1.983 ms | pass |
| `agree-2048-sparse` | 60,000 | 2.39 | 1.967 / 1.966 ms | pass |
| `agree-2048-control` | 60,000 | 2.43 | 2.020 / 2.016 ms | pass |
| self-check (leaky compare / `FixedTimeEquals`) | 100,000 | 927 / 2.87 | | flagged / clean |

These are early x64 figures for 2048 bits. The arm64 results for every size are in the section above; x64 has no publishable run.
