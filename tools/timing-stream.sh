#!/usr/bin/env bash
# The timing targets for ChaCha20, Poly1305, AES-CTR, UMAC, sntrup761 and finite-field Diffie-Hellman, in chunks small enough to
# fit a lease. Run from anywhere with the .NET 10 SDK on PATH.
#
#   tools/timing-stream.sh <outdir> <N> <chunk>...
#
# A chunk is "selfcheck", a primitive (all its targets) or one Primitive/operation. Each chunk goes through perf-run.sh on its own,
# so each has its own load record, verdict and timing.json under <outdir>/<chunk>. A chunk that fails does not stop the next; the
# exit code is 1 if any failed. Set PERF_CLASS=bench and PERF_NO_WQ=1 on an exclusive machine (see perf-run.sh).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out=$1; n=$2; shift 2
export DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0 DOTNET_ReadyToRun=0
bin=$PWD/.cache/timing-stream
dotnet build -c Release tests/Timing/OneCrypto.Timing.csproj -o "$bin" -v quiet -clp:NoSummary || exit 2
status=0
for chunk in "$@"; do
  dir=$out/${chunk//\//-}
  mkdir -p "$dir"
  if [[ $chunk == selfcheck ]]; then what="selfcheck"; else what="run $chunk"; fi
  start=$(date +%s)
  # shellcheck disable=SC2086
  tools/perf-run.sh "$dir" 120m "onecrypto timing $chunk" -- dotnet "$bin/OneCrypto.Timing.dll" $what --n "$n" --out "$dir/timing.json"
  rc=$?
  echo "== $chunk: exit $rc, $(( $(date +%s) - start )) s"
  [[ $rc -eq 0 ]] || status=1
done
exit $status
