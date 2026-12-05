#!/usr/bin/env bash
# The post-quantum secret-path timing targets, in groups that each fit a 20-minute slot. Run from the repository root with the
# .NET 10 SDK on PATH.
#
#   tools/timing-pq.sh list                       the groups with their targets and call counts
#   tools/timing-pq.sh all                        the group names, one per line
#   tools/timing-pq.sh run <group> <outdir> [<primitive>/<operation>...]
#                                                 one group (PERF_CLASS=bench for a publishable exclusive run); named targets run alone, in the order
#                                                 given, at the group's call count, so a flagged target can be re-run first or on its own
#
# Every target runs at the call count shown and writes <outdir>/<target>.json; the exit status is non-zero when any target flags.
# macOS ships bash 3.2, so a case branch per group, no associative arrays.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# "<target or primitive>=<N>" entries.
members() {
  case "$1" in
    mlkem) echo "ML-KEM-512=300000 ML-KEM-768=300000 ML-KEM-1024=300000 ML-KEM-768_key_interface=300000 Composite_ML-KEM-768+X25519=100000 OpenPgpKemCombiner=300000" ;;
    mldsa) echo "ML-DSA-44=100000 ML-DSA-65=100000 ML-DSA-87=100000 ML-DSA-65_two-phase=100000" ;;
    slh-shake) echo "SLH-DSA-SHAKE-128f=4000" ;;
    slh-sha2-128) echo "SLH-DSA-SHA2-128f=4000" ;;
    slh-sha2-192) echo "SLH-DSA-SHA2-192f=4000" ;;
    hashsig) echo "LM-OTS=20000 WOTS+=10000 LMS=2500" ;;
    keccak) echo "Keccak=200000 Keccak4=200000" ;;
    *) return 1 ;;
  esac
}

ORDER=(mlkem mldsa slh-shake slh-sha2-128 slh-sha2-192 hashsig keccak)

case "${1:-}" in
  list) for g in "${ORDER[@]}"; do echo "$g: $(members "$g")"; done ;;
  all) printf '%s\n' "${ORDER[@]}" ;;
  run)
    g=${2:?group}; out=${3:?outdir}; shift 3; targets="$*"
    mem=$(members "$g") || { echo "unknown group '$g'; try 'list'" >&2; exit 2; }
    export DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0 DOTNET_ReadyToRun=0
    dotnet build -c Release tests/Timing/OneCrypto.Timing.csproj -v quiet -clp:NoSummary
    mkdir -p "$out"
    run_all() {
      rc=0
      if [[ -n "$targets" ]]; then
        n=${TIMING_PQ_N:-${mem##*=}}
        for t in $targets; do
          dotnet run --no-build -c Release --project tests/Timing/OneCrypto.Timing.csproj -- run "$t" --n "$n" --out "$out/${t//[ \/+]/-}.json" || rc=1
        done
        return $rc
      fi
      for m in $mem; do
        name=${m%%=*}; n=${TIMING_PQ_N:-${m##*=}}; name=${name//_/ }
        dotnet run --no-build -c Release --project tests/Timing/OneCrypto.Timing.csproj -- run "$name" --n "$n" --out "$out/${name//[ \/+]/-}.json" || rc=1
      done
      return $rc
    }
    PERF_CORES=${PERF_CORES:-2} tools/perf-run.sh "$out" "${PERF_MAX:-20m}" "onecrypto timing pq group $g" -- bash -c "$(declare -f run_all); mem='$mem'; out='$out'; targets='$targets'; TIMING_PQ_N='${TIMING_PQ_N:-}'; run_all"
    ;;
  *) echo "usage: tools/timing-pq.sh list|all|run <group> <outdir>" >&2; exit 2 ;;
esac
