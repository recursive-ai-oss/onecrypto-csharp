#!/usr/bin/env bash
# Scalar against vector for the primitives with vector code, x64 or arm64. Run from anywhere with the .NET 10 SDK on PATH.
#
#   tools/vector-figures.sh <outdir>
#
# The scalar side is the same build with the JIT's intrinsics off (DOTNET_EnableHWIntrinsic=0); on x64 a third setting turns off AVX2
# alone (the SSE2 paths). Two rounds, the settings alternating. <outdir> (relative to the repository root) gets one CSV per setting and
# round. Set PERF_CLASS=bench and PERF_NO_WQ=1 on an exclusive machine to record its load as a publishable run (see perf-run.sh).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
out=$1
bin=$PWD/.cache/vector-figures
dotnet build -c Release bench/OneCrypto.Benchmarks/OneCrypto.Benchmarks.csproj -o "$bin" -v quiet -clp:NoSummary
mkdir -p "$out"
settings="default scalar"
[[ "$(uname -m)" != x86_64 ]] || settings="default no-avx2 scalar"
cat >"$out/run.sh" <<EOF
set -e
export DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0 DOTNET_ReadyToRun=0
for round in 1 2; do
  for s in $settings; do
    case \$s in
      default) knob=DOTNET_UNUSED=0 ;;
      no-avx2) knob=DOTNET_EnableAVX2=0 ;;
      scalar) knob=DOTNET_EnableHWIntrinsic=0 ;;
    esac
    env \$knob dotnet "$bin/OneCrypto.Benchmarks.dll" vector-paths >"$out/\$s-\$round.csv"
    echo "== \$s round \$round"; cat "$out/\$s-\$round.csv"
  done
done
EOF
tools/perf-run.sh "$out" 20m "onecrypto vector figures" -- bash "$out/run.sh"
