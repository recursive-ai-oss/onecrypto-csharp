#!/usr/bin/env bash
# Runs the given fuzz targets in parallel (one process each) for SECS seconds. Usage: fuzz/round.sh SECS target...
set -u
secs=$1; shift
export PATH=~/dotnet10:$PATH DOTNET_ROOT=~/dotnet10 DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 MSBUILDDISABLENODEREUSE=1 DOTNET_CLI_HOME=$PWD/.cache/cli NUGET_PACKAGES=$PWD/.cache/nuget
export ONECRYPTO_FUZZ_TOOLS=$HOME/onecrypto/tools
mkdir -p .cache/rfc9980seed; cp testdata/openpgp/rfc9980/* .cache/rfc9980seed/ 2>/dev/null
mkdir -p results/fuzz
i=0
for t in "$@"; do
  # Builds share one restore cache and obj folder, so start them one after another.
  sleep $((i * 45)); i=1
  (
    export ONECRYPTO_ARTIFACTS=$HOME/onecrypto/u62/art-$t ONECRYPTO_FUZZ_WORK=$HOME/onecrypto/u62/fuzz-$t TMPDIR=$PWD/.cache/tmp-$t
    mkdir -p $TMPDIR
    extra=""
    case $t in pgppacket|pgpkey) extra=$PWD/.cache/rfc9980seed ;; esac
    start=$(date +%s)
    fuzz/run.sh $t $secs $extra > results/fuzz/$t.log 2>&1
    echo "exit=$? seconds=$(( $(date +%s) - start ))" >> results/fuzz/$t.log
  ) &
done
wait
for t in "$@"; do
  echo "== $t: $(tail -1 results/fuzz/$t.log); crashes=$(ls $HOME/onecrypto/u62/fuzz-$t/findings/$t 2>/dev/null | wc -l)"
  grep -E 'stat::number_of_executed_units|stat::average_exec_per_sec|^#[0-9]+.*(DONE|pulse)' results/fuzz/$t.log | tail -3
  grep -E 'ft: [0-9]+' results/fuzz/$t.log | tail -1
done
