#!/usr/bin/env bash
# Runs one stage of the 1.0 gate on a Linux node, from the synced tree. Usage: tools/gate.sh <stage> [args]
# Stages: prep (oracles, vector suites, build), core (the core test project with every vector suite switched on),
#         validation (x509-limbo, PKITS, BetterTLS and the OpenSSL/Go differential), projects (the other test projects),
#         aot (NativeAOT publish and N runs), wasm (browser-wasm smoke), browser (headless Chromium suite),
#         avail (availability table), fuzz <target>... (600 s each, or GATE_FUZZ_SECONDS).
# State lives in $GATE_HOME (default ~/onecrypto/gate); nothing is written into the tree except .cache/.
set -uo pipefail
cd "$(dirname "$0")/.."
export PATH=$HOME/dotnet10:$PATH:/usr/local/go/bin:$HOME/go-sdk/bin DOTNET_ROOT=$HOME/dotnet10 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export DOTNET_PROCESSOR_COUNT=${DOTNET_PROCESSOR_COUNT:-8} MSBUILDDISABLENODEREUSE=1
export GATE_HOME=${GATE_HOME:-$HOME/onecrypto/gate}
export ONECRYPTO_ARTIFACTS=$GATE_HOME/artifacts NUGET_PACKAGES=$GATE_HOME/nuget
export ONECRYPTO_VECTORS=$GATE_HOME/vectors ONECRYPTO_ORACLES=$HOME/onecrypto/oracles
export TMPDIR=$GATE_HOME/tmp
mkdir -p "$GATE_HOME"/{logs,tmp,out} "$ONECRYPTO_VECTORS"
L=$GATE_HOME/logs
stage=${1:-}; shift || true

openssl_env() { eval "$(tools/oracles/openssl.sh --env)"; }

# xunit v3 test executables print their own summary; the per-file counts come from the test output (-xml).
runtests() { # project tag [xunit args]: results in out/<tag>.xml, log in logs/<tag>.log
  local exe; exe=$(find "$ONECRYPTO_ARTIFACTS/bin" -type f -name "$1" -perm -u+x 2>/dev/null | grep -i release | head -1)
  [ -n "$exe" ] || exe=$(find "$ONECRYPTO_ARTIFACTS/bin" -type f -name "$1" -perm -u+x | head -1)
  ( cd "$(dirname "$exe")" && nice "$exe" -xml "$GATE_HOME/out/$2.xml" "${@:3}" > "$L/$2.log" 2>&1; echo "$2 exit $?" )
  tail -3 "$L/$2.log" | cut -c1-200
  summarize "$GATE_HOME/out/$2.xml"
}

summarize() { # xml -> $GATE_HOME/out/<name>.tests.tsv (test, result) and .output.txt (every output line that reports counts)
  python3 - "$1" <<'PY'
import sys, xml.etree.ElementTree as ET, collections
x = sys.argv[1]
root = ET.parse(x).getroot()
c = collections.Counter()
out = open(x[:-4] + '.tests.tsv', 'w')
log = open(x[:-4] + '.output.txt', 'w')
for t in root.iter('test'):
    r = t.get('result'); c[r] += 1
    out.write('%s\t%s\t%s\n' % (t.get('name'), r, (t.findtext('failure/message') or t.findtext('reason') or '').replace('\n', ' ')[:300]))
    o = t.findtext('output')
    if o:
        for l in o.splitlines():
            if any(k in l for k in ('run ', 'passed', 'failed', 'skipped', 'cases')):
                log.write('%s | %s\n' % (t.get('name').split('.')[-1], l.strip()))
print(x.split('/')[-1], dict(c))
PY
}

export_vectors() {
  local V=$ONECRYPTO_VECTORS O=$GATE_HOME/out
  export ONECRYPTO_LIMBO=$V/x509-limbo/limbo.json ONECRYPTO_LIMBO_RESULTS=$O/limbo.tsv
  export ONECRYPTO_PKITS=$V/pkits/data ONECRYPTO_PKITS_RESULTS=$O/pkits.tsv
  export ONECRYPTO_BETTERTLS=$V/bettertls ONECRYPTO_BETTERTLS_RESULTS=$O/bettertls.tsv
  export ONECRYPTO_LONG=1 ONECRYPTO_LONG_VECTORS=1 ONECRYPTO_DIFF_REPORT=$O/asn1-diff.txt
  # the long runs (full SLH-DSA ACVP, 2 GiB KDF vectors, 2M-case ASN.1 differential, 1 GiB streams) are their own chunk: GATE_HEAVY=1
  if [ -n "${GATE_HEAVY:-}" ]; then export ONECRYPTO_BIG_VECTORS=1 ONECRYPTO_ACVP_FULL=1 ONECRYPTO_DIFF_N=2000000 ONECRYPTO_STREAM_BYTES=1073741824; fi
}

case "$stage" in
prep)
  for f in x509-limbo wycheproof curve-vectors mldsa-vectors acvp-slhdsa acvp-lms cavp-sha3 pkits; do
    bash tools/fetch-$f.sh > "$L/fetch-$f.log" 2>&1; echo "fetch $f exit $?"
  done
  ACVP_DIRS="ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-KEM-encapDecap-FIPS203-tr1" bash tools/fetch-pq-vectors.sh > "$L/fetch-pq.log" 2>&1; echo "fetch pq exit $?"
  bash tools/fetch-bettertls.sh > "$L/fetch-bettertls.log" 2>&1; echo "fetch bettertls exit $?"
  openssl_env; "$ONECRYPTO_OPENSSL" version
  nice dotnet build OneCrypto.slnx -c Release -m:4 -nodeReuse:false > "$L/build.log" 2>&1; echo "build exit $?"
  grep -cE 'warning' "$L/build.log"; tail -3 "$L/build.log"
  ;;
core) # core [tag] [xunit args]: the core test project with the vector suites switched on
  tag=${1:-core}; shift || true
  openssl_env; export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB; export_vectors
  runtests OneCrypto.Tests "$tag" "$@"
  ;;
projects) # projects <project>...
  openssl_env; export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB; export_vectors
  for t in "$@"; do runtests "$t" "$t"; done
  ;;
validation)
  openssl_env; export_vectors
  O=$GATE_HOME/out; V=$ONECRYPTO_VECTORS
  python3 tools/diff/export-cases.py "$V" "$O/cases.jsonl" && wc -l "$O/cases.jsonl"
  ( export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB; ONECRYPTO_OPENSSL_BIN=$ONECRYPTO_OPENSSL OPENSSL=$ONECRYPTO_OPENSSL python3 tools/diff/openssl_driver.py "$O/cases.jsonl" "$O/openssl.tsv" )
  ( cd tools/diff && go build -o "$O/godriver" . ) && "$O/godriver" "$O/cases.jsonl" > "$O/go.tsv"
  go version
  ( export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB ONECRYPTO_DIFF_CASES=$O/cases.jsonl ONECRYPTO_DIFF_OURS=$O/ours.tsv; runtests OneCrypto.Tests diff -class "*DifferentialCases" )
  python3 tools/diff/compare.py "$O/cases.jsonl" "$O/ours.tsv" "$O/openssl.tsv" "$O/go.tsv" "$O/disagreements.tsv" | tail -40
  ;;
aot)
  n=${1:-100}
  nice dotnet publish tests/AotSmoke -c Release -r linux-x64 -warnaserror > "$L/aot.log" 2>&1; echo "aot publish exit $?"; grep -cE 'warning' "$L/aot.log"
  bin=$(find "$ONECRYPTO_ARTIFACTS/publish" -type f -name OneCrypto.AotSmoke -perm -u+x | head -1)
  fail=0; for i in $(seq 1 "$n"); do "$bin" > "$L/aot-run.log" 2>&1 || { fail=$((fail+1)); cp "$L/aot-run.log" "$L/aot-fail-$i.log"; }; done
  echo "aot runs $n failures $fail; last: $(tail -1 "$L/aot-run.log")"
  ;;
fuzz) # fuzz <slot> <seconds> <target>...: one slot runs its targets one after another (slots run side by side)
  slot=$1; secs=$2; shift 2
  export ONECRYPTO_FUZZ_TOOLS=${ONECRYPTO_FUZZ_TOOLS:-$HOME/onecrypto/tools}
  export ONECRYPTO_ARTIFACTS=$GATE_HOME/art-$slot ONECRYPTO_FUZZ_WORK=$GATE_HOME/fuzz-$slot TMPDIR=$GATE_HOME/tmp-$slot
  mkdir -p "$TMPDIR" "$ONECRYPTO_FUZZ_WORK"
  [ -d "$ONECRYPTO_ARTIFACTS" ] || cp -r "$GATE_HOME/artifacts" "$ONECRYPTO_ARTIFACTS"
  for t in "$@"; do
    bash fuzz/run.sh "$t" "$secs" > "$L/fuzz-$t.log" 2>&1; echo "fuzz $t exit $?"
    grep -E 'stat::number_of_executed_units|stat::average_exec_per_sec|Done [0-9]+ runs|ft: [0-9]+' "$L/fuzz-$t.log" | tail -3 | tr '\n' ' '; echo
    ls "$ONECRYPTO_FUZZ_WORK/findings/$t" 2>/dev/null | wc -l | sed 's/^/findings: /'
  done
  ;;
*) echo "unknown stage $stage" >&2; exit 2 ;;
esac
