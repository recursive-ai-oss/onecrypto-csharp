#!/usr/bin/env bash
# Runs one stage of the 1.0 gate on a Linux or macOS node, from the synced tree. Usage: tools/gate.sh <stage> [args]
# Stages: dotnet (macOS), fetch (vector suites, OpenSSL), build, core (the core test project with every vector suite switched on),
#         validation (x509-limbo, PKITS, BetterTLS and the OpenSSL/Go differential), projects (the other test projects),
#         aot (NativeAOT publish and N runs), wasm (browser-wasm smoke), browser (headless Chromium suite),
#         avail (availability table), fuzz <target>... (600 s each, or GATE_FUZZ_SECONDS).
# State lives in $GATE_HOME (default .cache/gate in the tree).
set -uo pipefail
cd "$(dirname "$0")/.."
export GATE_HOME=${GATE_HOME:-$PWD/.cache/gate}
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 MSBUILDDISABLENODEREUSE=1
if [ "$(uname)" = Darwin ]; then
  # macOS: the SDK is installed into the workspace by the dotnet stage; sha256sum is not there, so a shim stands in
  export DOTNET_ROOT=$GATE_HOME/dotnet DOTNET_PROCESSOR_COUNT=${DOTNET_PROCESSOR_COUNT:-3}
  mkdir -p "$GATE_HOME/shim"
  [ -x "$GATE_HOME/shim/sha256sum" ] || printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' > "$GATE_HOME/shim/sha256sum"
  chmod +x "$GATE_HOME/shim/sha256sum"
  export PATH=$DOTNET_ROOT:$GATE_HOME/shim:$PATH
else
  export PATH=$HOME/dotnet10:$PATH:/usr/local/go/bin:$HOME/go-sdk/bin DOTNET_ROOT=$HOME/dotnet10 DOTNET_PROCESSOR_COUNT=${DOTNET_PROCESSOR_COUNT:-8}
fi
export ONECRYPTO_ARTIFACTS=$GATE_HOME/artifacts NUGET_PACKAGES=$GATE_HOME/nuget
export ONECRYPTO_VECTORS=$GATE_HOME/vectors ONECRYPTO_ORACLES=$GATE_HOME/oracles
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
  export ONECRYPTO_WYCHEPROOF=$V/wycheproof/testvectors_v1
  export ONECRYPTO_LONG=1 ONECRYPTO_LONG_VECTORS=1 ONECRYPTO_DIFF_REPORT=$O/asn1-diff.txt
  eval "$(tools/oracles/botan.sh --env 2>/dev/null)" || true
  # the long runs (full SLH-DSA ACVP, 2 GiB KDF vectors, 2M-case ASN.1 differential, 1 GiB streams) are their own chunk: GATE_HEAVY=1
  if [ -n "${GATE_HEAVY:-}" ]; then export ONECRYPTO_BIG_VECTORS=1 ONECRYPTO_ACVP_FULL=1 ONECRYPTO_DIFF_N=2000000 ONECRYPTO_STREAM_BYTES=1073741824; fi
}

node_tool() { # Node 26.13.0 into the workspace (the tools directory of a node may be stale)
  local v=26.13.0 f=node-v26.13.0-linux-x64.tar.xz
  [ -x "$GATE_HOME/node/bin/node" ] || { mkdir -p "$GATE_HOME/node"; curl -fsSL "https://nodejs.org/dist/v$v/$f" -o "$GATE_HOME/node.txz"; echo "node sha256 $(sha256sum "$GATE_HOME/node.txz" | cut -c1-8)"; tar -xJf "$GATE_HOME/node.txz" -C "$GATE_HOME/node" --strip-components=1; }
  export PATH=$GATE_HOME/node/bin:$PATH
  node --version
}

case "$stage" in
dotnet) # macOS: install the pinned SDK into the workspace
  curl -fsSL https://dot.net/v1/dotnet-install.sh -o "$GATE_HOME/dotnet-install.sh" && bash "$GATE_HOME/dotnet-install.sh" --version 10.0.403 --install-dir "$DOTNET_ROOT" > "$L/dotnet-install.log" 2>&1; echo "dotnet install exit $?"; dotnet --version
  ;;
fetch)
  for f in x509-limbo wycheproof curve-vectors mldsa-vectors acvp-slhdsa acvp-lms cavp-sha3 pkits; do
    bash tools/fetch-$f.sh > "$L/fetch-$f.log" 2>&1; echo "fetch $f exit $?"
  done
  ACVP_DIRS="ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-KEM-encapDecap-FIPS203-tr1" bash tools/fetch-pq-vectors.sh > "$L/fetch-pq.log" 2>&1; echo "fetch pq exit $?"
  bash tools/fetch-bettertls.sh > "$L/fetch-bettertls.log" 2>&1; echo "fetch bettertls exit $?"
  ONECRYPTO_BUILD_JOBS=4 openssl_env; LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB "$ONECRYPTO_OPENSSL" version
  ;;
build) # build [project...]: the whole solution, or just the named test projects (macOS)
  if [ $# -gt 0 ]; then for p in "$@"; do nice dotnet build "tests/$p" -c Release -m:3 -nodeReuse:false > "$L/build-$p.log" 2>&1; echo "build $p exit $?"; done; exit 0; fi
  nice dotnet build OneCrypto.slnx -c Release -m:4 -nodeReuse:false > "$L/build.log" 2>&1; echo "build exit $?"
  grep -cE 'warning' "$L/build.log"; tail -3 "$L/build.log"
  ;;
core) # core [tag] [xunit args]: the core test project with the vector suites switched on
  tag=${1:-core}; shift || true
  openssl_env; export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB DYLD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB; export_vectors
  runtests OneCrypto.Tests "$tag" "$@"
  ;;
projects) # projects <project>...
  openssl_env; export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB DYLD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB; export_vectors
  for t in "$@"; do runtests "$t" "$t"; done
  ;;
validation)
  openssl_env; export_vectors
  O=$GATE_HOME/out; V=$ONECRYPTO_VECTORS
  python3 tools/diff/export-cases.py "$V" "$O/cases.jsonl" && wc -l "$O/cases.jsonl"
  ( export LD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB DYLD_LIBRARY_PATH=$ONECRYPTO_OPENSSL_LIB; ONECRYPTO_OPENSSL_BIN=$ONECRYPTO_OPENSSL OPENSSL=$ONECRYPTO_OPENSSL python3 tools/diff/openssl_driver.py "$O/cases.jsonl" "$O/openssl.tsv" )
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
  nice dotnet publish tests/AzureAotSmoke -c Release -r linux-x64 -warnaserror > "$L/aot-azure.log" 2>&1; echo "azure aot publish exit $?"; grep -cE 'warning' "$L/aot-azure.log"
  abin=$(find "$ONECRYPTO_ARTIFACTS/publish" -type f -name OneCrypto.AzureAotSmoke -perm -u+x | head -1); "$abin" > "$L/aot-azure-run.log" 2>&1; echo "azure aot run exit $?: $(tail -1 "$L/aot-azure-run.log")"
  ;;
wasm)
  node_tool; export_vectors
  timeout 900 bash tests/WasmSmoke/run.sh "$GATE_HOME/wasm-out" > "$L/wasm.log" 2>&1; echo "wasm exit $?"; tail -4 "$L/wasm.log" | cut -c1-200
  ;;
browser)
  node_tool; export_vectors
  timeout 1500 bash tests/BrowserSuite/run.sh "$GATE_HOME/browser-out" > "$L/browser.log" 2>&1; echo "browser exit $?"; tail -12 "$L/browser.log" | cut -c1-220
  cp "$GATE_HOME/browser-out/report.md" "$GATE_HOME/out/browser-report.md" 2>/dev/null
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
    # Keep what a later step reads (crash, hang and out-of-memory inputs) under out/; the corpus and build copy are not kept.
    if [ -n "$(ls -A "$ONECRYPTO_FUZZ_WORK/findings/$t" 2>/dev/null)" ]; then
      mkdir -p "$GATE_HOME/out/findings/$t" && cp -r "$ONECRYPTO_FUZZ_WORK/findings/$t/." "$GATE_HOME/out/findings/$t/"
    fi
  done
  # Each slot's build copy (about 1 GB) and fuzz work directory are removed when the slot ends.
  rm -rf "$ONECRYPTO_ARTIFACTS" "$ONECRYPTO_FUZZ_WORK" "$TMPDIR"
  ;;
*) echo "unknown stage $stage" >&2; exit 2 ;;
esac
