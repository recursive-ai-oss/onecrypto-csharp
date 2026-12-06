#!/usr/bin/env bash
# The release-gate timing and speed rows, in named groups that each fit a 20-minute slot of one benchmark lease. Run from the
# repository root with the .NET 10 SDK on PATH (PERF_NO_WQ=1 when the machine has no work queue; PERF_CLASS=bench for a publishable run).
#
#   tools/gate-rows.sh list
#   tools/gate-rows.sh run <group> <outdir> [scale]
#
# Groups:
#   timing-classical  key-secret targets: AES-OCB/EAX/KW, ChaCha20-Poly1305, Camellia, CAST5, IDEA, Twofish, Blowfish, OpenPGP session-key
#                     and secret-key glue, CMS CBC, Ed25519/Ed448, X25519/X448, Argon2i
#   timing-slh-age    SLH-DSA SHA2-128f and SHA2-192f (every secret target), age X25519 identity, X-Wing
#   bench-core1       speed rows: curves, AES modes, key wrap, Camellia, legacy ciphers, Argon2, scrypt, fallbacks, ASN.1
#   bench-core2       speed rows: X.509, CMS, PKCS#8/#12, path validation, time-stamps, OpenPGP
#
# The speed groups run BenchmarkDotNet with --quick (2 warm-ups, 6 iterations) so that each fits its slot; QUICK= (empty) selects the default counts.
# [scale] multiplies the call counts of the timing groups (default 1; 0.05 for a wiring check). The post-quantum rows that did not change
# since the 0.5 release are not part of any group. macOS ships bash 3.2: no associative arrays.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

TIMING=tests/Timing/OneCrypto.Timing.csproj
export DOTNET_TieredCompilation=0 DOTNET_TieredPGO=0 DOTNET_ReadyToRun=0

scaled() { awk -v n="$1" -v s="${SCALE:-1}" 'BEGIN{printf "%d", n*s}'; }

# t <target or primitive> <calls>: one dudect run, JSON beside the others, a flag makes the group's exit status non-zero.
t() {
  local name=$1 n; n=$(scaled "$2")
  local file=${name//[ \/+()]/-}
  echo "load before $name: $(uptime | sed 's/.*load average[s]*: //')" >> "$OUT/load.log"
  local t0; t0=$(date +%s)
  dotnet run --no-build -c Release --project "$TIMING" -- run "$name" --n "$n" --out "$OUT/$file.json" >> "$OUT/$file.log" 2>&1 || RC=1
  echo "$name N=$n $(( $(date +%s) - t0 ))s" >> "$OUT/durations.log"
}

timing_classical() {
  for p in Camellia-128 Camellia-256 CAST5 IDEA Twofish-128 Twofish-256 AES-OCB AES-EAX AES-KW ChaCha20-Poly1305 \
           OpenPgpSecretKeyUnlock CmsCbc Argon2i; do t "$p" 1000000; done
  # The RSA PKESK target is a platform residual with no timing claim (milliseconds a call): left out, as in timing-groups.sh.
  for o in checksum-unpadded-v6-key-bytes checksum-unpadded-v6-key-bytes-control checksum-padded-ecdh-key-bytes checksum-padded-ecdh-key-bytes-control checksum-padded-ecdh-bad-padding-vs-bad-checksum; do t "OpenPgpSessionKey/$o" 1000000; done
  for p in Ed25519 Ed448 X25519 X448; do t "$p" "${CURVE_N:-500000}"; done
  # Blowfish builds a key object in about a millisecond: fewer calls, and the control beside each target.
  for o in decrypt-key control-decrypt-key key-setup control-key-setup decrypt-data; do t "Blowfish/$o" "${BLOWFISH_N:-60000}"; done
}

timing_slh_age() {
  for set in SLH-DSA-SHA2-128f SLH-DSA-SHA2-192f; do
    for o in sign-sk-prf keygen-sk-seed sign-sk-seed sign-sk-seed-control sign-sk-seed-matched; do t "$set/$o" "${SLH_N:-1500}"; done
  done
  t "age X25519 identity" 300000
  t "X-Wing (age mlkem768x25519)" 300000
  t "ML-KEM-768 key interface" 300000
}

bench() {
  local globs=("$@") quick=--quick
  if [ "${QUICK-unset}" = "" ]; then quick=; fi
  dotnet build -c Release bench/OneCrypto.Benchmarks -v quiet -clp:NoSummary || exit 1
  local tmo=; if command -v timeout >/dev/null; then tmo="timeout ${BENCH_TIMEOUT:-1500}"; fi
  $tmo dotnet run --no-build -c Release --project bench/OneCrypto.Benchmarks -- \
    --filter "${globs[@]}" $quick --artifacts "$OUT/artifacts" --summary "$OUT/summary.json"
}

bench_core1() {
  # GLOBS overrides the filter (to re-run part of the group). The SHA-3 row compares against the platform's SHA-3, which macOS lacks.
  if [ -n "${GLOBS:-}" ]; then bench $GLOBS; return; fi
  bench '*Ed25519Benchmarks*' '*Ed448Benchmarks*' '*X25519Benchmarks*' '*X448Benchmarks*' '*OcbEncryptRows*' '*OcbDecryptRows*' \
        '*EaxEncryptRows*' '*EaxDecryptRows*' '*KeyWrapRows*' '*KeyUnwrapRows*' '*CamelliaCbc*' '*LegacyCbcDecryptRows*' \
        '*Argon2Rows*' '*Argon2NativeRows*' '*ScryptRows*' '*Sha3FallbackRows*' '*ChaChaFallbackRows*' '*Asn1Benchmarks*'
}

bench_core2() {
  bench '*CertificateParseRows*' '*CertificateVerifyRows*' '*CmsSignRows*' '*CmsVerifyRows*' '*CmsEnvelopeRows*' '*CmsEcdhRows*' \
        '*Pkcs12LoadRows*' '*Pkcs8DecryptRows*' '*ValidationRows*' '*TsaVerifyRows*' '*TsaIssueRows*' '*OcspIssueRows*' \
        '*PgpSignRows*' '*PgpVerifyRows*' '*PgpPasswordEncryptRows*' '*PgpPasswordDecryptRows*'
}

case "${1:-}" in
  list) sed -n '/^# Groups:/,/^#$/p' "${BASH_SOURCE[0]}" ;;
  run)
    g=${2:?group}; OUT=${3:?outdir}; SCALE=${4:-1}; RC=0
    mkdir -p "$OUT"
    case "$g" in
      timing-classical|timing-slh-age) dotnet build -c Release "$TIMING" -v quiet -clp:NoSummary || exit 1; fn=${g//-/_} ;;
      bench-core1|bench-core2) fn=${g//-/_} ;;
      *) echo "unknown group '$g'; try 'list'" >&2; exit 2 ;;
    esac
    export OUT SCALE RC
    PERF_CORES=${PERF_CORES:-2} tools/perf-run.sh "$OUT" "${PERF_MAX:-25m}" "onecrypto gate $g" -- bash -c "$(declare -f scaled t timing_classical timing_slh_age bench bench_core1 bench_core2); TIMING=$TIMING; OUT='$OUT'; SCALE='$SCALE'; RC=0; $fn; exit \$RC"
    ;;
  *) echo "usage: tools/gate-rows.sh list|run <group> <outdir> [scale]" >&2; exit 2 ;;
esac
