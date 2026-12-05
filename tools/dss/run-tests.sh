#!/usr/bin/env bash
# Prepares the DSS libraries and runs the DSS interop tests of the AdES test project against them (run from the repository root).
# Needs a JDK on PATH, the .NET SDK, and OpenSSL for the OpenSSL-made inputs (tools/oracles/openssl.sh --env).
set -uo pipefail
export ONECRYPTO_ORACLES=${ONECRYPTO_ORACLES:-$HOME/onecrypto/oracles}
export TMPDIR=${TMPDIR:-$PWD/.cache/tmp}
mkdir -p "$TMPDIR"
rm -rf "$TMPDIR/onecrypto-dss"
eval "$(tools/oracles/openssl.sh --env)" >/dev/null 2>&1
ONECRYPTO_DSS_HOME=$(tools/oracles/eu-dss-cades.sh 2>/dev/null | tail -1)
export ONECRYPTO_DSS_HOME
log="$TMPDIR/dss-test.log"
dotnet test --no-build tests/OneCrypto.AdES.Tests/OneCrypto.AdES.Tests.csproj --filter-class '*DssInteropTests' > "$log" 2>&1
grep -E '^failed|total|succeeded|skipped' "$log" | cut -c60-200 | head -24
cat "$TMPDIR"/onecrypto-dss/*/dss.log 2>/dev/null | grep -v '^\s*at ' | grep -E 'format=|Exception|error|warning|^\$ ' | cut -c1-230 | sort | uniq -c | sort -rn | head -"${LINES_SHOWN:-30}"
