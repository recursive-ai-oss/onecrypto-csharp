#!/usr/bin/env bash
# Runs every sigstore-conformance bundle-verify fixture through the onecrypto-files client and compares the verdict with the expectation
# the fixture's directory name carries (a name ending in _fail must be rejected). Prints one line per case and the totals.
#   ONECRYPTO_FILES_CLI   command that runs tools/files-cli
#   ONECRYPTO_VECTORS     vector cache (default: ~/onecrypto/vectors); tools/fetch-sigstore-conformance.sh fills it
set -uo pipefail
V="${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}/sigstore-conformance"
A="$V/assets/bundle-verify"
export SIGSTORE_TRUSTED_ROOTS="$V"
CLI=${ONECRYPTO_FILES_CLI:?set ONECRYPTO_FILES_CLI}
IDENTITY_DEFAULT='https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main'
ISSUER_DEFAULT='https://token.actions.githubusercontent.com'
pass=0; fail=0
for d in "$A"/*/; do
  n=$(basename "$d")
  art="$d/artifact"; [ -f "$art" ] || art="$A/a.txt"
  args=(--bundle "$d/bundle.sigstore.json")
  if [ -f "$d/key.pub" ]; then args+=(--key "$d/key.pub"); else
    args+=(--certificate-identity "$( [ -f "$d/identity" ] && cat "$d/identity" || echo "$IDENTITY_DEFAULT")" --certificate-oidc-issuer "$( [ -f "$d/issuer" ] && cat "$d/issuer" || echo "$ISSUER_DEFAULT")")
  fi
  [ -f "$d/trusted_root.json" ] && args+=(--trusted-root "$d/trusted_root.json")
  out=$($CLI sigstore-verify "${args[@]}" "$art" 2>&1); rc=$?
  want=0; case "$n" in *_fail) want=1 ;; esac
  got=$([ $rc = 0 ] && echo 0 || echo 1)
  if [ "$got" = "$want" ]; then pass=$((pass+1)); echo "ok    $n"; else fail=$((fail+1)); echo "FAIL  $n  (rc=$rc) $(echo "$out" | head -2 | tr '\n' ' ' | cut -c1-200)"; fi
done
echo "conformance verify cases: $((pass+fail)), passed $pass, failed $fail"
[ "$fail" = 0 ]
