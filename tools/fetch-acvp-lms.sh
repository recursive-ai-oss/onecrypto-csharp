#!/usr/bin/env bash
# Fetches the NIST ACVP LMS vector directories (RFC 8554 and SP 800-208) at a pinned ACVP-Server commit into
# $ONECRYPTO_VECTORS/acvp (default ~/onecrypto/vectors). Only the JSON files are read; nothing is committed to the repository.
# NIST software notice: use, copy and distribute provided the notice stays intact; acknowledge NIST.
set -euo pipefail
commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files
dest=${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}/acvp
for d in LMS-keyGen-1.0 LMS-sigGen-1.0 LMS-sigGen-SP800-208 LMS-sigVer-1.0 LMS-sigVer-SP800-208; do
  mkdir -p "$dest/$d"
  for f in prompt.json expectedResults.json internalProjection.json; do
    [ -s "$dest/$d/$f" ] || curl -fsSL -o "$dest/$d/$f" "$base/$d/$f" || rm -f "$dest/$d/$f"
  done
done
ls -l "$dest"/LMS-*/ | grep -c json
