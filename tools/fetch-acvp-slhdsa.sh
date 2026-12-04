#!/usr/bin/env bash
# Fetches the NIST ACVP SLH-DSA test vectors (key generation, signature generation and verification, both revisions) at a pinned
# commit into a cache outside the checkout. Only the internalProjection.json files (vectors with their answers) are fetched; nothing
# here is committed. The files are U.S. government work published with the NIST software notice (acknowledge NIST; keep the notice).
#   ONECRYPTO_VECTORS  target directory (default: ~/onecrypto/vectors)
set -euo pipefail
DEST="${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}/acvp"
COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$COMMIT/gen-val/json-files"
for d in SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205 SLH-DSA-sigGen-FIPS205-tr1 SLH-DSA-sigVer-FIPS205-tr1; do
  f="$DEST/$d/internalProjection.json"
  if [ ! -s "$f" ]; then
    mkdir -p "$DEST/$d"
    curl -fsSL --retry 3 -o "$f.part" "$BASE/$d/internalProjection.json" && mv "$f.part" "$f"
  fi
  sha256sum "$f"
done
