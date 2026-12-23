#!/usr/bin/env bash
# Fetches the NIST ACVP safe-prime and finite-field shared-secret vectors (SP 800-56A Rev. 3) at a pinned ACVP-Server commit
# into $ONECRYPTO_VECTORS/acvp (default ~/onecrypto/vectors). Only the JSON files are read; nothing is committed to the repository.
# NIST software notice: use, copy and distribute provided the notice stays intact; acknowledge NIST.
set -euo pipefail
commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files
dest=${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}/acvp
for entry in \
  KAS-FFC-SSC-Sp800-56Ar3:08d69d526dcabec046bc6df38304c0648ee1dca575ea5986b69636d94756c06d \
  safePrimes-keyGen-1.0:57319d896048b52672acbb7d23b79e3ebd15a0d3d33dad91d77c2a49e284e752 \
  safePrimes-keyVer-1.0:2fd6d105483d2897a54c88587bffc69316e9fb4d5c9f58679ce29d8f73e73d3e; do
  d=${entry%:*}
  mkdir -p "$dest/$d"
  [ -s "$dest/$d/internalProjection.json" ] || curl -fsSL -o "$dest/$d/internalProjection.json" "$base/$d/internalProjection.json"
  echo "${entry#*:}  $dest/$d/internalProjection.json" | sha256sum -c -
done
