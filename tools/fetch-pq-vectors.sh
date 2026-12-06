#!/usr/bin/env bash
# Fetches the post-quantum vector files we use, at pinned commits, into $ONECRYPTO_VECTORS (default ~/onecrypto/vectors):
#   acvp/<algorithm-dir>/   NIST ACVP-Server gen-val/json-files (JSON only; the server code is not extracted)
#   CCTV-pq/ML-KEM, CCTV-pq/ML-DSA   C2SP CCTV data files (generators and go.mod files are removed)
# Nothing is committed to the repository. ACVP_DIRS (space separated) chooses the ACVP directories; the default is ML-KEM.
set -euo pipefail
ACVP_COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
ACVP_SHA256=347a7fae6af9c8141c2cb620ac096dc000ad0bbb7f63d41e4a70dec864d4a302
CCTV_COMMIT=b88c4b206254ac543df240097e0f1fcc6a664821
CCTV_SHA256=82d102deed108de721d3fafd64bad7eb78745c5e88090ba86bce168aecd84615
root=${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}
ACVP_DIRS=${ACVP_DIRS-"ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203 ML-KEM-encapDecap-FIPS203-tr1"}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$root/acvp" "$root/CCTV-pq"

fetch() { # url sha256 file
  curl -fsSL -o "$3" "$1"
  actual=$(sha256sum "$3" | cut -d' ' -f1)
  if [ "$actual" != "$2" ]; then echo "checksum mismatch for $1: $actual" >&2; exit 1; fi
}

if [ ! -f "$root/CCTV-pq/.commit" ] || [ "$(cat "$root/CCTV-pq/.commit")" != "$CCTV_COMMIT" ]; then
  fetch "https://codeload.github.com/C2SP/CCTV/tar.gz/$CCTV_COMMIT" "$CCTV_SHA256" "$tmp/cctv.tgz"
  tar -xzf "$tmp/cctv.tgz" -C "$tmp" "CCTV-$CCTV_COMMIT/ML-KEM" "CCTV-$CCTV_COMMIT/ML-DSA"
  rm -rf "$root/CCTV-pq/ML-KEM" "$root/CCTV-pq/ML-DSA"
  cp -r "$tmp/CCTV-$CCTV_COMMIT/ML-KEM" "$tmp/CCTV-$CCTV_COMMIT/ML-DSA" "$root/CCTV-pq/"
  find "$root/CCTV-pq" \( -name '*.go' -o -name go.mod -o -name go.sum \) -delete
  echo "$CCTV_COMMIT" > "$root/CCTV-pq/.commit"
fi

if [ -n "$ACVP_DIRS" ] && { [ ! -f "$root/acvp/.commit" ] || [ "$(cat "$root/acvp/.commit")" != "$ACVP_COMMIT" ]; }; then
  fetch "https://codeload.github.com/usnistgov/ACVP-Server/tar.gz/$ACVP_COMMIT" "$ACVP_SHA256" "$tmp/acvp.tgz"
  for d in $ACVP_DIRS; do
    tar -xzf "$tmp/acvp.tgz" -C "$tmp" "ACVP-Server-$ACVP_COMMIT/gen-val/json-files/$d"
    rm -rf "$root/acvp/$d"
    cp -r "$tmp/ACVP-Server-$ACVP_COMMIT/gen-val/json-files/$d" "$root/acvp/$d"
    find "$root/acvp/$d" -type f ! -name '*.json' -delete
  done
  echo "$ACVP_COMMIT" > "$root/acvp/.commit"
fi
echo "post-quantum vectors in $root"
