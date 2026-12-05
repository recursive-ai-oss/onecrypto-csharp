#!/usr/bin/env bash
# Fetches the C2SP CCTV age test vectors (0BSD / CC0 / Unlicense) at the pinned commit into a cache outside the checkout.
# Only age/testdata is extracted; nothing here is committed.
#   ONECRYPTO_VECTORS  target directory (default: ~/onecrypto/vectors)
set -euo pipefail
DEST="${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}"
CCTV=50a8ecf2a220f4c8bdc4f085789b8e85c26829e7
OUT="$DEST/CCTV/age"
if [ -d "$OUT/testdata" ] && [ "$(ls "$OUT/testdata" | wc -l)" -ge 147 ]; then echo "age vectors present: $OUT/testdata"; exit 0; fi
mkdir -p "$OUT"
T=$(mktemp -d)
curl -fsSL --retry 3 -o "$T/cctv.tar.gz" "https://codeload.github.com/C2SP/CCTV/tar.gz/$CCTV"
tar -xzf "$T/cctv.tar.gz" -C "$T" "CCTV-$CCTV/age/testdata" "CCTV-$CCTV/age/README.md"
rm -rf "$OUT/testdata"
mv "$T/CCTV-$CCTV/age/testdata" "$OUT/testdata"
mv "$T/CCTV-$CCTV/age/README.md" "$OUT/README.md"
rm -rf "$T"
echo "age vectors: $(ls "$OUT/testdata" | wc -l) files in $OUT/testdata"
