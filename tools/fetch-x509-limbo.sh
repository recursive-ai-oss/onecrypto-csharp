#!/usr/bin/env bash
# Fetches the x509-limbo path-validation corpus (limbo.json) at the pinned commit into $ONECRYPTO_VECTORS/x509-limbo
# (default ~/onecrypto/vectors). x509-limbo is Apache-2.0 (C2SP); only limbo.json is used and nothing is committed to the repository.
set -euo pipefail
COMMIT=1080e565f26e544bbe9cf99953be8a57c08e7e20
SHA256=845306cd442cbdac5099bceaea39467a65513084e9afc67b960515838b0b543f
dest=${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}/x509-limbo
if [ -f "$dest/.commit" ] && [ "$(cat "$dest/.commit")" = "$COMMIT" ] && [ -f "$dest/limbo.json" ]; then
  echo "x509-limbo $COMMIT already present in $dest"
  exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/l.tar.gz" "https://github.com/C2SP/x509-limbo/archive/$COMMIT.tar.gz"
actual=$(sha256sum "$tmp/l.tar.gz" | cut -d' ' -f1)
echo "tarball sha256 $actual"
[ "$actual" = "$SHA256" ] || { echo "checksum mismatch (expected $SHA256)" >&2; exit 1; }
mkdir -p "$dest"
tar -xzf "$tmp/l.tar.gz" -C "$tmp" "x509-limbo-$COMMIT/limbo.json"
cp "$tmp/x509-limbo-$COMMIT/limbo.json" "$dest/limbo.json"
echo "$COMMIT" > "$dest/.commit"
echo "fetched into $dest"
