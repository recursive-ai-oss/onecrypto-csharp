#!/usr/bin/env bash
# Installs the age and rage release binaries (pinned versions, SHA-256 checked against age.sha256) under the oracle cache.
# They are only executed; no source is fetched or read.
#   tools/oracles/age.sh          installs age 1.4.0 and rage 0.13.0 and prints their versions
#   tools/oracles/age.sh --env    prints a PATH export for both
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
HERE=$(dirname "${BASH_SOURCE[0]}")
AGE_VER=1.4.0
RAGE_VER=0.13.0
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  AGE_ASSET=linux-amd64;  RAGE_ASSET=x86_64-linux ;;
  Linux-aarch64) AGE_ASSET=linux-arm64;  RAGE_ASSET=arm64-linux ;;
  Darwin-arm64)  AGE_ASSET=darwin-arm64; RAGE_ASSET=arm64-darwin ;;
  *) echo "no age release for $(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac
pin() { grep "^$1 " "$HERE/age.sha256" | cut -d' ' -f2 || true; }
AGE_DIR=$ORACLES/age-$AGE_VER
RAGE_DIR=$ORACLES/rage-$RAGE_VER
if [ ! -x "$AGE_DIR/age/age" ]; then
  mkdir -p "$AGE_DIR"
  fetch_pinned "https://github.com/FiloSottile/age/releases/download/v$AGE_VER/age-v$AGE_VER-$AGE_ASSET.tar.gz" "$(pin "$AGE_ASSET")" "$AGE_DIR/age.tar.gz"
  tar -xzf "$AGE_DIR/age.tar.gz" -C "$AGE_DIR"
fi
if [ ! -x "$RAGE_DIR/rage/rage" ]; then
  mkdir -p "$RAGE_DIR"
  fetch_pinned "https://github.com/str4d/rage/releases/download/v$RAGE_VER/rage-v$RAGE_VER-$RAGE_ASSET.tar.gz" "$(pin "$RAGE_ASSET")" "$RAGE_DIR/rage.tar.gz"
  tar -xzf "$RAGE_DIR/rage.tar.gz" -C "$RAGE_DIR"
fi
if [ "${1:-}" = --env ]; then
  echo "export PATH=$AGE_DIR/age:$RAGE_DIR/rage:\$PATH"
else
  "$AGE_DIR/age/age" --version
  "$RAGE_DIR/rage/rage" --version
fi
