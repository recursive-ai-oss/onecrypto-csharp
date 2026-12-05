#!/usr/bin/env bash
# Installs the minisign 0.12 release binary (SHA-256 checked against minisign.sha256) under the oracle cache. It is only executed.
#   tools/oracles/minisign.sh         installs and prints the version
#   tools/oracles/minisign.sh --env   prints a PATH export
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
HERE=$(dirname "${BASH_SOURCE[0]}")
VER=0.12
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) ASSET=minisign-$VER-linux.tar.gz; KEY=linux ;;
  Darwin-arm64) ASSET=minisign-$VER-macos.zip; KEY=macos ;;
  *) echo "no minisign release for $(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac
DIR=$ORACLES/minisign-$VER
if [ ! -d "$DIR/bin" ]; then
  mkdir -p "$DIR/bin"
  PIN=$(grep "^$KEY " "$HERE/minisign.sha256" | cut -d' ' -f2 || true)
  fetch_pinned "https://github.com/jedisct1/minisign/releases/download/$VER/$ASSET" "$PIN" "$DIR/$ASSET"
  case "$ASSET" in
    *.tar.gz) ARCH=$(uname -m); tar -xzf "$DIR/$ASSET" -C "$DIR/bin" --strip-components=2 "minisign-linux/$ARCH/minisign" 2>/dev/null ;;
    *.zip) unzip -qo "$DIR/$ASSET" -d "$DIR/x" && find "$DIR/x" -name minisign -type f -exec cp {} "$DIR/bin/" \; ;;
  esac
fi
if [ "${1:-}" = --env ]; then echo "export PATH=$DIR/bin:\$PATH"; else "$DIR/bin/minisign" -v; fi
