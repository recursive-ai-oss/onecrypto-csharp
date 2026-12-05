#!/usr/bin/env bash
# Installs the Debian/Ubuntu signify-openbsd package (OpenBSD signify, portable build) user-locally with apt-get download and dpkg -x.
# The binary is only executed. The package file's SHA-256 is checked against signify.sha256.
#   tools/oracles/signify.sh         installs and prints the path
#   tools/oracles/signify.sh --env   prints a PATH export
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
HERE=$(dirname "${BASH_SOURCE[0]}")
DIR=$ORACLES/signify-openbsd-32
if [ ! -x "$DIR/usr/bin/signify-openbsd" ]; then
  mkdir -p "$DIR"
  ( cd "$DIR" && apt-get download signify-openbsd >/dev/null )
  DEB=$(ls "$DIR"/signify-openbsd_*.deb | head -1)
  PIN=$(cut -d' ' -f1 "$HERE/signify.sha256" | head -1 || true)
  ACT=$(sha256sum "$DEB" | cut -d' ' -f1)
  if [ -n "$PIN" ] && [ "$ACT" != "$PIN" ]; then echo "checksum mismatch for $DEB: $ACT" >&2; exit 1; fi
  echo "signify deb sha256 $ACT"
  dpkg -x "$DEB" "$DIR"
fi
if [ "${1:-}" = --env ]; then echo "export PATH=$DIR/usr/bin:\$PATH"; else echo "$DIR/usr/bin/signify-openbsd"; fi
