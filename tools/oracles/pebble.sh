#!/usr/bin/env bash
# Installs Pebble (the ACME test server, MPL-2.0) and its challenge test server from the project's published release (linux amd64), pinned by SHA-256,
# and prints the directory that holds the binaries on the last line. They are only ever executed as black boxes.
#   tools/oracles/pebble.sh                    -> .../pebble-2.10.3
#   eval "$(tools/oracles/pebble.sh --env)"    -> exports ONECRYPTO_PEBBLE and ONECRYPTO_PEBBLE_CHALLTESTSRV
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ver=2.10.3
dir=$ORACLES/pebble-$ver
if [ ! -x "$dir/linux/amd64/pebble" ]; then
  mkdir -p "$dir/dl"
  base=https://github.com/letsencrypt/pebble/releases/download/v$ver
  fetch_pinned "$base/pebble-linux-amd64.tar.gz" 7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2 "$dir/dl/pebble.tar.gz"
  fetch_pinned "$base/pebble-challtestsrv-linux-amd64.tar.gz" 00b2c5ef525cd8ad56cda898a7cac6169a10b0fd3f2a7456fe0cec92e7b36cb6 "$dir/dl/challtestsrv.tar.gz"
  tar -xzf "$dir/dl/pebble.tar.gz" -C "$dir" --strip-components=1
  tar -xzf "$dir/dl/challtestsrv.tar.gz" -C "$dir" --strip-components=1
fi
bin=$dir/linux/amd64/pebble
chall=$dir/linux/amd64/pebble-challtestsrv
chmod +x "$bin" "$chall"
if [ "${1:-}" = --env ]; then
  echo "export ONECRYPTO_PEBBLE=$bin ONECRYPTO_PEBBLE_CHALLTESTSRV=$chall"
else
  echo "$dir"
fi
