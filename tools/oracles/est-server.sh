#!/usr/bin/env bash
# Builds the globalsign EST test server (MIT) from its published module release with the standard Go toolchain, pinned by version (the Go module proxy
# checks the module against its checksum database), and runs it only as a black box. Prints the binary's directory on the last line.
#   eval "$(tools/oracles/est-server.sh --env)"  -> exports ONECRYPTO_ESTSERVER
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ver=1.0.7
dir=$ORACLES/est-$ver
if [ ! -x "$dir/estserver" ]; then
  mkdir -p "$dir"
  GOBIN=$dir GOPATH=$ORACLES/src/gopath GOMODCACHE=$ORACLES/src/gopath/pkg/mod GOFLAGS=-mod=mod go install "github.com/globalsign/est/cmd/estserver@v$ver"
fi
if [ "${1:-}" = --env ]; then
  echo "export ONECRYPTO_ESTSERVER=$dir/estserver"
else
  echo "$dir"
fi
