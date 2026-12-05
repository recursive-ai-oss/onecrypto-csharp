#!/usr/bin/env bash
# Installs step-ca (Apache-2.0, the Smallstep certificate authority) and the step command-line tool from the projects' published linux amd64 releases,
# pinned by SHA-256. They are only ever executed as black boxes. Prints the directory with both binaries on the last line.
#   eval "$(tools/oracles/step-ca.sh --env)"  -> exports ONECRYPTO_STEP_CA and ONECRYPTO_STEP
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ca_ver=0.30.2
step_ver=0.31.0
dir=$ORACLES/step-ca-$ca_ver
if [ ! -x "$dir/step-ca" ] || [ ! -x "$dir/step" ]; then
  mkdir -p "$dir/dl"
  fetch_pinned "https://github.com/smallstep/certificates/releases/download/v$ca_ver/step-ca_linux_amd64.tar.gz" 1726ee7b6a24c67abb8c9e96ad671623b29b3d34f6a712f7087495f31331e54b "$dir/dl/step-ca.tgz"
  fetch_pinned "https://github.com/smallstep/cli/releases/download/v$step_ver/step_linux_amd64.tar.gz" 2bc654b26ca467848edb764620d6f17febea9d7d3629368b76dd20ce40c6ef32 "$dir/dl/step.tgz"
  tar -xzf "$dir/dl/step-ca.tgz" -C "$dir/dl"
  tar -xzf "$dir/dl/step.tgz" -C "$dir/dl"
  cp "$dir/dl/step-ca_linux_amd64/step-ca" "$dir/step-ca"
  cp "$dir/dl/step_linux_amd64/bin/step" "$dir/step"
  chmod +x "$dir/step-ca" "$dir/step"
fi
if [ "${1:-}" = --env ]; then
  echo "export ONECRYPTO_STEP_CA=$dir/step-ca ONECRYPTO_STEP=$dir/step"
else
  echo "$dir"
fi
