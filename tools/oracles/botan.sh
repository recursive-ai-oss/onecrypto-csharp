#!/usr/bin/env bash
# Installs Botan's released command-line tool user-locally (run black-box only) and prints its path on the last line:
#   tools/oracles/botan.sh                     -> .../usr/bin/botan
#   eval "$(tools/oracles/botan.sh --env)"      -> exports ONECRYPTO_BOTAN and the library path it needs
# Linux only: the distribution's `botan` and `libbotan-3-10` packages (3.10.0+dfsg-2) and `libtspi1` (0.3.15-1, which the Ubuntu build links), downloaded with apt-get and extracted with
# dpkg -x, checked against the pinned SHA-256 below (a version without a pin is refused). Botan is BSD-2-Clause; it is only ever executed.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
dir=$ORACLES/botan-3.10.0
bin=$dir/usr/bin/botan
if [ ! -x "$bin" ]; then
  mkdir -p "$dir/dl"
  (cd "$dir/dl" && apt-get download botan libbotan-3-10 libtspi1 >/dev/null 2>&1)
  for d in "$dir"/dl/*.deb; do
    sum=$(sha256sum "$d" | cut -d' ' -f1)
    case "$sum" in
      a52fef37be5c59495d744ef69a3bb40776bfa0d246d4b6c6d902619a11fb6638|2057164b3e856bf76ee693ea1c3763709e3c3fd91456f876682ac79d67915798|84024a962597c5890f0265bb0c8675827aa582b29bbd1fb7ab84c8a5077313d8) ;;
      *) echo "unpinned package $(basename "$d") sha256 $sum" >&2; exit 3 ;;
    esac
    dpkg -x "$d" "$dir"
  done
fi
lib=$(dirname "$(ls "$dir"/usr/lib/*/libbotan-3.so.* | head -1)")
if [ "${1:-}" = --env ]; then
  echo "export ONECRYPTO_BOTAN=$bin LD_LIBRARY_PATH=$lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
else
  echo "$bin"
fi
