#!/usr/bin/env bash
# Installs RNP (`rnp`, `rnpkeys`) from the distro packages, extracted user-locally, so it is only executed. Version is whatever the
# distribution carries (recorded in VERSION); RNP ships no sop driver.
#   tools/oracles/rnp.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
dir=$ORACLES/rnp-distro
if [ ! -x "$dir/usr/bin/rnp" ]; then
  mkdir -p "$dir/dl"
  # Debian's RNP 0.17.1 needs Botan 2, which current Ubuntu no longer carries: take the matching Debian packages, extracted user-locally.
  pool=https://deb.debian.org/debian/pool/main
  for u in r/rnp/rnp_0.17.1-1+b1_amd64.deb r/rnp/librnp0_0.17.1-1+b1_amd64.deb b/botan/libbotan-2-19_2.19.5+dfsg-4_amd64.deb s/sexpp/libsexpp0_0.8.7-4+b1_amd64.deb; do
    curl -fsSL --retry 3 -o "$dir/dl/$(basename "$u")" "$pool/$u"
  done
  (cd "$dir/dl" && apt-get download libjson-c5 libtspi1 2>&1 | tail -1 || true)
  (cd "$dir/dl" && sha256sum *.deb > SHA256SUMS)
  for d in "$dir"/dl/*.deb; do dpkg -x "$d" "$dir"; done
fi
export LD_LIBRARY_PATH=$dir/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
"$dir/usr/bin/rnp" --version | head -3 | tee "$dir/VERSION"
