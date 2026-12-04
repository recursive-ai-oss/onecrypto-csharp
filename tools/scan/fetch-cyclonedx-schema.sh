#!/usr/bin/env bash
# Fetches the CycloneDX 1.6 JSON schema (and the two schemas it references) at a pinned commit of the CycloneDX
# specification repository (Apache-2.0). Nothing is committed; the files go under the cache directory.
#
#   tools/scan/fetch-cyclonedx-schema.sh [cache dir]      prints the directory holding the schema files
set -euo pipefail
commit="0bd48c88d1b1877c7a3536252e06893850763190"
dest="${1:-${ONECRYPTO_CACHE:-$HOME/onecrypto/cache}/cyclonedx-$commit}"
mkdir -p "$dest"
for f in bom-1.6.schema.json spdx.schema.json jsf-0.82.schema.json; do
  [ -s "$dest/$f" ] || curl -fsSL --retry 3 -o "$dest/$f" "https://raw.githubusercontent.com/CycloneDX/specification/$commit/schema/$f"
done
sha256sum "$dest"/*.json >&2
echo "$dest"
