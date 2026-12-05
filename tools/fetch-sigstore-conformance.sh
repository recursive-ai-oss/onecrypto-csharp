#!/usr/bin/env bash
# Fetches the sigstore-conformance verification fixtures (Apache-2.0) at the pinned commit, and the Sigstore public-good production
# trusted root the default cases are verified against, into a cache outside the checkout. Nothing here is committed.
# The trusted root is public data fetched from the TUF repository's targets path without running TUF; for the conformance run only.
#   ONECRYPTO_VECTORS  target directory (default: ~/onecrypto/vectors)
set -euo pipefail
DEST="${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}"
COMMIT=acb38c9ee4274fa058127e6a5a4cdb9e94e449e1
OUT="$DEST/sigstore-conformance"
if [ ! -d "$OUT/assets" ]; then
  mkdir -p "$OUT"
  T=$(mktemp -d)
  curl -fsSL --retry 3 -o "$T/c.tar.gz" "https://codeload.github.com/sigstore/sigstore-conformance/tar.gz/$COMMIT"
  tar -xzf "$T/c.tar.gz" -C "$T" "sigstore-conformance-$COMMIT/test/assets" "sigstore-conformance-$COMMIT/docs/cli_protocol.md"
  mv "$T/sigstore-conformance-$COMMIT/test/assets" "$OUT/assets"
  mv "$T/sigstore-conformance-$COMMIT/docs/cli_protocol.md" "$OUT/cli_protocol.md"
  rm -rf "$T"
fi
fetch_root() { # name tuf-base
  local f="$OUT/$1-trusted_root.json"
  [ -s "$f" ] && return 0
  local name
  # TUF consistent snapshots: timestamp.json -> N.snapshot.json -> M.targets.json -> the trusted_root target file.
  name=$(python3 - "$2" <<'PY'
import json, sys, urllib.request
base = sys.argv[1]
get = lambda u: json.load(urllib.request.urlopen(u))
ts = get(base + "/timestamp.json")["signed"]["meta"]["snapshot.json"]["version"]
snap = get(f"{base}/{ts}.snapshot.json")["signed"]["meta"]["targets.json"]["version"]
targets = get(f"{base}/{snap}.targets.json")["signed"]["targets"]
k = [k for k in targets if k.endswith("trusted_root.json")][0]
print(targets[k]["hashes"]["sha256"] + "." + k)
PY
)
  curl -fsSL "$2/targets/$name" -o "$f.part" && mv "$f.part" "$f"
  echo "$1 trusted root: $name $(sha256sum "$f" | cut -d' ' -f1)"
}
fetch_root production https://tuf-repo-cdn.sigstore.dev
fetch_root staging https://tuf-repo-cdn.sigstage.dev || true
echo "sigstore-conformance fixtures: $(ls "$OUT/assets/bundle-verify" | wc -l) entries in $OUT/assets/bundle-verify"
