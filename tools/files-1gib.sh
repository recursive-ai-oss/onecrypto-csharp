#!/usr/bin/env bash
# Encrypts and decrypts a 1 GiB file with age (X25519 and the post-quantum hybrid recipient) through tools/files-cli and reports the peak resident
# memory of each step, to show that the payload is processed in constant memory. Run from the repository root with the .NET 10 SDK on PATH.
#   tools/files-1gib.sh <work dir>      (needs about 3 GiB of disk; the files are removed at the end)
set -euo pipefail
work=${1:?usage: files-1gib.sh <work dir>}
mkdir -p "$work"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
dotnet build -c Release tools/files-cli -v quiet -clp:NoSummary -o "$work/cli"
cli="$work/cli/onecrypto-files"
head -c 1073741824 /dev/urandom >"$work/in"
sha_in=$(sha256sum <"$work/in" | cut -d' ' -f1)
for kind in classical pq; do
  if [ "$kind" = pq ]; then "$cli" age-keygen pq >"$work/keys"; else "$cli" age-keygen >"$work/keys"; fi
  head -1 "$work/keys" >"$work/id"
  recipient=$(tail -1 "$work/keys")
  /usr/bin/time -f "$kind encrypt: %e s, peak RSS %M KiB" "$cli" age-encrypt -r "$recipient" "$work/in" "$work/enc"
  /usr/bin/time -f "$kind decrypt: %e s, peak RSS %M KiB" "$cli" age-decrypt -i "$work/id" "$work/enc" "$work/out"
  sha_out=$(sha256sum <"$work/out" | cut -d' ' -f1)
  [ "$sha_in" = "$sha_out" ] && echo "$kind: round trip identical" || { echo "$kind: MISMATCH"; exit 1; }
  echo "$kind: encrypted size $(stat -c %s "$work/enc")"
done
rm -f "$work/in" "$work/enc" "$work/out" "$work/id" "$work/keys"
