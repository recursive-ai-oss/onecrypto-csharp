#!/usr/bin/env bash
# Signs and verifies a detached CAdES signature over a 1 GiB file through the streaming entry points and reports the peak resident memory of each step, to show
# that the content is processed in constant memory. Run from anywhere with the .NET 10 SDK on PATH.
#   tools/ades-stream-1gib.sh <work dir> [size in MiB, default 1024]      (needs the size again in disk; files are removed at the end)
set -euo pipefail
work=${1:?usage: ades-stream-1gib.sh <work dir> [MiB]}
mib=${2:-1024}
mkdir -p "$work"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
dotnet build -c Release tools/ades-stream -v quiet -clp:NoSummary -o "$work/cli"
cli="$work/cli/onecrypto-ades-stream"
head -c $((mib * 1048576)) /dev/urandom >"$work/in"
"$cli" make-pki "$work/pki"
for level in basic timestamped; do
  /usr/bin/time -f "$level sign ($mib MiB): %e s, peak RSS %M KiB" "$cli" sign "$work/pki" "$work/in" $level
  /usr/bin/time -f "$level verify ($mib MiB): %e s, peak RSS %M KiB" "$cli" verify "$work/pki" "$work/in"
done
# Raise the time-stamped signature to B-LTA (reads the content again for the archive time-stamp), then verify it.
/usr/bin/time -f "archive augment ($mib MiB): %e s, peak RSS %M KiB" "$cli" augment "$work/pki" "$work/in"
/usr/bin/time -f "archive verify ($mib MiB): %e s, peak RSS %M KiB" "$cli" verify "$work/pki" "$work/in"
# A changed last byte must fail.
printf '\x01' | dd of="$work/in" bs=1 seek=$((mib * 1048576 - 1)) conv=notrunc status=none
if "$cli" verify "$work/pki" "$work/in"; then echo "TAMPERED FILE ACCEPTED"; exit 1; else echo "tampered file refused"; fi
rm -f "$work/in"
