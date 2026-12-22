#!/usr/bin/env bash
# Fetches the sntrup761 known-answer files of the NTRU Prime round-3 submission (NIST post-quantum project) into
# $ONECRYPTO_VECTORS/ntruprime (default ~/onecrypto/vectors). Only the KAT data files are extracted; the implementations in the
# same archive are not unpacked. Nothing is committed to the repository.
set -euo pipefail
URL=https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/NTRU-Prime-Round3.zip
SHA256=7316d8aeba2101b7cad4ef78f0118e63048a8fdd8f7e690bc8cb1a3aac67b800
root=${ONECRYPTO_VECTORS:-$HOME/onecrypto/vectors}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ ! -f "$root/ntruprime/.sha256" ] || [ "$(cat "$root/ntruprime/.sha256")" != "$SHA256" ]; then
  curl -fsSL -o "$tmp/ntruprime.zip" "$URL"
  actual=$(sha256sum "$tmp/ntruprime.zip" | cut -d' ' -f1)
  if [ "$actual" != "$SHA256" ]; then echo "checksum mismatch for $URL: $actual" >&2; exit 1; fi
  mkdir -p "$root/ntruprime/sntrup761"
  unzip -o -q -j "$tmp/ntruprime.zip" 'ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp' 'ntruprime-20201007/KAT/kem/sntrup761/kat_kem.int' -d "$root/ntruprime/sntrup761"
  echo "$SHA256" > "$root/ntruprime/.sha256"
fi
echo "NTRU Prime vectors in $root/ntruprime"
