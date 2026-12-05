#!/usr/bin/env bash
# Streams a large message through 'onecrypto fix re-encrypt' (CMS to an ML-KEM recipient, OpenPGP to another key) and prints each step's peak resident
# memory, to show that it stays flat whatever the size. The new messages are decrypted again and compared with the input.
# Usage: tools/fix/stream.sh <path to onecrypto.dll> <work dir (large, not RAM-backed)> [size in MiB, default 1024]
# Environment: OPENSSL (default: openssl on PATH, 3.5 or newer).
set -eu
DLL=${1:?onecrypto.dll}; W=${2:?work dir}; MIB=${3:-1024}
OPENSSL=${OPENSSL:-openssl}
rm -rf "$W"; mkdir -p "$W"; cd "$W"
# A self-built OpenSSL has no default configuration file; a minimal one is enough for req and x509.
printf "[req]\ndistinguished_name=dn\n[dn]\n" > "$PWD/openssl.cnf"; export OPENSSL_CONF="$PWD/openssl.cnf"
fix() { /usr/bin/time -f "  peak %M KiB, %e s" dotnet "$DLL" fix "$@"; }
sop() { dotnet "$DLL" sop "$@"; }

# CMS: an RSA-encrypted streamed message, opened with the RSA key and encrypted again to an ML-KEM certificate issued by a test root.
$OPENSSL req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -subj "/CN=Stream Root" -days 30 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
$OPENSSL req -newkey rsa:2048 -nodes -keyout rcpt.key -out rcpt.csr -subj "/CN=Stream Recipient" 2>/dev/null
printf 'keyUsage=critical,keyEncipherment\nsubjectAltName=email:r@example.test\n' > enc.ext
$OPENSSL x509 -req -in rcpt.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out rcpt.pem -days 30 -extfile enc.ext 2>/dev/null
head -c $((MIB * 1048576)) /dev/urandom > in.bin
$OPENSSL cms -encrypt -binary -stream -aes-256-cbc -in in.bin -recip rcpt.pem -outform DER -out in.p7m
echo "CMS re-encrypt ($MIB MiB, EnvelopedData)"
dotnet "$DLL" fix reissue rcpt.pem --to ml-kem-768 --ca ca.pem --ca-key ca.key --apply >/dev/null
fix re-encrypt in.p7m --key rcpt.key --key-cert rcpt.pem --recipient rcpt.pq.pem --apply | grep -E 'peak|refused|wrote'
if [ -n "${OPENSSL_KEM:-}" ]; then
  $OPENSSL_KEM cms -decrypt -binary -inform DER -in in.pq.p7m -inkey rcpt.pq.key.pem -recip rcpt.pq.pem -out out.bin && cmp in.bin out.bin && echo "  decrypts to the same bytes (OpenSSL with ML-KEM)"
  rm -f out.bin
fi
rm -f in.p7m in.pq.p7m

# OpenPGP: a message to key A, opened with A and encrypted again to key B (sop makes the keys and checks the result).
sop generate-key "A <a@example.test>" > a.key; sop extract-cert < a.key > a.pub
sop generate-key "B <b@example.test>" > b.key; sop extract-cert < b.key > b.pub
sop encrypt --no-armor a.pub < in.bin > in.pgp
echo "OpenPGP re-encrypt ($MIB MiB)"
fix re-encrypt in.pgp --key a.key --recipient b.pub --apply | grep -E 'peak|refused|wrote'
sop decrypt b.key < in.pq.pgp | cmp - in.bin && echo "  decrypts to the same bytes (our sop, key B)"
rm -f in.bin in.pgp in.pq.pgp
