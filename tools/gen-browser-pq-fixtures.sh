#!/usr/bin/env bash
# Writes the post-quantum fixtures the browser suite parses and verifies into testdata/browser/ with the openssl on PATH (3.6 or newer: the
# KEMRecipientInfo message needs it). Every key is generated here for the fixtures and is worth nothing. The version is appended to
# testdata/browser/VERSION.
#
#   tools/gen-browser-pq-fixtures.sh [output dir]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$here/testdata/browser}"
work="$(mktemp -d "${TMPDIR:-/tmp}/browser-pq-fixtures.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cd "$work"
O=openssl
days=36500
printf 'browser fixture content\n' > content.txt

# An ML-DSA-65 certificate authority that also signs the content, a self-signed SLH-DSA certificate, and an ML-KEM-768 recipient it issues.
$O genpkey -algorithm ML-DSA-65 -out mldsa.key
$O req -x509 -new -key mldsa.key -days $days -subj "/CN=Browser PQ ML-DSA-65" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,digitalSignature,keyCertSign" -out pq-mldsa65.pem
$O genpkey -algorithm SLH-DSA-SHA2-128f -out slh.key
$O req -x509 -new -key slh.key -days $days -subj "/CN=Browser PQ SLH-DSA-SHA2-128f" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,digitalSignature,keyCertSign" -out pq-slhdsa.pem
$O cms -sign -binary -nodetach -in content.txt -signer pq-mldsa65.pem -inkey mldsa.key -md sha512 -outform DER -out pqcms-mldsa65.der
$O cms -sign -binary -nodetach -in content.txt -signer pq-slhdsa.pem -inkey slh.key -md sha512 -outform DER -out pqcms-slhdsa.der

$O genpkey -algorithm ML-KEM-768 -out kem.key
$O pkey -in kem.key -pubout -out kem.pub
printf 'basicConstraints=CA:FALSE\nkeyUsage=keyEncipherment\n' > kem.ext
# A KEM key cannot sign its own request: the issuer builds the certificate from the public key.
$O x509 -new -force_pubkey kem.pub -subj "/CN=Browser PQ ML-KEM-768" -CA pq-mldsa65.pem -CAkey mldsa.key -days $days -extfile kem.ext -out pq-mlkem768.pem
$O cms -encrypt -binary -in content.txt -recip pq-mlkem768.pem -aes256 -outform DER -out pqcms-kemri-mlkem768.der
$O pkcs8 -topk8 -nocrypt -in kem.key -out pk8-mlkem768.pem

cp pq-mldsa65.pem pq-slhdsa.pem pq-mlkem768.pem pk8-mlkem768.pem pqcms-mldsa65.der pqcms-slhdsa.der pqcms-kemri-mlkem768.der "$out/"
[ -f "$out/content.txt" ] || cp content.txt "$out/content.txt"
printf 'post-quantum fixtures: %s\n' "$($O version)" >> "$out/VERSION"
ls "$out" | wc -l
