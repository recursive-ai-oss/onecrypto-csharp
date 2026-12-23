#!/usr/bin/env bash
# Black-box checks of 'onecrypto fix' against OpenSSL, ssh-keygen and pdfsig: what the fixes write is read back by the other tools.
# Usage: tools/fix/interop.sh <path to onecrypto.dll> <work dir>
# Environment: OPENSSL (default: openssl on PATH; must know ML-DSA, 3.5 or newer),
#              OPENSSL_KEM (optional: OpenSSL 3.6 or newer, used to decrypt CMS addressed to an ML-KEM key; skipped when unset).
set -u
DLL=${1:?onecrypto.dll}; W=${2:?work dir}
OPENSSL=${OPENSSL:-openssl}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
rm -rf "$W"; mkdir -p "$W"; cd "$W"
pass=0; fail=0; skip=0
ok() { echo "PASS  $1"; pass=$((pass+1)); }
no() { echo "FAIL  $1"; fail=$((fail+1)); }
sk() { echo "SKIP  $1"; skip=$((skip+1)); }
chk() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else no "$name"; fi; }
fix() { dotnet "$DLL" fix "$@"; }
# A self-built OpenSSL has no default configuration file; a minimal one is enough for req and x509.
printf "[req]\ndistinguished_name=dn\n[dn]\n" > "$PWD/openssl.cnf"; export OPENSSL_CONF="$PWD/openssl.cnf"
echo "openssl: $($OPENSSL version)"

# A classical PKI: RSA root, an RSA TLS leaf, an RSA encryption certificate.
$OPENSSL req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.pem -subj "/CN=Interop Root/O=Test" -days 3650 -sha256 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
mkleaf() { # name subject ext-file
  $OPENSSL req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "$2" 2>/dev/null
  $OPENSSL x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 90 -sha256 -extfile "$3" 2>/dev/null
}
printf 'subjectAltName=DNS:www.example.test,DNS:example.test\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > leaf.ext
printf 'subjectAltName=email:alice@example.test\nkeyUsage=critical,keyEncipherment\n' > enc.ext
printf 'subjectAltName=email:bob@example.test\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=emailProtection\n' > sig.ext
mkleaf leaf "/CN=www.example.test" leaf.ext
mkleaf enc "/CN=Alice" enc.ext
mkleaf sig "/CN=Bob" sig.ext

echo "== reissue =="
fix reissue ca.pem --to ml-dsa-65 --apply >/dev/null
chk "reissue: new root parses and names ML-DSA-65" bash -c "$OPENSSL x509 -in ca.pq.pem -noout -text | grep -q 'ML-DSA-65'"
chk "reissue: new root is self-signed and verifies" $OPENSSL verify -CAfile ca.pq.pem ca.pq.pem
fix reissue leaf.pem --to ml-dsa-65 --ca ca.pq.pem --ca-key ca.pq.key.pem --apply >/dev/null
chk "reissue: ML-DSA leaf verifies against the ML-DSA root" $OPENSSL verify -CAfile ca.pq.pem leaf.pq.pem
fix reissue leaf.pem --to ml-dsa-65 --ca ca.pem --ca-key ca.key --apply --out leaf.byrsa.pem >/dev/null
chk "reissue: ML-DSA leaf verifies against the old RSA root" $OPENSSL verify -CAfile ca.pem leaf.byrsa.pem
for ext in subjectAltName extendedKeyUsage keyUsage; do
  a=$($OPENSSL x509 -in leaf.pem -noout -ext $ext 2>/dev/null | tail -n +2 | tr -d ' \n' | sed 's/DigitalSignature/digitalSignature/')
  b=$($OPENSSL x509 -in leaf.pq.pem -noout -ext $ext 2>/dev/null | tail -n +2 | tr -d ' \n' | sed 's/DigitalSignature/digitalSignature/')
  [ "$a" = "$b" ] && ok "reissue: $ext carried over ($a)" || no "reissue: $ext differs: '$a' vs '$b'"
done
fix reissue sig.pem --to ml-dsa-65 --apply >/dev/null
chk "reissue: request for another CA's certificate verifies" $OPENSSL req -verify -noout -in sig.pq.csr.pem
chk "reissue: request keeps the subject" bash -c "$OPENSSL req -in sig.pq.csr.pem -noout -subject | grep -q Bob"
fix reissue enc.pem --to ml-kem-768 --ca ca.pem --ca-key ca.key --apply >/dev/null
chk "reissue: ML-KEM encryption certificate names ML-KEM-768" bash -c "$OPENSSL x509 -in enc.pq.pem -noout -text | grep -q 'ML-KEM-768'"
chk "reissue: ML-KEM encryption certificate verifies" $OPENSSL verify -CAfile ca.pem enc.pq.pem
chk "reissue: ML-KEM key parses" $OPENSSL pkey -in enc.pq.key.pem -noout

echo "== re-sign =="
echo "pay the invoice" > msg.txt
$OPENSSL cms -sign -in msg.txt -signer sig.pem -inkey sig.key -outform DER -out signed.p7m -nodetach -binary 2>/dev/null
fix re-sign signed.p7m --to ml-dsa-65 --apply --verify-cert sig.pem >/dev/null
chk "re-sign: OpenSSL verifies both signers of the attached message" $OPENSSL cms -verify -inform DER -in signed.pq.p7m -noverify -binary -out out.txt
cmp -s out.txt msg.txt && ok "re-sign: content unchanged" || no "re-sign: content changed"
$OPENSSL cms -sign -in msg.txt -signer sig.pem -inkey sig.key -outform DER -out detached.p7s -binary 2>/dev/null
fix re-sign detached.p7s --content msg.txt --to ml-dsa-65 --apply --verify-cert sig.pem >/dev/null
chk "re-sign: OpenSSL verifies the detached message against the content" $OPENSSL cms -verify -inform DER -in detached.pq.p7s -content msg.txt -noverify -binary -out /dev/null
fix re-sign signed.p7m --to ml-dsa-65 --replace --apply --verify-cert sig.pem --out signed.replaced.p7m >/dev/null
chk "re-sign --replace: OpenSSL verifies the new signature alone" $OPENSSL cms -verify -inform DER -in signed.replaced.p7m -noverify -binary -out /dev/null
# The default of the standard policy is composite ML-DSA-65 with Ed25519 (a draft algorithm OpenSSL does not verify): OpenSSL can only read the structure.
fix re-sign signed.p7m --apply --verify-cert sig.pem --out signed.composite.p7m >/dev/null
chk "re-sign (default, composite): OpenSSL parses the message" $OPENSSL cms -cmsout -print -inform DER -in signed.composite.p7m -out /dev/null
perl -pe 's/invoice/invoicX/' signed.p7m > bad.p7m
fix re-sign bad.p7m --apply --verify-cert sig.pem >/dev/null 2>&1; [ ! -e bad.pq.p7m ] && ok "re-sign: a damaged original writes nothing" || no "re-sign: a damaged original produced output"

echo "== re-encrypt =="
$OPENSSL cms -encrypt -in msg.txt -aes-256-cbc -binary -recip enc.pem -outform DER -out enveloped.p7m 2>/dev/null
fix re-encrypt enveloped.p7m --key enc.key --key-cert enc.pem --recipient enc.pq.pem --apply >/dev/null
if [ -n "${OPENSSL_KEM:-}" ]; then
  chk "re-encrypt: OpenSSL (KEM-capable) decrypts to the ML-KEM key" bash -c "$OPENSSL_KEM cms -decrypt -inform DER -in enveloped.pq.p7m -binary -inkey enc.pq.key.pem -recip enc.pq.pem -out dec.txt && cmp -s dec.txt msg.txt"
else
  sk "re-encrypt: OpenSSL 3.5 cannot decrypt KEMRecipientInfo; set OPENSSL_KEM to a 3.6 build"
fi
chk "re-encrypt: OpenSSL parses the new message as EnvelopedData" bash -c "$OPENSSL cms -cmsout -inform DER -in enveloped.pq.p7m -print | grep -q 'pwri\\|kemri\\|ori\\|d.ori'"
fix re-encrypt enveloped.p7m --key sig.key --recipient enc.pq.pem --out wrong.p7m --apply >/dev/null 2>&1; [ ! -e wrong.p7m ] && ok "re-encrypt: a wrong key writes nothing" || no "re-encrypt: a wrong key wrote a message"

echo "== rotate (SSH) =="
ssh-keygen -q -t rsa -b 3072 -N '' -f id_rsa -C test@example
fix rotate id_rsa --to ed25519 --apply >/dev/null
chk "rotate: ssh-keygen reads the new private key" ssh-keygen -y -f id_rsa.pq
chk "rotate: the new key is ED25519" bash -c "ssh-keygen -l -f id_rsa.pq | grep -q ED25519"
[ "$(ssh-keygen -y -f id_rsa.pq | cut -d' ' -f1,2)" = "$(cut -d' ' -f1,2 id_rsa.pq.pub)" ] && ok "rotate: the .pub line matches the key" || no "rotate: the .pub line does not match"

echo "== re-sign (PDF) =="
cp "$root/testdata/scan/pdf/signed-rsa2048.pdf" doc.pdf
fix re-sign doc.pdf --to ml-dsa-65 --apply --verify-cert "$root/testdata/scan/x509/rsa2048-sha256.pem" >/dev/null
if command -v pdfsig >/dev/null; then
  n=$(pdfsig doc.pq.pdf 2>&1 | grep -c '^Signature #')
  [ "$n" = 2 ] && ok "re-sign PDF: pdfsig lists 2 signatures" || no "re-sign PDF: pdfsig lists $n signatures"
  pdfsig doc.pq.pdf 2>&1 | grep -E 'Signature #|Signature Validation|Signature Type|Signing Hash' | head -12
else sk "pdfsig not installed"; fi

echo; echo "passed $pass, failed $fail, skipped $skip"
[ "$fail" = 0 ]
