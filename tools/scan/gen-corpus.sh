#!/usr/bin/env bash
# Generates the inventory-scan corpus under testdata/scan/ from throwaway keys.
#
#   tools/scan/gen-corpus.sh [output dir]
#
# External generators (versions are written to VERSIONS.txt): OpenSSL (3.5 or later for ML-DSA, SLH-DSA and ML-KEM; set OPENSSL to pick one),
# ssh-keygen, gpg. Whatever needs library code (signed PDFs, mail stores, archives, post-quantum OpenPGP and CMS, hash-based and composite certificates)
# is written by tools/scan/GenCorpus, which this script runs last.
#
# Every key here is generated for the corpus, is never used for anything else, and is committed on purpose.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="${1:-$root/testdata/scan}"
OPENSSL="${OPENSSL:-openssl}"
GPG="${GPG:-gpg}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/scan-corpus.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pw=corpus-test-password

rm -rf "$out/pdf" "$out/x509" "$out/keys" "$out/pkcs12" "$out/cms" "$out/ssh" "$out/openpgp" "$out/gnupg-home"
mkdir -p "$out"/{x509,keys,pkcs12,cms,ssh,openpgp,gnupg-home}
{
  echo "openssl: $($OPENSSL version)"
  echo "ssh-keygen: $(ssh -V 2>&1 | head -1)"
  echo "gpg: $($GPG --version | head -1)"
} > "$out/VERSIONS.txt"

# A source-built OpenSSL has no default configuration file; give it the smallest one the commands here need.
if [ -z "${OPENSSL_CONF:-}" ] && [ ! -f "$($OPENSSL version -d | sed 's/.*"\(.*\)"/\1/')/openssl.cnf" ]; then
  printf '[req]\ndistinguished_name = dn\nprompt = no\n[dn]\n' > "$tmp/minimal.cnf"
  export OPENSSL_CONF="$tmp/minimal.cnf"
fi

ossl() { $OPENSSL "$@" 2>/dev/null; }

# ---- X.509 -------------------------------------------------------------------------------------------------------------------
# cert <name> <genpkey algorithm and options...> -- <req options...>
cert() {
  local name="$1"; shift
  local algo=() reqopts=()
  while [ "$1" != "--" ]; do algo+=("$1"); shift; done; shift
  reqopts=("$@")
  ossl genpkey "${algo[@]}" -out "$out/keys/$name.key.pem"
  ossl req -x509 -new -key "$out/keys/$name.key.pem" -subj "/CN=$name.example.test/O=Corpus" -days 3650 "${reqopts[@]}" -out "$out/x509/$name.pem"
}
cert rsa2048-sha256 -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -- -sha256 -addext extendedKeyUsage=serverAuth
cert rsa1024-sha1 -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -- -sha1
cert rsa3072-codesign -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -- -sha256 -addext extendedKeyUsage=codeSigning
cert rsa-pss -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -- -sha256
cert ec-p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -- -sha256 -addext extendedKeyUsage=serverAuth
cert ec-p384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -- -sha384
cert ed25519 -algorithm ED25519 -- -addext extendedKeyUsage=serverAuth
cert ed448 -algorithm ED448 --
cert mldsa44 -algorithm ML-DSA-44 --
cert mldsa65 -algorithm ML-DSA-65 -- -addext extendedKeyUsage=codeSigning
cert mldsa87 -algorithm ML-DSA-87 --
cert slhdsa-sha2-128s -algorithm SLH-DSA-SHA2-128s --
# An expired certificate and one that expires in the week after the corpus reference time (2026-12-04): the scan tests pin their own reference time.
ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/keys/ec-expired.key.pem"
ossl req -x509 -new -key "$out/keys/ec-expired.key.pem" -subj "/CN=expired.example.test" -sha256 -not_before 20200101000000Z -not_after 20210101000000Z -out "$out/x509/ec-expired.pem"

# A CA, an intermediate and a leaf, as a bundle.
ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/ca.key"
ossl req -x509 -new -key "$tmp/ca.key" -subj "/CN=Corpus Root CA" -days 3650 -sha256 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$tmp/ca.pem"
ossl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/int.key"
ossl req -new -key "$tmp/int.key" -subj "/CN=Corpus Intermediate" -sha256 -out "$tmp/int.csr"
ossl x509 -req -in "$tmp/int.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 3000 -sha256 -extfile <(printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n') -out "$tmp/int.pem"
ossl x509 -req -in <(ossl req -new -key "$out/keys/rsa2048-sha256.key.pem" -subj "/CN=leaf.example.test" -sha256) -CA "$tmp/int.pem" -CAkey "$tmp/int.key" -CAcreateserial -days 365 -sha256 -extfile <(printf 'extendedKeyUsage=serverAuth\n') -out "$tmp/leaf.pem"
cat "$tmp/leaf.pem" "$tmp/int.pem" "$tmp/ca.pem" > "$out/x509/chain-bundle.pem"
cp "$tmp/ca.pem" "$out/x509/root-ec-p256.pem"
ossl x509 -in "$out/x509/ec-p384.pem" -outform DER -out "$out/x509/ec-p384.der"

# Certification requests, a PKCS #7 bundle, a CRL and an OCSP response.
ossl req -new -key "$out/keys/rsa2048-sha256.key.pem" -subj "/CN=csr.example.test" -sha256 -out "$out/x509/rsa2048.csr.pem"
ossl req -new -key "$out/keys/ec-p256.key.pem" -subj "/CN=csr-ec.example.test" -sha256 -outform DER -out "$out/x509/ec-p256.csr.der"
ossl crl2pkcs7 -nocrl -certfile "$out/x509/chain-bundle.pem" -out "$out/x509/bundle.p7b.pem"
ossl crl2pkcs7 -nocrl -certfile "$out/x509/chain-bundle.pem" -outform DER -out "$out/x509/bundle.p7b"
mkdir -p "$tmp/ca"; : > "$tmp/ca/index.txt"; echo 01 > "$tmp/ca/crlnumber"
cat > "$tmp/ca.cnf" <<EOF
[ca]
default_ca = c
[c]
database = $tmp/ca/index.txt
crlnumber = $tmp/ca/crlnumber
default_md = sha256
default_crl_days = 30
EOF
ossl ca -config "$tmp/ca.cnf" -gencrl -keyfile "$tmp/ca.key" -cert "$tmp/ca.pem" -out "$out/x509/ca.crl.pem"
ossl ca -config "$tmp/ca.cnf" -gencrl -keyfile "$tmp/ca.key" -cert "$tmp/ca.pem" -crldays 30 -out "$tmp/ca2.crl"
ossl ocsp -issuer "$tmp/ca.pem" -cert "$tmp/int.pem" -reqout "$tmp/req.der"
ossl ocsp -index "$tmp/ca/index.txt" -CA "$tmp/ca.pem" -rsigner "$tmp/ca.pem" -rkey "$tmp/ca.key" -reqin "$tmp/req.der" -respout "$out/x509/ocsp-response.der" || true

# ---- Keys ---------------------------------------------------------------------------------------------------------------------
ossl pkey -in "$out/keys/rsa2048-sha256.key.pem" -pubout -out "$out/keys/rsa2048.pub.pem"
ossl pkey -in "$out/keys/ec-p256.key.pem" -pubout -out "$out/keys/ec-p256.pub.pem"
ossl genpkey -algorithm ML-KEM-768 -out "$out/keys/mlkem768.key.pem"
ossl pkey -in "$out/keys/mlkem768.key.pem" -pubout -out "$out/keys/mlkem768.pub.pem"
ossl genpkey -algorithm ML-KEM-1024 -out "$out/keys/mlkem1024.key.pem"
# The three private-key forms OpenSSL writes for ML-DSA and ML-KEM: seed only, expanded key only, and both.
for f in seed-only priv-only seed-priv; do
  ossl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=$f -out "$out/keys/mldsa65.$f.key.pem"
  ossl genpkey -algorithm ML-KEM-768 -provparam ml-kem.output_formats=$f -out "$out/keys/mlkem768.$f.key.pem"
done
ossl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=priv-only -out "$out/keys/mldsa44.priv-only.key.pem"
ossl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out "$out/keys/mldsa87.seed-only.key.pem"
ossl genpkey -algorithm SLH-DSA-SHAKE-256f -out "$out/keys/slhdsa-shake-256f.key.pem"
# Certificate requests with post-quantum keys.
for k in mldsa44 mldsa65 mldsa87 slhdsa-sha2-128s; do
  ossl req -new -key "$out/keys/$k.key.pem" -subj "/CN=$k.csr.example.test" -out "$out/x509/$k.csr.pem"
done
# An ML-KEM recipient certificate (a KEM key cannot sign, so the ML-DSA-65 corpus certificate issues it) and a CMS message to it (KEMRecipientInfo).
ossl pkey -in "$out/keys/mlkem768.key.pem" -pubout -out "$tmp/mlkem-recipient.pub"
ossl x509 -new -force_pubkey "$tmp/mlkem-recipient.pub" -subj "/CN=mlkem768.example.test/O=Corpus" -CA "$out/x509/mldsa65.pem" -CAkey "$out/keys/mldsa65.key.pem" -days 3650 -out "$out/x509/mlkem768.pem"
printf 'cms kem payload\n' > "$tmp/kem-msg.txt"
# OpenSSL 3.5 cannot encrypt to an ML-KEM recipient (3.6 can): OPENSSL_KEM names a 3.6 or later binary for this one file.
KEMSSL="${OPENSSL_KEM:-$OPENSSL}"
if $KEMSSL cms -encrypt -binary -in "$tmp/kem-msg.txt" -aes-256-cbc -recip "$out/x509/mlkem768.pem" -outform DER -out "$out/cms/enveloped-mlkem768-aes256cbc.p7m" 2>/dev/null; then
  echo "cms ML-KEM: $($KEMSSL version)" >> "$out/VERSIONS.txt"
else
  rm -f "$out/cms/enveloped-mlkem768-aes256cbc.p7m"
fi
ossl genpkey -algorithm X25519 -out "$out/keys/x25519.key.pem"
ossl genpkey -algorithm ED25519 -out "$out/keys/ed25519-plain.key.pem"
ossl pkcs8 -topk8 -in "$out/keys/rsa2048-sha256.key.pem" -v2 aes-256-cbc -v2prf hmacWithSHA256 -passout pass:$pw -out "$out/keys/rsa2048.enc-pbes2-aes256.pem"
ossl pkcs8 -topk8 -in "$out/keys/ec-p256.key.pem" -scrypt -passout pass:$pw -out "$out/keys/ec-p256.enc-scrypt.pem"
ossl pkcs8 -topk8 -in "$out/keys/rsa2048-sha256.key.pem" -v1 PBE-SHA1-3DES -passout pass:$pw -out "$out/keys/rsa2048.enc-pbe-sha1-3des.pem" || true
ossl rsa -in "$out/keys/rsa2048-sha256.key.pem" -traditional -aes128 -passout pass:$pw -out "$out/keys/rsa2048.legacy-aes128.pem"
ossl rsa -in "$out/keys/rsa2048-sha256.key.pem" -traditional -out "$out/keys/rsa2048.pkcs1.pem"
ossl ec -in "$out/keys/ec-p256.key.pem" -out "$out/keys/ec-p256.sec1.pem"
ossl pkey -in "$out/keys/ec-p256.key.pem" -outform DER -out "$out/keys/ec-p256.key.der"
ossl pkcs8 -topk8 -in "$out/keys/ec-p256.key.pem" -v2 aes-128-cbc -passout pass:$pw -outform DER -out "$out/keys/ec-p256.enc.der"

# ---- PKCS #12 -----------------------------------------------------------------------------------------------------------------
ossl pkcs12 -export -inkey "$out/keys/rsa2048-sha256.key.pem" -in "$out/x509/rsa2048-sha256.pem" -passout pass:$pw -out "$out/pkcs12/rsa2048-modern.p12"
ossl pkcs12 -export -inkey "$out/keys/rsa1024-sha1.key.pem" -in "$out/x509/rsa1024-sha1.pem" -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -passout pass:$pw -out "$out/pkcs12/rsa1024-legacy-3des.p12"
ossl pkcs12 -export -inkey "$out/keys/ec-p256.key.pem" -in "$out/x509/ec-p256.pem" -passout pass:$pw -out "$out/pkcs12/ec-p256.p12"

# ---- CMS and time-stamps ------------------------------------------------------------------------------------------------------
echo "inventory corpus message" > "$tmp/msg.txt"
ossl cms -sign -binary -in "$tmp/msg.txt" -signer "$out/x509/rsa2048-sha256.pem" -inkey "$out/keys/rsa2048-sha256.key.pem" -md sha256 -outform DER -out "$out/cms/signed-rsa2048-sha256.p7s"
ossl cms -sign -binary -in "$tmp/msg.txt" -signer "$out/x509/rsa1024-sha1.pem" -inkey "$out/keys/rsa1024-sha1.key.pem" -md sha1 -outform DER -out "$out/cms/signed-rsa1024-sha1.p7s"
ossl cms -sign -binary -in "$tmp/msg.txt" -signer "$out/x509/ec-p256.pem" -inkey "$out/keys/ec-p256.key.pem" -md sha256 -outform DER -out "$out/cms/signed-ecdsa-p256.p7s"
ossl cms -sign -binary -in "$tmp/msg.txt" -signer "$out/x509/ed25519.pem" -inkey "$out/keys/ed25519.key.pem" -md sha512 -outform DER -out "$out/cms/signed-ed25519.p7s"
ossl cms -sign -binary -in "$tmp/msg.txt" -signer "$out/x509/mldsa65.pem" -inkey "$out/keys/mldsa65.key.pem" -md sha512 -outform DER -out "$out/cms/signed-mldsa65.p7s" || rm -f "$out/cms/signed-mldsa65.p7s"
ossl cms -encrypt -binary -in "$tmp/msg.txt" -aes-256-cbc -recip "$out/x509/rsa2048-sha256.pem" -outform DER -out "$out/cms/enveloped-rsa-aes256cbc.p7m"
ossl cms -encrypt -binary -in "$tmp/msg.txt" -aes-128-cbc -recip "$out/x509/ec-p256.pem" -outform DER -out "$out/cms/enveloped-ecdh-p256-aes128cbc.p7m"
ossl cms -encrypt -binary -in "$tmp/msg.txt" -des3 -recip "$out/x509/rsa1024-sha1.pem" -outform DER -out "$out/cms/enveloped-rsa1024-3des.p7m"
ossl cms -encrypt -binary -in "$tmp/msg.txt" -aes-256-gcm -recip "$out/x509/rsa2048-sha256.pem" -outform DER -out "$out/cms/authenveloped-rsa-aes256gcm.p7m" || rm -f "$out/cms/authenveloped-rsa-aes256gcm.p7m"
ossl cms -encrypt -binary -in "$tmp/msg.txt" -aes-256-cbc -recip "$out/x509/rsa2048-sha256.pem" -out "$out/cms/enveloped-rsa-aes256cbc.p7m.pem"
# An RFC 3161 time-stamp response from a throwaway authority.
ossl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/tsa.key"
ossl req -x509 -new -key "$tmp/tsa.key" -subj "/CN=Corpus TSA" -days 3650 -sha256 -addext extendedKeyUsage=critical,timeStamping -out "$tmp/tsa.pem"
cat > "$tmp/tsa.cnf" <<EOF
[tsa]
default_tsa = t
[t]
serial = $tmp/tsa.serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF
echo 01 > "$tmp/tsa.serial"
ossl ts -query -data "$tmp/msg.txt" -sha256 -cert -out "$tmp/q.tsq"
ossl ts -reply -queryfile "$tmp/q.tsq" -signer "$tmp/tsa.pem" -inkey "$tmp/tsa.key" -config "$tmp/tsa.cnf" -out "$out/cms/timestamp-response.tsr" || true

# ---- OpenSSH ------------------------------------------------------------------------------------------------------------------
ssh-keygen -q -t rsa -b 1024 -N '' -C corpus-rsa1024 -f "$out/ssh/id_rsa1024"
ssh-keygen -q -t rsa -b 3072 -N '' -C corpus-rsa3072 -f "$out/ssh/id_rsa3072"
ssh-keygen -q -t ed25519 -N '' -C corpus-ed25519 -f "$out/ssh/id_ed25519"
ssh-keygen -q -t ed25519 -N "$pw" -C corpus-ed25519-protected -f "$out/ssh/id_ed25519_protected"
ssh-keygen -q -t ecdsa -b 256 -N '' -C corpus-ecdsa256 -f "$out/ssh/id_ecdsa256"
ssh-keygen -q -t ecdsa -b 521 -N '' -C corpus-ecdsa521 -f "$out/ssh/id_ecdsa521"
ssh-keygen -q -t ed25519 -N '' -C corpus-ca -f "$tmp/ssh_ca"
ssh-keygen -q -s "$tmp/ssh_ca" -I corpus-user -n alice -V +52w "$out/ssh/id_ed25519.pub"
ssh-keygen -q -s "$tmp/ssh_ca" -h -I corpus-host -n host.example.test -V +52w "$out/ssh/id_ecdsa256.pub"
{ cat "$out/ssh/id_rsa3072.pub"; echo "command=\"/bin/true\",no-pty $(cat "$out/ssh/id_ed25519.pub")"; cat "$out/ssh/id_ecdsa256.pub"; } > "$out/ssh/authorized_keys"
{ echo "host-a.example.test $(cut -d' ' -f1-2 "$out/ssh/id_rsa1024.pub")"; echo "host-b.example.test,192.0.2.7 $(cut -d' ' -f1-2 "$out/ssh/id_ed25519.pub")"; echo "@cert-authority *.example.test $(cut -d' ' -f1-2 "$tmp/ssh_ca.pub")"; } > "$out/ssh/known_hosts"
cp "$out/ssh/known_hosts" "$out/ssh/known_hosts_hashed"; ssh-keygen -q -H -f "$out/ssh/known_hosts_hashed" 2>/dev/null; rm -f "$out/ssh/known_hosts_hashed.old"
echo "alice@example.test namespaces=\"file,git\" $(cut -d' ' -f1-2 "$out/ssh/id_ed25519.pub")" > "$out/ssh/allowed_signers"
echo "sshsig message" > "$tmp/sshsig.txt"
ssh-keygen -q -Y sign -f "$out/ssh/id_ed25519" -n file "$tmp/sshsig.txt" 2>/dev/null; mv "$tmp/sshsig.txt.sig" "$out/ssh/message.sshsig"
ssh-keygen -q -Y sign -f "$out/ssh/id_ecdsa256" -n file "$tmp/sshsig.txt" 2>/dev/null; mv "$tmp/sshsig.txt.sig" "$out/ssh/message-ecdsa.sshsig"
ssh-keygen -q -e -m RFC4716 -f "$out/ssh/id_rsa3072.pub" > "$out/ssh/id_rsa3072.rfc4716.pub"
rm -f "$out/ssh/"*-cert.pub.bak

# ---- OpenPGP and GnuPG home ---------------------------------------------------------------------------------------------------
export GNUPGHOME="$tmp/gnupg"; mkdir -m 700 "$GNUPGHOME"
g() { $GPG --batch --yes --no-tty --trust-model always --no-auto-key-locate --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
fpr_of() { $GPG --batch --list-keys --with-colons "$1" 2>/dev/null | awk -F: '/^fpr/{print $10; exit}'; }
# genkey <user id> <primary algorithm> <encryption subkey algorithm>: a certifying and signing primary key plus an encryption subkey.
genkey() {
  g --quick-gen-key "$1" "$2" cert,sign never
  g --quick-add-key "$(fpr_of "$1")" "$3" encr never
}
genkey "RSA 2048 <rsa2048@example.test>" rsa2048 rsa2048
genkey "RSA 1024 <rsa1024@example.test>" rsa1024 rsa1024 || true
genkey "Curve25519 <cv25519@example.test>" ed25519 cv25519
genkey "NIST P-256 <p256@example.test>" nistp256 nistp256
for u in rsa2048 rsa1024 cv25519 p256; do
  g --armor --export "$u@example.test" > "$out/openpgp/$u.pub.asc" || true
  g --export "$u@example.test" > "$out/openpgp/$u.pub.gpg" || true
  g --armor --export-secret-keys "$u@example.test" > "$out/openpgp/$u.sec.asc" || true
done
echo "pgp payload" > "$tmp/pgp.txt"
g --armor --detach-sign -u cv25519@example.test -o "$out/openpgp/message-ed25519.sig.asc" "$tmp/pgp.txt"
g --detach-sign -u rsa2048@example.test -o "$out/openpgp/message-rsa2048.sig" "$tmp/pgp.txt"
g --detach-sign --digest-algo SHA1 -u rsa2048@example.test -o "$out/openpgp/message-rsa2048-sha1.sig" "$tmp/pgp.txt" || true
g --armor --encrypt -r rsa2048@example.test -o "$out/openpgp/message-to-rsa2048.asc" "$tmp/pgp.txt"
g --encrypt -r cv25519@example.test -r rsa2048@example.test -o "$out/openpgp/message-to-cv25519-and-rsa2048.gpg" "$tmp/pgp.txt"
g --armor --sign --encrypt -u cv25519@example.test -r p256@example.test -o "$out/openpgp/message-signed-to-p256.asc" "$tmp/pgp.txt"
$GPG --batch --yes --no-tty --pinentry-mode loopback --passphrase "$pw" --symmetric --cipher-algo AES256 -o "$out/openpgp/message-passphrase.gpg" "$tmp/pgp.txt" 2>/dev/null
# A key with a passphrase on its secret half.
$GPG --batch --yes --no-tty --pinentry-mode loopback --passphrase "$pw" --quick-gen-key "Locked <locked@example.test>" ed25519 cert,sign never 2>/dev/null
$GPG --batch --yes --no-tty --pinentry-mode loopback --passphrase "$pw" --armor --export-secret-keys locked@example.test > "$out/openpgp/locked.sec.asc" 2>/dev/null
# The home itself: keybox and private-keys-v1.d as GnuPG wrote them.
$GPG --batch --no-tty --list-keys >/dev/null 2>&1
gpgconf --kill gpg-agent 2>/dev/null || true
cp "$GNUPGHOME/pubring.kbx" "$out/gnupg-home/pubring.kbx"
mkdir -p "$out/gnupg-home/private-keys-v1.d"; cp "$GNUPGHOME"/private-keys-v1.d/*.key "$out/gnupg-home/private-keys-v1.d/" 2>/dev/null || true
[ -f "$GNUPGHOME/trustdb.gpg" ] && cp "$GNUPGHOME/trustdb.gpg" "$out/gnupg-home/trustdb.gpg"

# ---- Mail and archives built from the files above ----
"$here/gen-containers.sh" "$out"

# ---- Library-written parts ---------------------------------------------------------------------------------------------------
if [ -z "${SKIP_LIBRARY:-}" ]; then
  DOTNET="${DOTNET:-dotnet}"
  "$DOTNET" run --project "$here/GenCorpus/GenCorpus.csproj" -c Release -- "$out"
fi
echo "corpus written to $out"
