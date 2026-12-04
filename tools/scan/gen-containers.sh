#!/usr/bin/env bash
# Wraps the files gen-corpus.sh already wrote into mail messages, mbox files and archives, and writes the hostile samples
# (an expansion bomb and a deeply nested archive).
#
#   tools/scan/gen-containers.sh <corpus dir>
#
# Needs zip, 7z, tar, gzip, openssl and gpg. Every key involved is a corpus key.
set -euo pipefail
out="$(cd "${1:?corpus dir}" && pwd)"
OPENSSL="${OPENSSL:-openssl}"
GPG="${GPG:-gpg}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/scan-containers.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pw=corpus-test-password
rm -rf "$out/mail" "$out/archives"
mkdir -p "$out/mail" "$out/archives"
hdr() { printf 'From: alice@example.test\r\nTo: bob@example.test\r\nSubject: %s\r\nDate: Fri, 04 Dec 2026 10:00:00 +0000\r\nMessage-ID: <%s@example.test>\r\nMIME-Version: 1.0\r\n' "$1" "$2"; }
printf 'Content-Type: text/plain\r\n\r\nhello\r\n' > "$tmp/body.txt"

# S/MIME (detached signature, enveloped).
{ $OPENSSL smime -sign -in "$tmp/body.txt" -signer "$out/x509/rsa2048-sha256.pem" -inkey "$out/keys/rsa2048-sha256.key.pem" -md sha256 | sed -e '1,/^$/!b' ; } 2>/dev/null > "$tmp/smime-signed.raw"
{ hdr 'signed rsa' signed-rsa; cat "$tmp/smime-signed.raw"; } > "$out/mail/smime-signed-rsa2048.eml"
$OPENSSL smime -sign -in "$tmp/body.txt" -signer "$out/x509/ec-p256.pem" -inkey "$out/keys/ec-p256.key.pem" -md sha256 2>/dev/null > "$tmp/s2.raw"
{ hdr 'signed ecdsa' signed-ec; cat "$tmp/s2.raw"; } > "$out/mail/smime-signed-ecdsa.eml"
$OPENSSL smime -encrypt -in "$tmp/body.txt" -aes256 "$out/x509/rsa2048-sha256.pem" 2>/dev/null > "$tmp/e.raw"
{ hdr 'enveloped rsa' env-rsa; cat "$tmp/e.raw"; } > "$out/mail/smime-enveloped-rsa2048.eml"

# PGP/MIME and inline OpenPGP, from a throwaway home holding the corpus keys.
export GNUPGHOME="$tmp/gnupg"; mkdir -m 700 "$GNUPGHOME"
g() { $GPG --batch --yes --no-tty --trust-model always --no-auto-key-locate --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
g --import "$out/openpgp/cv25519.sec.asc" "$out/openpgp/rsa2048.sec.asc"
g --armor --encrypt -r rsa2048@example.test -o "$tmp/pgp-enc.asc" "$tmp/body.txt"
{ hdr 'pgp/mime encrypted' pgpmime-enc; printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="B1"\r\n\r\n--B1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--B1\r\nContent-Type: application/octet-stream\r\n\r\n'; cat "$tmp/pgp-enc.asc"; printf '\r\n--B1--\r\n'; } > "$out/mail/pgpmime-encrypted-rsa2048.eml"
g --armor --clearsign -u cv25519@example.test -o "$tmp/clear.asc" "$tmp/body.txt"
{ hdr 'inline pgp' inline-pgp; printf 'Content-Type: text/plain\r\n\r\n'; cat "$tmp/clear.asc"; } > "$out/mail/inline-pgp-clearsigned.eml"

# An mbox holding every message above.
for f in "$out"/mail/*.eml; do printf 'From alice@example.test Fri Dec  4 10:00:00 2026\n'; cat "$f"; printf '\n'; done > "$out/mail/all.mbox"

# Archives: plain, nested, ZipCrypto, WinZip AES, 7z with and without encryption, tar.gz.
mkdir "$tmp/a"; cp "$out/x509/rsa2048-sha256.pem" "$out/keys/ec-p256.key.pem" "$out/ssh/id_rsa1024" "$out/mail/smime-signed-rsa2048.eml" "$tmp/a/"
(cd "$tmp/a" && zip -q -X "$out/archives/plain.zip" * && zip -q -X -P "$pw" "$out/archives/zipcrypto.zip" * \
  && 7z a -tzip -mem=AES256 -p"$pw" -bd -y "$out/archives/winzip-aes256.zip" * >/dev/null \
  && 7z a -t7z -bd -y "$out/archives/plain.7z" * >/dev/null \
  && 7z a -t7z -mhe=on -p"$pw" -bd -y "$out/archives/encrypted-headers.7z" * >/dev/null \
  && tar -czf "$out/archives/plain.tar.gz" *)
cp "$out/archives/plain.zip" "$tmp/inner.zip"
(cd "$tmp" && zip -q -X middle.zip inner.zip && zip -q -X "$out/archives/nested-zip-in-zip.zip" middle.zip)

# Hostile: a 128 MiB member that compresses to about 130 KB, and 12 zips inside each other.
head -c 134217728 /dev/zero > "$tmp/zeros.bin"; (cd "$tmp" && zip -q -X -9 "$out/archives/bomb-128mib.zip" zeros.bin)
cp "$out/archives/plain.zip" "$tmp/n.zip"
for i in $(seq 1 12); do (cd "$tmp" && rm -f n2.zip && zip -q -X n2.zip n.zip && mv n2.zip n.zip); done
cp "$tmp/n.zip" "$out/archives/deep-12.zip"
gpgconf --kill gpg-agent 2>/dev/null || true
echo "containers written to $out"
