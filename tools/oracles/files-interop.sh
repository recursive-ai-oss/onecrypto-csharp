#!/usr/bin/env bash
# Two-way interop of OneCrypto.Files with the minisign and signify release binaries and ssh-keygen -Y (SSHSIG), keys of every type.
# Usage: tools/oracles/files-interop.sh  (needs ONECRYPTO_FILES_CLI and the oracle installs from minisign.sh and signify.sh)
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
eval "$("$HERE/minisign.sh" --env)"; eval "$("$HERE/signify.sh" --env)"
CLI=${ONECRYPTO_FILES_CLI:?set ONECRYPTO_FILES_CLI to the command that runs tools/files-cli}
W=${ONECRYPTO_WORK:-$(mktemp -d)}; mkdir -p "$W"; cd "$W"
PP=$HERE/with-passphrase.py
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok    $n"; pass=$((pass+1)); else echo "FAIL  $n"; fail=$((fail+1)); fi; }
echo "interop payload" > f

# minisign: unprotected and passphrase-protected keys
minisign -G -W -p a.pub -s a.key >/dev/null 2>&1
minisign -S -W -s a.key -m f -x f.ms.sig >/dev/null 2>&1
check "ours verifies minisign" $CLI minisign-verify a.pub f f.ms.sig
$CLI minisign-sign a.key '' f f.our.sig 'trusted'
check "minisign verifies ours" minisign -Vm f -p a.pub -x f.our.sig
printf 'pw\npw\n' | minisign -G -p b.pub -s b.key >/dev/null 2>&1
check "ours opens a minisign-protected key (scrypt)" $CLI minisign-sign b.key pw f f.b.sig 'trusted'
check "minisign verifies that signature" minisign -Vm f -p b.pub -x f.b.sig
$CLI minisign-keygen secret o.pub o.key
check "minisign opens our protected key and signs" bash -c "printf 'secret\n' | minisign -S -s o.key -m f -x f.o.sig && $CLI minisign-verify o.pub f f.o.sig"

# signify
SG=$(command -v signify-openbsd)
$SG -G -n -p s.pub -s s.sec -c test >/dev/null 2>&1; $SG -S -s s.sec -m f -x f.sg.sig
check "ours verifies signify" $CLI signify-verify s.pub f f.sg.sig
$CLI signify-sign s.sec '' f f.sg2.sig
check "signify verifies ours" $SG -V -p s.pub -m f -x f.sg2.sig
python3 "$PP" $SG -G -p e.pub -s e.sec -c enc secret >/dev/null 2>&1
check "ours opens a signify-protected key (bcrypt-pbkdf)" $CLI signify-sign e.sec secret f f.sg3.sig
check "signify verifies that signature" $SG -V -p e.pub -m f -x f.sg3.sig
$CLI signify-keygen secret p.pub p.sec
python3 "$PP" $SG -S -s p.sec -m f -x f.sg4.sig secret >/dev/null 2>&1
check "signify opens our protected key and signs" $CLI signify-verify p.pub f f.sg4.sig

# SSHSIG
for t in ed25519 ecdsa rsa; do
  case $t in ecdsa) ssh-keygen -q -t ecdsa -b 256 -N '' -f k.$t -C u ;; rsa) ssh-keygen -q -t rsa -b 3072 -N '' -f k.$t -C u ;; *) ssh-keygen -q -t ed25519 -N '' -f k.$t -C u ;; esac
  echo "alice@example.com namespaces=\"file,git\" $(cut -d' ' -f1,2 k.$t.pub)" > as.$t
  ssh-keygen -Y sign -f k.$t -n file f >/dev/null 2>&1; mv f.sig f.ssh.$t.sig
  check "ours verifies ssh-keygen $t" $CLI sshsig-verify as.$t alice@example.com file f f.ssh.$t.sig
  check "ours finds the principal ($t)" bash -c "$CLI sshsig-principals as.$t f.ssh.$t.sig | grep -q alice@example.com"
  $CLI sshsig-sign k.$t file f f.our.$t.sig
  check "ssh-keygen verifies ours $t" bash -c "ssh-keygen -Y verify -f as.$t -I alice@example.com -n file -s f.our.$t.sig < f"
  check "ssh-keygen find-principals on ours $t" bash -c "ssh-keygen -Y find-principals -f as.$t -s f.our.$t.sig | grep -q alice@example.com"
  check "ssh-keygen check-novalidate on ours $t" bash -c "ssh-keygen -Y check-novalidate -n file -s f.our.$t.sig < f"
  check "ours rejects another namespace ($t)" bash -c "! $CLI sshsig-verify as.$t alice@example.com other f f.ssh.$t.sig"
  check "ours rejects an unknown identity ($t)" bash -c "! $CLI sshsig-verify as.$t bob@example.com file f f.ssh.$t.sig"
done
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
