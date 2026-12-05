#!/usr/bin/env bash
# What other OpenPGP implementations make of our post-quantum material, each run as a black box:
#   - reads: can the tool take a certificate with an RFC 9980 primary key (ML-DSA, SLH-DSA), and one whose only post-quantum part is an ML-KEM subkey
#   - encrypts: does a message to a certificate with an ML-KEM subkey still work (classical subkey used by a tool that cannot read ML-KEM)
#   - opens: can the tool open our message addressed to the ML-KEM subkey, and verify our post-quantum signatures
# Usage: tools/oracles/pqc-interop.sh <"onecrypto command"> <work dir>     (sop-driver oracles are taken from ONECRYPTO_ORACLES)
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
set +e +u +o pipefail
OURS=${1:?onecrypto command}
W=${2:?work dir}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
FIX=$HERE/testdata/openpgp/pq-subkey
mkdir -p "$W" && cd "$W" || exit 2
ours() { $OURS sop "$@"; }
printf 'pq interop\n' > msg.txt
for p in pqc pqc-high pqc-slh-128f pqc-slh-256s; do
  ours generate-key --profile=$p 'P <p@example.org>' > $p.sec 2>/dev/null; ours extract-cert < $p.sec > $p.pub
  ours sign $p.sec < msg.txt > $p.sig 2>/dev/null; ours encrypt $p.pub < msg.txt > $p.enc 2>/dev/null
done
for v in v4 v6; do cp "$FIX/$v-pqsub.sec.asc" $v.sec; cp "$FIX/$v-pqsub.pub.asc" $v.pub; ours encrypt $v.pub < msg.txt > $v.enc 2>/dev/null; done

sopcell() { # name, command ; the tool speaks sop
  local n=$1 T=$2
  echo "## $n ($($T version 2>&1 | head -1))"
  for p in pqc pqc-high pqc-slh-128f pqc-slh-256s v4 v6; do
    $T encrypt $p.pub < msg.txt > $p.theirs 2>e.txt; rc=$?; printf '%-30s encrypt-to-%s rc=%s %s\n' "$n" $p $rc "$(head -c 90 e.txt | tr '\n' ' ')"
    [ $rc = 0 ] && { ours decrypt $p.sec < $p.theirs 2>/dev/null | cmp -s - msg.txt && echo "   ours opens theirs: yes" || echo "   ours opens theirs: NO"; }
    $T decrypt $p.sec < $p.enc > o.txt 2>e.txt; rc=$?; printf '%-30s decrypt-ours-%s rc=%s %s\n' "$n" $p $rc "$(head -c 90 e.txt | tr '\n' ' ')"
  done
  for p in pqc pqc-high pqc-slh-128f pqc-slh-256s; do
    $T verify $p.sig $p.pub < msg.txt > o.txt 2>e.txt; printf '%-30s verify-ours-%s rc=%s %s\n' "$n" $p $? "$(head -c 90 e.txt | tr '\n' ' ')"
  done
}

shift 2
for spec in "$@"; do sopcell "${spec%%=*}" "${spec#*=}"; done

if [ -n "${GPG:-}" ]; then
  export GNUPGHOME=$W/gnupg; rm -rf "$GNUPGHOME"; mkdir -m 700 "$GNUPGHOME"
  echo "## $($GPG --version | head -1)"
  for p in pqc pqc-high pqc-slh-128f pqc-slh-256s v4 v6; do
    $GPG --batch --import $p.pub > e.txt 2>&1; rc=$?; printf 'gpg import %-18s rc=%s %s\n' $p $rc "$(tail -1 e.txt | head -c 100)"
  done
  for p in v4 v6 pqc; do
    $GPG --batch --import $p.sec > /dev/null 2>&1; $GPG --batch --decrypt $p.enc > o.txt 2>e.txt; rc=$?; printf 'gpg decrypt ours-%-14s rc=%s %s\n' $p $rc "$(grep -m1 -i 'gpg:' e.txt | head -c 100)"
  done
  $GPG --batch --verify pqc.sig msg.txt > e.txt 2>&1; printf 'gpg verify ours-pqc rc=%s %s\n' $? "$(grep -m1 gpg: e.txt | head -c 100)"
fi
if [ -n "${RNP_DIR:-}" ]; then
  RNP="$RNP_DIR/usr/bin/rnp"; RNPK="$RNP_DIR/usr/bin/rnpkeys"
  echo "## $($RNP --version | head -1)"
  for p in pqc pqc-slh-128f v4 v6; do
    h=$W/rnp-$p; rm -rf $h; mkdir -p $h; chmod 700 $h
    $RNPK --homedir $h --notty --import $p.pub > e.txt 2>&1; printf 'rnp import cert %-14s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
    $RNPK --homedir $h --notty --import $p.sec > e.txt 2>&1; printf 'rnp import secret %-11s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
    $RNP --homedir $h --notty --password '' --decrypt $p.enc --output o.txt --overwrite > e.txt 2>&1; printf 'rnp decrypt ours-%-12s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
  done
fi
if [ -n "${SQ:-}" ]; then
  echo "## $($SQ version | head -1)"
  for p in pqc pqc-high pqc-slh-128f v4 v6; do
    h=$W/sq-$p; rm -rf $h; mkdir -p $h
    $SQ --home $h cert import $p.pub > e.txt 2>&1; printf 'sq import cert %-15s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
    $SQ --home $h key import $p.sec > e.txt 2>&1; printf 'sq import secret %-12s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
    $SQ --home $h --overwrite decrypt $p.enc --output o.txt > e.txt 2>&1; printf 'sq decrypt ours-%-13s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
    $SQ --home $h --overwrite encrypt --for-file $p.pub --without-signature --output t.enc msg.txt > e.txt 2>&1; rc=$?; printf 'sq encrypt-to %-15s rc=%s %s\n' $p $rc "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"
    [ $rc = 0 ] && { ours decrypt $p.sec < t.enc 2>/dev/null | cmp -s - msg.txt && echo '   ours opens theirs: yes' || echo '   ours opens theirs: NO'; }
    [ -f $p.sig ] && { $SQ --home $h verify --signer-file $p.pub --signature-file $p.sig msg.txt > e.txt 2>&1; printf 'sq verify ours-%-14s rc=%s %s\n' $p $? "$(grep -v 'Keyring directory' e.txt | tr '\n' ' ' | head -c 110)"; }
  done
fi
