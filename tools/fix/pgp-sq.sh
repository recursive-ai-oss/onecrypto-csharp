#!/usr/bin/env bash
# OpenPGP fixes against Sequoia's sq, run black-box: a message that was made to a classical key is re-encrypted by 'onecrypto fix' to a
# post-quantum certificate (RFC 9980) and sq opens it; a message sq made is re-encrypted and sq opens that; a key rotated to carry an ML-KEM subkey
# receives sq's messages and ours; a re-signed detached signature verifies in sq.
# Usage: SQ=/path/to/sq tools/fix/pgp-sq.sh <path to onecrypto.dll> <work dir>
set -u
DLL=${1:?onecrypto.dll}; W=${2:?work dir}; SQ=${SQ:?path to sq}
rm -rf "$W"; mkdir -p "$W"; cd "$W"; W=$PWD   # sq wants an absolute home
ours() { dotnet "$DLL" "$@"; }
sop() { dotnet "$DLL" sop "$@"; }
sqh() { local h=$1; shift; "$SQ" --home "$h" "$@"; }
pass=0; fail=0
check() { # name, command...
  local n=$1; shift
  if "$@" >/dev/null 2>"err.$$"; then pass=$((pass + 1)); echo "ok   $n"; else fail=$((fail + 1)); echo "FAIL $n: $(head -c 200 err.$$ | tr '\n' ' ')"; fi
}
printf 'fix and sq\n' > msg.txt
sop generate-key 'Old <old@example.org>' > old.sec 2>/dev/null; sop extract-cert < old.sec > old.pub
sop generate-key --profile=pqc 'New <new@example.org>' > new.sec 2>/dev/null; sop extract-cert < new.sec > new.pub
mkdir -p $W/h_old $W/h_new
sqh $W/h_old key import old.sec >/dev/null 2>&1; sqh $W/h_new key import new.sec >/dev/null 2>&1

# 1. ours -> ours re-encrypt -> sq opens
sop encrypt old.pub < msg.txt > m1.asc
check "re-encrypt (our message) to an RFC 9980 certificate" ours fix re-encrypt m1.asc --key old.sec --recipient new.pub --apply
check "sq opens the re-encrypted message" sh -c "'$SQ' --home $W/h_new decrypt m1.pq.asc --output o1.txt && cmp o1.txt msg.txt"
# 2. sq's own message
sqh $W/h_old encrypt --for-file old.pub --without-signature --output m2.asc msg.txt >/dev/null 2>&1
check "re-encrypt (sq's message) to an RFC 9980 certificate" ours fix re-encrypt m2.asc --key old.sec --recipient new.pub --apply
check "sq opens it again" sh -c "'$SQ' --home $W/h_new decrypt m2.pq.asc --output o2.txt && cmp o2.txt msg.txt"
# 3. the old key rotated: ML-KEM subkey added
check "rotate adds a post-quantum subkey" ours fix rotate old.sec --apply
rot=old.pq.sec; cp old.pq.pub.sec rot.pub
mkdir -p $W/h_rot; sqh $W/h_rot key import "$rot" >/dev/null 2>&1
check "sq encrypts to the rotated key" sh -c "'$SQ' --home $W/h_rot encrypt --for-file rot.pub --without-signature --output m3.asc msg.txt"
check "ours opens sq's message to the rotated key" sh -c "dotnet '$DLL' sop decrypt '$rot' < m3.asc | cmp - msg.txt"
sop encrypt rot.pub < msg.txt > m4.asc
check "sq opens our message to the rotated key" sh -c "'$SQ' --home $W/h_rot decrypt m4.asc --output o4.txt && cmp o4.txt msg.txt"
# 4. we open a message sq made for the post-quantum certificate
sqh $W/h_new encrypt --for-file new.pub --without-signature --output m5.asc msg.txt >/dev/null 2>&1
check "ours opens sq's message to an RFC 9980 certificate" sh -c "dotnet '$DLL' sop decrypt new.sec < m5.asc | cmp - msg.txt"
# 5. re-sign a detached signature; sq verifies the new one
sop sign --as=binary old.sec < msg.txt > s1.sig 2>/dev/null
check "re-sign a detached signature with the new key" ours fix re-sign s1.sig --signer-key new.sec --content msg.txt --verify-cert old.pub --apply
check "sq verifies the new signature" sh -c "'$SQ' --home $W/h_new verify --signer-file new.pub --signature-file s1.pq.sig msg.txt"
# 6. a signed-and-encrypted message keeps its inner signature through the fix
sop generate-key 'Signer <s@example.org>' > sgn.sec 2>/dev/null; sop extract-cert < sgn.sec > sgn.pub
sop encrypt --sign-with=sgn.sec old.pub < msg.txt > m6.asc
check "re-encrypt a signed and encrypted message" ours fix re-encrypt m6.asc --key old.sec --recipient new.pub --apply
check "our verifier checks the inner signature after the fix" sh -c "dotnet '$DLL' sop decrypt --verify-with=sgn.pub --verify-out=v6.txt new.sec < m6.pq.asc | cmp - msg.txt && test -s v6.txt"
check "sq opens it and verifies the inner signature" sh -c "'$SQ' --home $W/h_new decrypt --signer-file sgn.pub m6.pq.asc --output o6.txt 2>sq6.err && cmp o6.txt msg.txt && grep -q 'Authenticated signature' sq6.err"
echo "$pass passed, $fail failed"
exit $((fail > 0))
