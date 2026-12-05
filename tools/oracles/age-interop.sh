#!/usr/bin/env bash
# Two-way interop of OneCrypto.Files with the age and rage release binaries, for X25519, the post-quantum hybrid, scrypt and SSH recipients,
# binary and armored. Usage: tools/oracles/age-interop.sh  (needs a built tools/files-cli and the oracle installs from age.sh)
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
eval "$("$HERE/age.sh" --env)"
CLI=${ONECRYPTO_FILES_CLI:?set ONECRYPTO_FILES_CLI to the command that runs tools/files-cli, e.g. "dotnet .../onecrypto-files.dll"}
W=${ONECRYPTO_WORK:-$(mktemp -d)}; mkdir -p "$W"; cd "$W"
PP=$HERE/with-passphrase.py
pass=0; fail=0
check() { # name command...
  local n=$1; shift
  if "$@" >/dev/null 2>&1; then echo "ok    $n"; pass=$((pass+1)); else echo "FAIL  $n"; fail=$((fail+1)); fi
}
head -c 300000 /dev/urandom > m
ssh-keygen -q -t ed25519 -N '' -f ed -C test; ssh-keygen -q -t rsa -b 2048 -N '' -f rsa -C test
for kind in x25519 hybrid; do
  if [ $kind = hybrid ]; then $CLI age-keygen pq > k.$kind; else $CLI age-keygen > k.$kind; fi
  sed -n 1p k.$kind > id.$kind; R=$(sed -n 2p k.$kind)
  for armor in "" -a; do
    tag=$kind${armor:+-armor}
    $CLI age-encrypt $armor -r "$R" m o.$tag.age
    check "age decrypts ours ($tag)"  bash -c "age -d -i id.$kind -o o.$tag.a o.$tag.age && cmp m o.$tag.a"
    check "rage decrypts ours ($tag)" bash -c "rage -d -i id.$kind -o o.$tag.r o.$tag.age && cmp m o.$tag.r"
    age $armor -r "$R" -o a.$tag.age m 2>/dev/null
    check "ours decrypts age ($tag)"  bash -c "$CLI age-decrypt -i id.$kind a.$tag.age a.$tag.out && cmp m a.$tag.out"
    rage $armor -r "$R" -o r.$tag.age m 2>/dev/null
    check "ours decrypts rage ($tag)" bash -c "$CLI age-decrypt -i id.$kind r.$tag.age r.$tag.out && cmp m r.$tag.out"
  done
done
# scrypt (the tools read the passphrase from a terminal)
$CLI age-encrypt -p secret m o.pw.age
check "age decrypts ours (scrypt)"  bash -c "python3 $PP age -d -o o.pw.a o.pw.age secret && cmp m o.pw.a"
# rage reads its passphrase through a desktop prompter (pinentry over D-Bus), which a headless host lacks: rage/scrypt is not exercised here.
python3 "$PP" age -p -o a.pw.age m secret >/dev/null 2>&1
check "ours decrypts age (scrypt)"  bash -c "$CLI age-decrypt -p secret a.pw.age a.pw.out && cmp m a.pw.out"
# SSH recipients: ssh-ed25519 both ways; ssh-rsa encrypt only (the platform RSA has no OAEP label)
$CLI age-encrypt -R ed.pub m o.ed.age
check "age decrypts ours (ssh-ed25519)"  bash -c "age -d -i ed -o o.ed.a o.ed.age && cmp m o.ed.a"
check "rage decrypts ours (ssh-ed25519)" bash -c "rage -d -i ed -o o.ed.r o.ed.age && cmp m o.ed.r"
age -R ed.pub -o a.ed.age m 2>/dev/null
check "ours decrypts age (ssh-ed25519)"  bash -c "$CLI age-decrypt -i ed a.ed.age a.ed.out && cmp m a.ed.out"
rage -R ed.pub -o r.ed.age m 2>/dev/null
check "ours decrypts rage (ssh-ed25519)" bash -c "$CLI age-decrypt -i ed r.ed.age r.ed.out && cmp m r.ed.out"
$CLI age-encrypt -R rsa.pub m o.rsa.age
check "age decrypts ours (ssh-rsa)"  bash -c "age -d -i rsa -o o.rsa.a o.rsa.age && cmp m o.rsa.a"
check "rage decrypts ours (ssh-rsa)" bash -c "rage -d -i rsa -o o.rsa.r o.rsa.age && cmp m o.rsa.r"
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
