#!/usr/bin/env bash
# Writes the P-256 test keys the enrolment fixtures were recorded with. They are generated here, are worthless, and exist so that a recorded exchange can be replayed:
# the issued certificate in a fixture carries one of these public keys.
set -euo pipefail
out=$(cd "$(dirname "$0")/.." && pwd)/testdata/online/enrollment/test-keys
mkdir -p "$out"
for name in account account2 cert cert2 other; do
  openssl ecparam -name prime256v1 -genkey -noout -out "$out/$name.pem"
done
