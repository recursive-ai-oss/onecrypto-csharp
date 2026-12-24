#!/usr/bin/env bash
# Throwaway EC private keys whose curve is written as explicit parameters (RFC 3279 §2.3.5), the form some tools write
# instead of the curve's identifier, with the public key ssh-keygen derives from each. Needs openssl and ssh-keygen.
set -euo pipefail
out="$(cd "$(dirname "$0")/.." && pwd)/testdata/ec-explicit"
mkdir -p "$out"
cd "$out"
umask 077
for c in prime256v1:p256 secp384r1:p384 secp521r1:p521 brainpoolP256r1:brainpoolp256 secp256k1:secp256k1; do
  n=${c#*:}
  openssl ecparam -name "${c%:*}" -genkey -noout -param_enc explicit -out "$n.sec1.pem"
  openssl pkcs8 -topk8 -nocrypt -in "$n.sec1.pem" -out "$n.pkcs8.pem"
done
for n in p256 p384 p521; do
  ssh-keygen -y -f "$n.sec1.pem" > "$n.pub"
done
chmod 644 ./*
{ openssl version; ssh -V 2>&1; } > VERSION
