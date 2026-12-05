#!/usr/bin/env python3
"""Has a running EU DSS demo webapp (REST signature service, black box) build XAdES signatures over a throwaway key made with openssl, and
writes them to a directory for our verifier. The private key never leaves this script: DSS returns the data to be signed and openssl signs it.
Usage: dss-sign.py <base url> <openssl> <out dir>. Writes enveloped/enveloping/detached B-B and, when the webapp's time-stamp source answers, B-T."""
import base64, json, os, subprocess, sys, tempfile, urllib.request

base, openssl, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)

def post(path, body):
    req = urllib.request.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        print("HTTP", e.code, path, e.read()[:300], file=sys.stderr)
        return None

import time
SIGNING_DATE = int(time.time()) * 1000
tmp = tempfile.mkdtemp()
key, crt = tmp + "/key.pem", tmp + "/cert.der"
subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-outform", "DER", "-out", crt,
                "-days", "30", "-subj", "/CN=DSS Signed Sample", "-addext", "keyUsage=digitalSignature"], check=True, capture_output=True)
cert = base64.b64encode(open(crt, "rb").read()).decode()
open(out + "/signer.der", "wb").write(open(crt, "rb").read())
b64 = lambda b: base64.b64encode(b).decode()
document = b"<invoice xmlns=\"urn:example:invoice\"><total currency=\"EUR\">100.00</total></invoice>"
open(out + "/original.xml", "wb").write(document)

def params(level, packaging):
    return {"signatureLevel": level, "signaturePackaging": packaging, "digestAlgorithm": "SHA256", "encryptionAlgorithm": "ECDSA",
            "signingCertificate": {"encodedCertificate": cert}, "certificateChain": [{"encodedCertificate": cert}],
            # The data to be signed holds the signing time, so both calls must use the same one.
            "blevelParams": {"signingDate": SIGNING_DATE}}

def sign_der(dtbs, raw):
    p = tmp + "/dtbs"
    open(p, "wb").write(dtbs)
    sig = subprocess.run([openssl, "dgst", "-sha256", "-sign", key, p], check=True, capture_output=True).stdout
    return sig

made = []
for packaging in ("ENVELOPED", "ENVELOPING", "DETACHED"):
    doc = {"bytes": b64(document), "name": "original.xml"}
    p = params("XAdES_BASELINE_B", packaging)
    dtbs = post("/services/rest/signature/one-document/getDataToSign", {"parameters": p, "toSignDocument": doc})
    if not dtbs:
        continue
    for form in ("plain",):
        sig = sign_der(base64.b64decode(dtbs["bytes"]), form)
        if form == "plain":
            # r || s from the DER signature
            n = 2 + (sig[1] & 0x7f if sig[1] & 0x80 else 0)
            rl = sig[n + 1]; r = sig[n + 2:n + 2 + rl]; s = sig[n + 4 + rl:]
            sig = r.lstrip(b"\0").rjust(32, b"\0") + s.lstrip(b"\0").rjust(32, b"\0")
        signed = post("/services/rest/signature/one-document/signDocument",
                      {"parameters": p, "signatureValue": {"algorithm": "ECDSA_SHA256", "value": b64(sig)}, "toSignDocument": doc})
        if signed:
            name = f"dss-{packaging.lower()}-B-B.xml"
            open(out + "/" + name, "wb").write(base64.b64decode(signed["bytes"]))
            made.append(name)
            break
    if packaging == "ENVELOPED" and signed:
        ext = post("/services/rest/signature/one-document/extendDocument",
                   {"parameters": params("XAdES_BASELINE_T", "ENVELOPED"), "toExtendDocument": {"bytes": signed["bytes"], "name": "signed.xml"}})
        if ext:
            open(out + "/dss-enveloped-B-T.xml", "wb").write(base64.b64decode(ext["bytes"]))
            made.append("dss-enveloped-B-T.xml")
print("wrote", made)
