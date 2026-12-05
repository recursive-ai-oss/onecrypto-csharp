#!/usr/bin/env python3
"""Posts signed documents to a running EU DSS demo webapp (REST validation service, black box) and prints one line per signature:
file, signature format, indication, sub-indication, whether the signature value and every reference digest check out, and the
time-stamps with their verdicts. Usage: dss-validate.py <base url> <file> [<original document>]..."""
import base64, json, sys, urllib.request

def post(base, path, body):
    req = urllib.request.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)

def doc(path):
    return {"bytes": base64.b64encode(open(path, "rb").read()).decode(), "name": path.split("/")[-1]}

def validate(base, path, originals=()):
    body = {"signedDocument": doc(path), "originalDocuments": [doc(o) for o in originals], "policy": None, "tokenExtractionStrategy": "NONE"}
    return post(base, "/services/rest/validation/validateSignature", body)

def summarize(path, rep):
    out = []
    dd = rep["DiagnosticData"]
    simple = [x["Signature"] for x in rep["SimpleReport"].get("signatureOrTimestampOrEvidenceRecord", []) if "Signature" in x]
    for i, s in enumerate(dd.get("Signature", [])):
        r = next((x for x in simple if x.get("Id") == s["Id"]), simple[i] if i < len(simple) else {})
        refs = [bool(m.get("DataFound") and m.get("DataIntact")) for m in s.get("DigestMatcher", [])]
        stamps = [{"type": t.get("Type"), "intact": t.get("BasicSignature", {}).get("SignatureIntact"), "time": t.get("ProductionTime"),
                   "digestsIntact": [bool(m.get("DataFound") and m.get("DataIntact")) for m in t.get("DigestMatcher", [])]} for t in dd.get("Timestamp", [])]
        out.append({"file": path.split("/")[-1], "format": s.get("SignatureFormat"), "indication": r.get("Indication"), "sub": r.get("SubIndication"),
                    "signatureIntact": s.get("BasicSignature", {}).get("SignatureIntact"), "referencesIntact": refs, "timestamps": stamps})
    return out

if __name__ == "__main__":
    base, path, originals = sys.argv[1], sys.argv[2], sys.argv[3:]
    for line in summarize(path, validate(base, path, originals)):
        print(json.dumps(line))
