#!/usr/bin/env python3
"""Extract the worked examples of the Canonical XML 1.0, Canonical XML 1.1 and Exclusive XML Canonicalization
recommendations into testdata/xmldsig/c14n-examples.json.

The recommendations carry each example's source twice: as rendered text and as a hidden HTML comment holding the exact
octets (with comment delimiters written "<!==" ... "==>" so they can sit inside an HTML comment). The hidden source is
used. Documents are the W3C's; the notice goes in THIRD-PARTY-NOTICES.

usage: extract-c14n-examples.py <docs-dir> <out.json>
"""
import hashlib
import json
import re
import sys

DOCS = {
    "c14n10": ("REC-xml-c14n-20010315.html", "https://www.w3.org/TR/2001/REC-xml-c14n-20010315"),
    "c14n11": ("xml-c14n11.html", "https://www.w3.org/TR/xml-c14n11/"),
    "exc": ("xml-exc-c14n.html", "https://www.w3.org/TR/xml-exc-c14n/"),
}


def clean(src):
    src = src.replace("<!==", "<!--").replace("==>", "-->")
    if src.startswith("\n"):
        src = src[1:]
    if src.endswith("\n"):
        src = src[:-1]
    return src


def main():
    docs_dir, out = sys.argv[1], sys.argv[2]
    result = []
    for key, (name, url) in DOCS.items():
        raw = open(f"{docs_dir}/{name}", "rb").read()
        sha = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf8", "ignore")
        events = []
        for m in re.finditer(r"<h[34][^>]*>(.*?)</h[34]>|<strong>([^<]*)</strong>|<!--(\n.*?)-->", text, re.S):
            if m.group(1) is not None:
                events.append(("h", re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(1))).strip()))
            elif m.group(2) is not None:
                events.append(("label", re.sub(r"\s+", " ", m.group(2)).strip()))
            else:
                events.append(("src", m.group(3)))
        section = ""
        label = ""
        cur = None
        for kind, value in events:
            if kind == "h":
                section = value
            elif kind == "label":
                label = value
            else:
                if not label:
                    continue
                if label.startswith("Input Document"):
                    cur = {"doc": key, "source": url, "sha256": sha, "section": section, "input": clean(value), "outputs": []}
                    result.append(cur)
                elif cur is not None and cur["section"] == section:
                    cur["outputs"].append({"label": label, "text": clean(value)})
                label = ""
    json.dump(result, open(out, "w"), indent=1)
    print(len(result), "examples")


main()
