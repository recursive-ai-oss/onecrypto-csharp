#!/usr/bin/env python3
"""Extracts the HSS test cases of RFC 8554 appendix F (public key, message, signature) into a line-oriented file.

Usage: extract-rfc8554-vectors.py rfc8554.txt > testdata/vectors/rfc8554-hss.txt
Lines (all hex): case<N> <public-key|message|signature> <bytes>
The RFC prints each value in a table whose hex starts at column 15, with comments after # or |.
"""
import re, sys

lines = open(sys.argv[1], encoding="ascii").read().splitlines()
starts = {}
for i, line in enumerate(lines):
    m = re.match(r"^   Test Case (\d) (Private Key|Public Key|Message|Signature)\s*$", line)
    if m:
        starts[(m.group(1), m.group(2))] = i


def block(case, what, nxt):
    i = starts[(case, what)]
    stop = starts[nxt] if nxt in starts else len(lines)
    out = ""
    for line in lines[i + 1:stop]:
        if line.startswith(("McGrew", "RFC 8554", "   ----")) or len(line) <= 15:
            continue
        value = re.split(r"[#|]", line[15:])[0].strip()
        if len(value) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", value) and re.match(r"^( {15}|   \S)", line):
            out += value
    return out


for case in ("1", "2"):
    nxt = {"Public Key": (case, "Message"), "Message": (case, "Signature"), "Signature": (str(int(case) + 1), "Private Key")}
    for what, label in (("Public Key", "public-key"), ("Message", "message"), ("Signature", "signature")):
        # The next block's start is the stop; case 2's signature runs to the end of the section.
        stop_key = nxt[what]
        if stop_key not in starts:
            stop_key = ("9", "x")
        print(f"case{case} {label} {block(case, what, stop_key)}")
