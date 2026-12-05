#!/usr/bin/env python3
"""Extract the composite ML-DSA test vectors from the text of draft-ietf-lamps-pq-composite-sigs-19
(https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-sigs-19.txt) into testdata/pq/composite-sigs-19.json.
Keeps tcId, pk, sk, s and sWithContext of the composite algorithms, plus the message and context. Usage: extract-composite-sig-vectors.py DRAFT.txt OUT.json"""
import json
import sys

lines = [l.strip() for l in open(sys.argv[1]).read().split('\n')
         if not (l.startswith('Ounsworth, et al.') or l.startswith('Internet-Draft') or '\f' in l)]
text = ''.join(lines)
start = text.index('{"m"')
doc, _ = json.JSONDecoder().raw_decode(text[start:])
keep = [t for t in doc['tests'] if t['tcId'].startswith('id-MLDSA')]
out = {"source": "draft-ietf-lamps-pq-composite-sigs-19, appendix E test vectors (IETF Trust; code components under the Revised BSD licence)",
       "m": doc['m'], "ctx": doc['ctx'],
       "tests": [{k: t[k] for k in ('tcId', 'pk', 'sk', 's', 'sWithContext')} for t in keep]}
json.dump(out, open(sys.argv[2], 'w'), indent=1)
print(len(keep), [t['tcId'] for t in keep][:3])
