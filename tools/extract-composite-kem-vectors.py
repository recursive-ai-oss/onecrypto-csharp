#!/usr/bin/env python3
"""Extract the composite ML-KEM test vectors from the text of draft-ietf-lamps-pq-composite-kem-24
(https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt) into testdata/pq/composite-kem-24.json.
Keeps the algorithms that use X25519, X448 and ECDH. Usage: extract-composite-kem-vectors.py DRAFT.txt OUT.json"""
import json
import sys

lines = [l.strip() for l in open(sys.argv[1]).read().split('\n')
         if not (l.startswith('Ounsworth, et al.') or l.startswith('Internet-Draft') or '\f' in l)]
text = ''.join(lines)
start = text.index('{"cacert"')
doc, _ = json.JSONDecoder().raw_decode(text[start:])
keep = [t for t in doc['tests'] if t['tcId'].startswith('id-MLKEM') and any(x in t['tcId'] for x in ('X25519', 'X448', 'ECDH-P'))]
out = {"source": "draft-ietf-lamps-pq-composite-kem-24, appendix test vectors (IETF Trust; code components under the Revised BSD licence)",
       "tests": [{k: t[k] for k in ('tcId', 'ek', 'dk', 'c', 'k')} for t in keep]}
json.dump(out, open(sys.argv[2], 'w'), indent=1)
