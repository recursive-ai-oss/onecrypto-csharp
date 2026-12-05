#!/usr/bin/env bash
# Fetches the published XML schemas the TS 119 102-2 report test validates against, into $ONECRYPTO_SCHEMAS
# (default ~/onecrypto/cache/ades-schemas). Nothing is committed: the ETSI documents carry the ETSI copyright and are fetch-only.
#   tools/fetch-ades-schemas.sh            -> prints the directory
# Files: ts_119102-2 v1.4.1 schema (ETSI), XAdES 1.3.2 (ETSI), TS 119 612 TL schema (ETSI), XML-DSig core 2002 and xml.xsd (W3C).
set -euo pipefail
dir=${ONECRYPTO_SCHEMAS:-$HOME/onecrypto/cache/ades-schemas}
mkdir -p "$dir"
get() { [ -s "$dir/$2" ] || curl -fsSL --retry 3 -m 60 -o "$dir/$2" "$1"; }
if [ ! -s "$dir/1910202xmlSchema.xsd" ]; then
  curl -fsSL --retry 3 -m 60 -o "$dir/ts.zip" https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p0.zip
  unzip -o -q "$dir/ts.zip" 1910202xmlSchema.xsd -d "$dir"; rm -f "$dir/ts.zip"
fi
get http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd xmldsig-core-schema.xsd
# The W3C file declares an entity and a fixed prefix in an internal DTD subset that points at an external DTD; .NET's schema loader
# does not process it, so the entity is expanded in place and the DOCTYPE dropped (the schema text is otherwise unchanged).
python3 - "$dir/xmldsig-core-schema.xsd" <<'PY'
import re, sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
if "<!DOCTYPE" in t:
    t = re.sub(r"<!DOCTYPE.*?\]>", "", t, flags=re.S).replace("&dsig;", "http://www.w3.org/2000/09/xmldsig#").replace("&p;", "").replace("&s;", "")
    open(p, "w", encoding="utf-8").write(t)
PY
get http://uri.etsi.org/01903/v1.3.2/XAdES.xsd XAdES.xsd
get http://uri.etsi.org/19612/v2.2.1/ts_119612v020201_201601xsd.xsd ts_119612v020201_201601xsd.xsd
# imports of the files above, by name, until nothing new appears
for _ in 1 2 3; do
  for f in "$dir"/*.xsd; do
    grep -o 'schemaLocation="[^"]*"' "$f" | cut -d'"' -f2 | while read -r loc; do
      case "$loc" in http*) get "$loc" "$(basename "$loc")" || echo "missing $loc" >&2 ;; esac
    done
  done
done
echo "$dir"
