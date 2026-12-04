#!/usr/bin/env python3
"""Validates a CycloneDX 1.6 document against the published JSON schema.

    validate-cbom.py <schema dir> <bom.json>...

Needs the 'jsonschema' package (a uv or virtualenv install is enough). Exit status 0 when every file is valid.
"""
import json
import sys
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource


def main() -> int:
    schema_dir = Path(sys.argv[1])
    schema = json.loads((schema_dir / "bom-1.6.schema.json").read_text())
    registry = Registry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((schema_dir / name).read_text())
        resource = Resource.from_contents(doc)
        registry = registry.with_resource(name, resource)
        if "$id" in doc:
            registry = registry.with_resource(doc["$id"], resource)
    validator = Draft7Validator(schema, registry=registry)
    status = 0
    for path in sys.argv[2:]:
        errors = sorted(validator.iter_errors(json.loads(Path(path).read_text())), key=lambda e: list(e.path))
        if errors:
            status = 1
            print(f"{path}: {len(errors)} schema errors")
            for e in errors[:20]:
                print("  /" + "/".join(str(p) for p in e.path) + ": " + e.message[:200])
        else:
            print(f"{path}: valid")
    return status


if __name__ == "__main__":
    sys.exit(main())
