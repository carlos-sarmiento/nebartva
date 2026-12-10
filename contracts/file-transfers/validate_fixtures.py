#!/usr/bin/env python3
"""Validate shared schemas and synthetic fixtures (requires jsonschema >=4.18)."""
import argparse
import base64
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from generate_fixtures import ROOT, generate


def canonical_digest(value):
    if not isinstance(value, str) or len(value) != 43:
        return False
    try:
        data = base64.b64decode(value + "=", altchars=b"-_", validate=True)
    except (ValueError, UnicodeError):
        return False
    return len(data) == 32 and base64.urlsafe_b64encode(data).decode("ascii").rstrip("=") == value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args().root
    schemas = {}
    registry = Registry()
    for path in sorted(root.glob("*.schema.json")):
        schema = json.loads(path.read_text())
        Draft202012Validator.check_schema(schema)
        schemas[path.name.removesuffix(".schema.json")] = schema
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
    fixtures = root / "fixtures"
    cases = json.loads((fixtures / "schemas.json").read_text())["cases"]
    for case in cases:
        validator = Draft202012Validator(schemas[case["schema"]], registry=registry)
        errors = list(validator.iter_errors(case["value"]))
        if bool(errors) == case["valid"]:
            raise SystemExit("Schema fixture failed: " + case["schema"] + "/" + case["name"] + ": " + str(errors))
    digests = json.loads((fixtures / "digests.json").read_text())["cases"]
    for case in digests:
        if canonical_digest(case["value"]) != case["valid"]:
            raise SystemExit("Digest fixture failed: " + case["name"])
        if case["valid"] and base64.urlsafe_b64decode(case["value"] + "=").hex() != case["hex"]:
            raise SystemExit("Digest bytes differ: " + case["name"])
    expected = generate()
    for name, document in expected.items():
        if json.loads((fixtures / name).read_text()) != document:
            raise SystemExit("Generated fixture differs: " + name)
    print(f"Validated {len(schemas)} schemas, {len(cases)} schema cases, {len(digests)} digest cases and deterministic whole-file/chunk hashes")


if __name__ == "__main__":
    main()
