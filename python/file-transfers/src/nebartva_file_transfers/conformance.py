"""Run shared synthetic contract fixtures against Python runtime validators."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from .contract import (
    Descriptor,
    ValidationError,
    decode_sha256,
    load_json,
    validate_capability,
    validate_error_envelope,
    validate_file_services,
    validate_lifecycle_input,
    validate_operation_metadata,
    validate_prepare_upload,
    validate_signing_input,
    validate_signing_output,
)

_VALIDATORS = {
    "descriptor": Descriptor.from_dict,
    "capability": validate_capability,
    "tool-metadata": validate_operation_metadata,
    "sign-request": validate_signing_input,
    "sign-response": validate_signing_output,
    "error": validate_error_envelope,
    "prepare-upload": validate_prepare_upload,
    "lifecycle-input": validate_lifecycle_input,
    "file-services": validate_file_services,
}


def validate_case(schema: str, value: Any) -> None:
    try:
        validator = _VALIDATORS[schema]
    except KeyError as exc:
        raise RuntimeError("Unrecognized conformance schema") from exc
    validator(value)


def run(contract_dir: Path) -> int:
    """Require every fixture; missing files or unrecognized schemas fail closed."""
    count = 0
    for filename, selector in (("schemas.json", "schema"), ("digests.json", None)):
        document = load_json((contract_dir / "fixtures" / filename).read_bytes())
        cases = document["cases"]
        if not cases:
            raise RuntimeError("Conformance fixture set must not be empty")
        for case in cases:
            try:
                if selector:
                    validate_case(case[selector], case["value"])
                else:
                    decode_sha256(case["value"])
                accepted = True
            except ValidationError:
                accepted = False
            if accepted != case["valid"]:
                raise AssertionError(
                    f"Python conformance mismatch: {filename}: {case['name']}"
                )
            count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract_dir", type=Path)
    args = parser.parse_args()
    count = run(args.contract_dir)
    print(f"Validated {count} shared synthetic fixture cases (not a system test)")


if __name__ == "__main__":
    main()
