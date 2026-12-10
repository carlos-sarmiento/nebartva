#!/usr/bin/env python3
"""Check that every Nebartva resource package carries the shared version.

RESOURCE_VERSION at the repository root is the single source of truth for the
four resource packages: Python (python/resource), npm (typescript/resource),
Rust (rust/nebartva-resource), and Go (go/nebartvaresource). The manifests
repeat it because their build tools need a literal version; this check fails
when any of them disagrees. Go has no version in its manifest: its release is
the tag go/nebartvaresource/v<version>, and a major version of 2 or more must
also be the module path's /vN suffix.

check [--github-output]   print each manifest version, fail on a mismatch, and
                          optionally write version= and go_tag= to
                          $GITHUB_OUTPUT.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_FILE = "RESOURCE_VERSION"
GO_MODULE = "github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
GO_TAG_PREFIX = "go/nebartvaresource/v"
Version = tuple[int, int, int]


def parse_version(text: str) -> Version:
    """Plain ``MAJOR.MINOR.PATCH`` semver without pre-release or build parts."""
    match = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", text, flags=re.ASCII)
    if match is None:
        raise ValueError(f"not a plain semver version: {text!r}")
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def shared_version(root: Path = ROOT) -> str:
    text = (root / VERSION_FILE).read_text()
    if text != text.strip() + "\n":
        raise ValueError(f"{VERSION_FILE} must hold one version and a trailing newline")
    parse_version(text.strip())
    return text.strip()


def manifest_versions(root: Path = ROOT) -> dict[str, str]:
    """Every literal copy of the shared version, keyed by where it lives."""
    pyproject = tomllib.loads((root / "python/resource/pyproject.toml").read_text())
    package = json.loads((root / "typescript/resource/package.json").read_text())
    lock = json.loads((root / "typescript/resource/package-lock.json").read_text())
    cargo = tomllib.loads((root / "rust/nebartva-resource/Cargo.toml").read_text())
    cargo_lock = tomllib.loads((root / "rust/nebartva-resource/Cargo.lock").read_text())
    crate = [entry for entry in cargo_lock["package"] if entry["name"] == "nebartva-resource"]
    if len(crate) != 1:
        raise ValueError("Cargo.lock must hold exactly one nebartva-resource entry")
    return {
        "python/resource/pyproject.toml": pyproject["project"]["version"],
        "typescript/resource/package.json": package["version"],
        "typescript/resource/package-lock.json": lock["version"],
        'typescript/resource/package-lock.json packages[""]': lock["packages"][""]["version"],
        "rust/nebartva-resource/Cargo.toml": cargo["package"]["version"],
        "rust/nebartva-resource/Cargo.lock": crate[0]["version"],
    }


def go_module_path(root: Path = ROOT) -> str:
    for line in (root / "go/nebartvaresource/go.mod").read_text().splitlines():
        if line.startswith("module "):
            return line.removeprefix("module ").strip()
    raise ValueError("go/nebartvaresource/go.mod has no module directive")


def problems(root: Path = ROOT) -> list[str]:
    version = shared_version(root)
    found = [
        f"{where} has {value!r}, {VERSION_FILE} has {version!r}"
        for where, value in manifest_versions(root).items()
        if value != version
    ]
    major = parse_version(version)[0]
    expected = GO_MODULE if major < 2 else f"{GO_MODULE}/v{major}"
    if go_module_path(root) != expected:
        found.append(f"go/nebartvaresource/go.mod must declare module {expected}")
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check",))
    parser.add_argument("--github-output", action="store_true")
    args = parser.parse_args()
    version = shared_version()
    for where, value in manifest_versions().items():
        print(f"{where}: {value}")
    print(f"Go release tag: {GO_TAG_PREFIX}{version}")
    found = problems()
    if found:
        raise ValueError("resource package versions disagree:\n  " + "\n  ".join(found))
    if args.github_output:
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(f"version={version}\ngo_tag={GO_TAG_PREFIX}{version}\n")
    print(f"Every resource package is at {version}.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError) as error:
        print(f"version check failed: {error}", file=sys.stderr)
        sys.exit(1)
