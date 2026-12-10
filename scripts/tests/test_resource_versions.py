"""Validation of the shared resource package version check (no network)."""

import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "resource_versions", Path(__file__).resolve().parents[1] / "resource_versions.py"
)
versions = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(versions)

FILES = [
    "RESOURCE_VERSION",
    "python/resource/pyproject.toml",
    "typescript/resource/package.json",
    "typescript/resource/package-lock.json",
    "rust/nebartva-resource/Cargo.toml",
    "rust/nebartva-resource/Cargo.lock",
    "go/nebartvaresource/go.mod",
]


class ResourceVersionValidation(unittest.TestCase):
    def test_checked_in_manifests_agree(self):
        self.assertEqual(versions.problems(), [])

    def test_plain_semver_only(self):
        self.assertEqual(versions.parse_version("0.2.0"), (0, 2, 0))
        self.assertEqual(versions.parse_version("10.0.12"), (10, 0, 12))
        for bad in ["2026.11.9.1", "0.2", "v0.2.0", "0.2.0-1", "01.2.0", "0.2.0+b"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                versions.parse_version(bad)

    def copy(self, directory):
        root = Path(directory)
        for name in FILES:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(versions.ROOT / name, root / name)
        return root

    def test_each_disagreement_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.copy(directory)
            (root / "RESOURCE_VERSION").write_text("9.9.9\n")
            found = versions.problems(root)
            self.assertEqual(len(found), 7, found)
            self.assertTrue(any("/v9" in problem for problem in found))

    def test_one_stale_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.copy(directory)
            path = root / "python/resource/pyproject.toml"
            current = versions.shared_version()
            path.write_text(path.read_text().replace(f'"{current}"', '"0.0.1"', 1))
            self.assertEqual(
                versions.problems(root),
                [f"python/resource/pyproject.toml has '0.0.1', RESOURCE_VERSION has '{current}'"],
            )

    def test_version_file_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.copy(directory)
            for bad in ["0.2.0", "0.2.0\n\n", " 0.2.0\n", "2026.11.9\n0.2.0\n"]:
                (root / "RESOURCE_VERSION").write_text(bad)
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    versions.shared_version(root)


if __name__ == "__main__":
    unittest.main()
