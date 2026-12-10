"""Synthetic validation only; no live Nebartva or service flows are exercised."""

import base64
import hashlib
import io
import json
import unittest
from pathlib import Path

from nebartva_file_transfers import (
    CHUNK_SIZE_BYTES,
    EMPTY_SHA256,
    Descriptor,
    ValidationError,
    decode_sha256,
    encode_sha256,
    hash_bytes,
    hash_stream,
    load_json,
    parse_route,
    validate_capability,
    validate_origin,
    validate_signing_input,
    validate_signing_output,
)
from nebartva_file_transfers.conformance import run

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = ROOT / "contracts" / "file-transfers"
ID = "12345678-1234-1234-1234-123456789abc"
PATH = f"/mcp/transfers/{ID}/content"
ORIGIN = "https://files.example.test"


def descriptor(**changes):
    value = {
        "transfer_id": ID,
        "service_id": "example",
        "direction": "upload",
        "status": "reserved",
        "filename": "test.bin",
        "mime_type": "application/octet-stream",
        "size_bytes": 0,
        "sha256": EMPTY_SHA256,
        "expires_at": 1793836800,
        "url": ORIGIN + PATH,
        "chunk_size_bytes": CHUNK_SIZE_BYTES,
    }
    return value | changes


class ContractValidation(unittest.TestCase):
    def test_shared_runtime_fixtures(self):
        self.assertGreater(run(CONTRACT), 0)

    def test_digest_canonicality(self):
        for body in (b"", b"abc", bytes(range(256))):
            expected = (
                base64.urlsafe_b64encode(hashlib.sha256(body).digest())
                .decode()
                .rstrip("=")
            )
            self.assertEqual(hash_bytes(body), expected)
            self.assertEqual(decode_sha256(expected), hashlib.sha256(body).digest())
            self.assertEqual(encode_sha256(decode_sha256(expected)), expected)
        # Base64 decoders silently ignore these nonzero trailing pad bits.
        self.assertEqual(base64.urlsafe_b64decode("A" * 42 + "B="), bytes(32))
        for invalid in (
            "A" * 42 + "B",
            "A" * 42 + "_",
            "A" * 43 + "=",
            "0" * 64,
            "+" * 43,
            "/" * 43,
            "",
            None,
            42,
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValidationError):
                decode_sha256(invalid)

    def test_stream_hashes_file_bytes_not_digest_text(self):
        body = bytes(range(256)) * 10000
        self.assertEqual(hash_stream(io.BytesIO(body)), (len(body), hash_bytes(body)))
        self.assertNotEqual(hash_bytes(body), hash_bytes(hash_bytes(body).encode()))
        with self.assertRaises(ValidationError):
            hash_stream(io.StringIO("abc"))

    def test_descriptor_registered_origin_and_id(self):
        parsed = Descriptor.from_dict(descriptor(), expected_origin=ORIGIN)
        self.assertEqual(parsed.to_dict(), descriptor())
        with self.assertRaises(ValidationError):
            Descriptor.from_dict(
                descriptor(), expected_origin="https://other.example.test"
            )
        with self.assertRaises(ValidationError):
            Descriptor.from_dict(
                descriptor(
                    url=ORIGIN
                    + PATH.replace(ID, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
                )
            )
        with self.assertRaises(ValidationError):
            Descriptor.from_dict(descriptor(sha256=None))
        Descriptor.from_dict(
            descriptor(
                direction="download", status="preparing", sha256=None, size_bytes=None
            )
        )

    def test_descriptor_rejects_wire_type_coercion_and_bad_fields(self):
        for key, value in (
            ("size_bytes", True),
            ("size_bytes", 2**53),
            ("size_bytes", -1),
            ("expires_at", "1793836800"),
            ("chunk_size_bytes", 8388608.0),
            ("filename", "../a"),
            ("filename", "\\a"),
            ("filename", "a\x85b"),
            ("filename", "\ud800"),
            ("filename", "a" * 256),
            ("mime_type", "text/plain;charset=utf-8"),
            ("direction", []),
            ("status", {}),
            ("filename", ".."),
        ):
            with (
                self.subTest(key=key, value=repr(value)),
                self.assertRaises(ValidationError),
            ):
                Descriptor.from_dict(descriptor(**{key: value}))
        with self.assertRaises(ValidationError):
            Descriptor.from_dict(descriptor(extra="not-allowed"))

    def test_filename_unicode_codepoints(self):
        Descriptor.from_dict(descriptor(filename="😀" * 255))
        with self.assertRaises(ValidationError):
            Descriptor.from_dict(descriptor(filename="😀" * 256))

    def test_routes_are_exact_and_read_only(self):
        self.assertEqual(parse_route("GET", PATH + "?offset=0&length=1").length, 1)
        self.assertEqual(
            parse_route("PUT", PATH.replace("content", "chunks/0")).index, 0
        )
        for method, path in (
            ("HEAD", PATH),
            ("GET", PATH + "/"),
            ("GET", PATH + "?length=1&offset=0"),
            ("GET", PATH + "?offset=00&length=1"),
            ("GET", PATH + "?offset=0&length=0"),
            ("GET", PATH + "?offset=0&length=1&extra=x"),
            ("GET", "https://evil.test" + PATH),
            ("GET", PATH.replace("content", "%63ontent")),
            ("PUT", PATH + "?offset=0&length=1"),
            ("PUT", PATH.replace("content", "chunks/00")),
            ("GET", PATH.replace("content", "complete")),
            ("GET", PATH + "?offset=9007199254740992&length=1"),
        ):
            with (
                self.subTest(method=method, path=path),
                self.assertRaises(ValidationError),
            ):
                parse_route(method, path)
        with self.assertRaises(ValidationError):
            parse_route("PUT", PATH, access="read")

    def test_download_intervals(self):
        parsed = Descriptor.from_dict(
            descriptor(direction="download", status="ready", size_bytes=10)
        )
        parsed.check_interval(0, 10)
        parsed.check_interval(9, 1)
        for offset, length in ((10, 1), (9, 2), (-1, 1), (0, 0), (True, 1)):
            with self.assertRaises(ValidationError):
                parsed.check_interval(offset, length)

    def test_signatures_bind_empty_get_and_complete(self):
        value = {
            "server": "example",
            "method": "GET",
            "path_query": PATH,
            "content_type": "application/octet-stream",
            "body_sha256": EMPTY_SHA256,
        }
        validate_signing_input(value, access="read")
        with self.assertRaises(ValidationError):
            validate_signing_input(value | {"body_sha256": hash_bytes(b"abc")})
        with self.assertRaises(ValidationError):
            validate_signing_input(value | {"idempotency_key": " x"})
        signed = {
            "url": ORIGIN + PATH,
            "header_name": "Nebartva-Request",
            "attestation": "sensitive",
            "expires_at": 1793836800,
        }
        validate_signing_output(
            signed, expected_origin=ORIGIN, method="GET", path_query=PATH
        )
        with self.assertRaises(ValidationError):
            validate_signing_output(
                signed,
                expected_origin="https://other.test",
                method="GET",
                path_query=PATH,
            )
        with self.assertRaises(ValidationError):
            validate_signing_output(
                signed | {"url": "http://files.example.test" + PATH}
            )

    def test_readonly_capability_omits_upload_tool(self):
        capability = {
            "role": "resource",
            "upload": False,
            "download": True,
            "auth": "nebartva-request",
            "chunkSizeBytes": CHUNK_SIZE_BYTES,
            "maxFileBytes": 10,
            "tools": {
                "status": "files_transfer_status",
                "release": "files_release_transfer",
            },
        }
        validate_capability(capability)
        with self.assertRaises(ValidationError):
            validate_capability(
                capability
                | {
                    "tools": capability["tools"]
                    | {"prepareUpload": "files_prepare_upload"}
                }
            )

    def test_origins_and_credential_channels(self):
        for origin in (ORIGIN, "https://localhost:8443", "https://[::1]:8443"):
            self.assertEqual(validate_origin(origin), origin)
        for origin in (
            ORIGIN + "/",
            "http://example.test",
            "https://user@example.test",
            ORIGIN + "?",
            ORIGIN + "#",
            "https://example..test",
            "https://a.test:0",
            "https://a.test:44300",
            "https://a.test:0443",
            "https://a.test:\n443",
        ):
            # A non-default valid port remains a valid exact origin.
            if origin == "https://a.test:44300":
                validate_origin(origin)
            else:
                with self.subTest(origin=origin), self.assertRaises(ValidationError):
                    validate_origin(origin)

    def test_json_duplicate_members_and_nonfinite_values(self):
        for source in (
            '{"sha256":"a","sha256":"b"}',
            '{"context":{"a":1,"a":2}}',
            '{"size_bytes":NaN}',
            '{"size_bytes":Infinity}',
        ):
            with self.assertRaises(ValidationError):
                load_json(source)

    def test_calver_package_version(self):
        import tomllib

        metadata = tomllib.loads(
            (Path(__file__).parents[1] / "pyproject.toml").read_text()
        )
        self.assertRegex(
            metadata["project"]["version"],
            r"^20[0-9]{2}\.(0[1-9]|1[0-2])\.(0[1-9]|[12][0-9]|3[01])(?:\.[1-9][0-9]*)?$",
        )


class SharedSchemaValidation(unittest.TestCase):
    def test_schema_fixtures(self):
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource

        schemas = [
            json.loads(path.read_text()) for path in CONTRACT.glob("*.schema.json")
        ]
        self.assertGreater(len(schemas), 0)
        registry = Registry().with_resources(
            (schema["$id"], Resource.from_contents(schema)) for schema in schemas
        )
        by_name = {
            schema["$id"].rsplit("/", 1)[1].removesuffix(".schema.json"): schema
            for schema in schemas
        }
        for schema in schemas:
            Draft202012Validator.check_schema(schema)
        cases = json.loads((CONTRACT / "fixtures" / "schemas.json").read_text())[
            "cases"
        ]
        self.assertGreater(len(cases), 0)
        for case in cases:
            validator = Draft202012Validator(by_name[case["schema"]], registry=registry)
            with self.subTest(case=case["name"]):
                self.assertEqual(validator.is_valid(case["value"]), case["valid"])

    def test_binary_manifest_whole_and_chunk_digests(self):
        manifest = json.loads((CONTRACT / "fixtures" / "manifest.json").read_text())
        seed = manifest["generator"]["seed"]
        self.assertEqual(manifest["chunk_size_bytes"], CHUNK_SIZE_BYTES)
        self.assertGreater(len(manifest["files"]), 0)
        for file in manifest["files"]:
            with self.subTest(size=file["size_bytes"]):
                digest = hashlib.sha256()
                chunks = []
                remaining = file["size_bytes"]
                offset = 0
                while remaining:
                    size = min(remaining, CHUNK_SIZE_BYTES)
                    pattern = bytes((offset + seed + i) % 256 for i in range(256))
                    data = (pattern * ((size + 255) // 256))[:size]
                    digest.update(data)
                    chunks.append(
                        {
                            "index": len(chunks),
                            "size_bytes": size,
                            "sha256": hash_bytes(data),
                        }
                    )
                    offset += size
                    remaining -= size
                self.assertEqual(encode_sha256(digest.digest()), file["sha256"])
                self.assertEqual(chunks, file["chunks"])


if __name__ == "__main__":
    unittest.main()
