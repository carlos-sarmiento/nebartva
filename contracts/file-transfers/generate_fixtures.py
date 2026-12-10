#!/usr/bin/env python3
"""Generate synthetic cross-language transfer fixtures; never reads live data.

Byte i is (i + seed) modulo 256; seed is zero. --check checks committed JSON.
--write-binary SIZE PATH produces one file for real local validation without
checking multi-megabyte duplicate binaries into each language package.
"""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path

import behavior_fixtures

ROOT = Path(__file__).resolve().parent
CHUNK = 8388608
SIZES = (0, 1, CHUNK, CHUNK + 1, 2 * CHUNK + 1)
PROVENANCE = "Synthetic contract conformance data; not captured traffic or system-test evidence."
UUID = "00112233-4455-6677-8899-aabbccddeeff"
ORIGIN = "https://files.example.test"
PATH = "/mcp/transfers/" + UUID


def digest(data):
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


def binary(size):
    pattern = bytes(range(256))
    return pattern * (size // 256) + pattern[:size % 256]


def document(cases):
    return {"provenance": PROVENANCE, "cases": cases}


def generate():
    empty = digest(b"")
    files = []
    for size in SIZES:
        data = binary(size)
        chunks = [{"index": index // CHUNK, "size_bytes": len(data[index:index + CHUNK]),
                   "sha256": digest(data[index:index + CHUNK])}
                  for index in range(0, size, CHUNK)]
        files.append({"size_bytes": size, "sha256": digest(data), "chunks": chunks})
    manifest = {"provenance": PROVENANCE,
                "generator": {"algorithm": "byte-at-index = (index + seed) modulo 256", "seed": 0},
                "chunk_size_bytes": CHUNK, "files": files}
    digests = []
    for name, data in (("empty", b""), ("zero-byte", b"\0"), ("all-byte-values", bytes(range(256))), ("abc", b"abc")):
        digests.append({"name": name, "value": digest(data), "valid": True,
                        "hex": hashlib.sha256(data).hexdigest()})
    for name, value in (("hex", hashlib.sha256(b"").hexdigest()), ("padded", empty + "="),
                        ("standard-alphabet", empty.replace("-", "+").replace("_", "/")),
                        ("too-short", empty[:-1]), ("too-long", empty + "A"),
                        ("noncanonical-trailing-bits", empty[:-1] + "V"),
                        ("double-encoded", base64.urlsafe_b64encode(empty.encode()).decode().rstrip("=")),
                        ("leading-space", " " + empty), ("trailing-newline", empty + "\n"),
                        ("empty-string", ""), ("null", None), ("number", 123)):
        digests.append({"name": name, "value": value, "valid": False})
    cases = []

    def add(schema, name, value, valid=True):
        cases.append({"name": name, "schema": schema, "valid": valid, "value": copy.deepcopy(value)})

    def variants(schema, value, items):
        for name, patch in items:
            candidate = copy.deepcopy(value)
            candidate.update(patch)
            add(schema, name, candidate, False)

    descriptor = {"transfer_id": UUID, "service_id": "synthetic-files", "direction": "upload",
                  "status": "reserved", "filename": "fixture.bin", "mime_type": "application/octet-stream",
                  "size_bytes": 0, "sha256": empty, "expires_at": 1793838600,
                  "url": ORIGIN + PATH + "/content", "chunk_size_bytes": CHUNK}
    for status in ("reserved", "receiving", "ready", "claimed", "consumed", "released", "expired"):
        add("descriptor", "upload-" + status, {**descriptor, "status": status})
    add("descriptor", "download-preparing", {**descriptor, "direction": "download", "status": "preparing", "size_bytes": None, "sha256": None})
    add("descriptor", "download-ready", {**descriptor, "direction": "download", "status": "ready"})
    for status in ("released", "expired", "failed"):
        candidate = {**descriptor, "direction": "download", "status": status, "size_bytes": None, "sha256": None}
        if status == "failed":
            candidate["error"] = {"code": "unavailable", "message": "Producer did not finalize", "retryable": True}
        add("descriptor", "unfinalized-download-" + status, candidate)
    add("descriptor", "failed", {**descriptor, "status": "failed", "error": {"code": "unavailable", "message": "Storage unavailable", "retryable": True}})
    add("descriptor", "unicode-filename", {**descriptor, "filename": "résumé-写真.bin"})
    add("descriptor", "raw-configured-origin", {**descriptor, "url": "https://FILES.example.test:443" + PATH + "/content"})
    variants("descriptor", descriptor, [
        ("unknown-field", {"bearer": "synthetic-rejected-field"}), ("wrong-chunk-size", {"chunk_size_bytes": CHUNK * 8}),
        ("unknown-state", {"status": "complete"}), ("ready-null-hash", {"status": "ready", "sha256": None}),
        ("ready-null-size", {"status": "ready", "size_bytes": None}), ("upload-preparing", {"status": "preparing"}),
        ("uppercase-uuid", {"transfer_id": UUID.upper()}), ("path-filename", {"filename": "../fixture.bin"}),
        ("backslash-filename", {"filename": "dir\\fixture.bin"}), ("dot-filename", {"filename": "."}),
        ("empty-filename", {"filename": ""}), ("control-filename", {"filename": "bad\n.bin"}),
        ("long-filename", {"filename": "x" * 256}), ("mime-parameters", {"mime_type": "text/plain; charset=utf-8"}),
        ("negative-size", {"size_bytes": -1}), ("fractional-size", {"size_bytes": 0.5}),
        ("unsafe-size", {"size_bytes": 9007199254740992}), ("boolean-size", {"size_bytes": True}),
        ("http-url", {"url": "http://files.example.test" + PATH + "/content"}),
        ("userinfo-url", {"url": "https://user@files.example.test" + PATH + "/content"}),
        ("query-url", {"url": ORIGIN + PATH + "/content?token=invalid"}),
        ("fragment-url", {"url": ORIGIN + PATH + "/content#invalid"}),
        ("nonfailed-error", {"error": {"code": "conflict", "message": "Conflict", "retryable": False}}),
        ("failed-missing-error", {"status": "failed"}),
    ])
    for state in ("reserved", "receiving", "claimed", "consumed"):
        add("descriptor", "download-invalid-state-" + state, {**descriptor, "direction": "download", "status": state}, False)
    for key in ("filename", "service_id"):
        candidate = {**descriptor, key.upper(): descriptor[key]}
        add("descriptor", "alternate-case-" + key, candidate, False)
    add("descriptor", "nested-alternate-case", {**descriptor, "status": "failed", "error": {"Code": "unavailable", "Message": "Unavailable", "Retryable": True}}, False)
    add("descriptor", "invalid-port", {**descriptor, "url": "https://files.example.test:65536" + PATH + "/content"}, False)
    add("descriptor", "control-service-id", {**descriptor, "service_id": "fixture\nservice"}, False)
    for case in digests:
        if not case["valid"]:
            add("descriptor", "digest-" + case["name"], {**descriptor, "sha256": case["value"]}, False)
    missing = copy.deepcopy(descriptor)
    del missing["service_id"]
    add("descriptor", "missing-required", missing, False)

    capability = {"role": "resource", "upload": True, "download": True, "auth": "nebartva-request", "chunkSizeBytes": CHUNK,
                  "maxFileBytes": 2147483648, "tools": {"prepareUpload": "files_prepare_upload", "status": "files_transfer_status", "release": "files_release_transfer"}}
    readonly = {**capability, "upload": False, "tools": {"status": "docsread__files_transfer_status", "release": "docsread__files_release_transfer"}}
    gateway = {"role": "gateway", "discoveryTool": "ilekun__file_services", "signerTool": "ilekun__sign_http_request"}
    add("capability", "resource", capability)
    add("capability", "readonly-resource", readonly)
    add("capability", "gateway", gateway)
    variants("capability", capability, [("wrong-auth", {"auth": "bearer"}), ("wrong-chunk-size", {"chunkSizeBytes": CHUNK * 8}),
                                          ("readonly-exposes-upload", {"upload": False}), ("unknown-field", {"version": 1}),
                                          ("negative-limit", {"maxFileBytes": -1}), ("unsafe-limit", {"maxFileBytes": 9007199254740992}),
                                          ("upload-missing-tool", {"tools": readonly["tools"]})])
    for kind in ("prepare-upload", "status", "release", "produces-download", "consumes-upload", ["produces-download", "consumes-upload"]):
        add("tool-metadata", "kind-" + str(kind), {"kind": kind})
    for kind in ("upload", ["status"], ["consumes-upload", "produces-download"], [], ["produces-download", "consumes-upload", "status"]):
        add("tool-metadata", "invalid-kind-" + str(kind), {"kind": kind}, False)
    add("tool-metadata", "unknown-field", {"kind": "status", "bearer": "invalid"}, False)

    prepare = {"operation": "synthetic.import", "context": {"account": "synthetic"}, "filename": "fixture.bin", "mime_type": "application/octet-stream", "size_bytes": 0, "sha256": empty}
    add("prepare-upload", "prepare", prepare)
    variants("prepare-upload", prepare, [("client-capability", {"capability": "untrusted"}), ("context-array", {"context": []}),
                                           ("empty-operation", {"operation": ""}), ("hex-digest", {"sha256": hashlib.sha256(b"").hexdigest()}),
                                           ("unsafe-size", {"size_bytes": 9007199254740992})])
    add("lifecycle-input", "transfer-id", {"transfer_id": UUID})
    add("lifecycle-input", "unknown-field", {"transfer_id": UUID, "account": "untrusted"}, False)

    signing = {"server": "synthetic-files", "method": "GET", "path_query": PATH + "/content", "content_type": "application/octet-stream", "body_sha256": empty}
    add("sign-request", "get", signing)
    add("sign-request", "max-safe-chunk-index", {**signing, "method": "PUT", "path_query": PATH + "/chunks/9007199254740991"})
    add("sign-request", "unsafe-chunk-index", {**signing, "method": "PUT", "path_query": PATH + "/chunks/9007199254740992"}, False)
    add("sign-request", "unsafe-offset", {**signing, "path_query": PATH + "/content?offset=9007199254740992&length=1"}, False)
    add("sign-request", "unsafe-length", {**signing, "path_query": PATH + "/content?offset=0&length=9007199254740992"}, False)
    add("sign-request", "alternate-case-method", {**signing, "METHOD": "GET"}, False)
    add("sign-request", "key-256", {**signing, "idempotency_key": "x" * 256})
    add("sign-request", "key-257", {**signing, "idempotency_key": "x" * 257}, False)
    add("sign-request", "key-internal-space", {**signing, "idempotency_key": "hello world"})
    for name, key in (("key-leading-space", " x"), ("key-trailing-space", "x "), ("key-unicode", "café"), ("key-control", "a\tb"), ("key-comma", "a,b")):
        add("sign-request", name, {**signing, "idempotency_key": key}, False)
    add("sign-request", "interval-get", {**signing, "path_query": PATH + "/content?offset=0&length=1"})
    add("sign-request", "whole-put", {**signing, "method": "PUT", "body_sha256": digest(b"abc")})
    add("sign-request", "chunk-put", {**signing, "method": "PUT", "path_query": PATH + "/chunks/0", "body_sha256": digest(b"abc"), "idempotency_key": "synthetic-chunk"})
    add("sign-request", "complete", {**signing, "method": "POST", "path_query": PATH + "/complete"})
    for name, content_type in (("service-defined-content-type", "text/plain"),
                               ("jpeg-content-type", "image/jpeg"),
                               ("parameterized-content-type", "text/plain; charset=utf-8"),
                               ("absent-content-type", ""),
                               ("opaque-content-type", "service-defined")):
        add("sign-request", name, {**signing, "content_type": content_type})
    variants("sign-request", signing, [
        ("get-body", {"body_sha256": digest(b"abc")}), ("absolute-url", {"path_query": ORIGIN + PATH + "/content"}),
        ("unknown-route", {"path_query": "/api/admin"}), ("reversed-query", {"path_query": PATH + "/content?length=1&offset=0"}),
        ("duplicate-query", {"path_query": PATH + "/content?offset=0&length=1&length=1"}),
        ("zero-length", {"path_query": PATH + "/content?offset=0&length=0"}),
        ("leading-zero-offset", {"path_query": PATH + "/content?offset=00&length=1"}),
        ("encoded-separator", {"path_query": PATH + "%2fcontent"}),
        ("negative-offset", {"path_query": PATH + "/content?offset=-1&length=1"}),
        ("unknown-method", {"method": "DELETE"}), ("selected-audience", {"audience": "untrusted"}),
        ("noncanonical-chunk-index", {"method": "PUT", "path_query": PATH + "/chunks/01"}),
        ("post-to-content", {"method": "POST"}), ("put-with-query", {"method": "PUT", "path_query": PATH + "/content?offset=0&length=1"}),
        ("null-content-type", {"content_type": None}),
        ("non-string-content-type", {"content_type": 17}),
    ])
    response = {"url": ORIGIN + PATH + "/content", "header_name": "Nebartva-Request", "attestation": "synthetic-not-a-real-attestation", "expires_at": 1793836830}
    add("sign-response", "signed-response", response)
    variants("sign-response", response, [("bearer-header", {"header_name": "Authorization"}), ("token-field", {"token": "invalid"}), ("empty-attestation", {"attestation": ""})])

    codes = {"invalid_argument": 400, "unauthenticated": 401, "permission_denied": 403, "not_found": 404, "transfer_not_ready": 409,
             "transfer_in_use": 409, "conflict": 409, "transfer_expired": 410, "too_large": 413, "quota_exceeded": 429, "unavailable": 503}
    for code in codes:
        add("error", code, {"error": {"code": code, "message": code.replace("_", " ").capitalize(), "retryable": code in ("quota_exceeded", "unavailable")}})
    add("error", "unknown-code", {"error": {"code": "internal_error", "message": "Unknown", "retryable": False}}, False)
    add("error", "retryable-auth", {"error": {"code": "unauthenticated", "message": "Denied", "retryable": True}}, False)
    add("error", "nonretryable-outage", {"error": {"code": "unavailable", "message": "Unavailable", "retryable": False}}, False)
    service = {"server": "synthetic-files", "service_id": "synthetic-files", "origin": ORIGIN, "access": "read_write", "capabilities": capability}
    add("file-services", "assigned-services", {"services": [service], "unavailable": ["synthetic-offline"]})
    add("file-services", "raw-configured-origin", {"services": [{**service, "origin": "https://FILES.example.test:443"}], "unavailable": []})
    add("file-services", "no-services", {"services": [], "unavailable": []})
    add("file-services", "unknown-field", {"services": [], "unavailable": [], "tokens": []}, False)

    transcripts = []
    for status in ("reserved", "receiving", "preparing", "ready", "claimed", "consumed", "released", "expired", "failed"):
        d = {**descriptor, "status": status}
        if status == "preparing":
            d.update(direction="download", size_bytes=None, sha256=None)
        if status == "failed":
            d["error"] = {"code": "unavailable", "message": "Synthetic producer failure", "retryable": True}
        transcripts.append({"name": "state-" + status, "transport": "mcp", "request": {"tool": "files_transfer_status", "arguments": {"transfer_id": UUID}}, "response": d})
    for code, http in codes.items():
        headers = {"Cache-Control": "no-store"}
        if code == "transfer_not_ready":
            headers["Retry-After"] = "2"
        transcripts.append({"name": "error-" + code, "transport": "https", "request": {"method": "GET", "path_query": PATH + "/content", "headers": {"Content-Type": "application/octet-stream", "Nebartva-Request": "<synthetic-redacted>"}, "body_sha256": empty},
                            "response": {"status": http, "headers": headers, "body": {"error": {"code": code, "message": code.replace("_", " ").capitalize(), "retryable": http in (429, 503)}}}})
    for name, method, suffix, data, status in (("whole-upload", "PUT", "/content", b"\0", 200), ("chunk-upload", "PUT", "/chunks/0", bytes(range(256)), 200), ("complete", "POST", "/complete", b"", 200), ("whole-download", "GET", "/content", b"", 200), ("interval-download", "GET", "/content?offset=0&length=1", b"", 200)):
        transcripts.append({"name": name, "transport": "https", "request": {"method": method, "path_query": PATH + suffix, "headers": {"Content-Type": "application/octet-stream", "Nebartva-Request": "<synthetic-redacted>"}, "body_size_bytes": len(data), "body_sha256": digest(data)},
                            "response": {"status": status, "headers": {"Cache-Control": "no-store"}, "body_kind": "descriptor" if method != "GET" else "raw-file-bytes"}})
    return {"manifest.json": manifest, "digests.json": document(digests), "schemas.json": document(cases), "http.json": document(transcripts), "behavior.json": behavior_fixtures.build()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-binary", nargs=2, metavar=("SIZE", "PATH"))
    args = parser.parse_args()
    if args.write_binary:
        size = int(args.write_binary[0])
        if size not in SIZES:
            parser.error("SIZE must be one of the manifest sizes")
        with Path(args.write_binary[1]).open("xb") as destination:
            destination.write(binary(size))
        return
    for name, data in generate().items():
        path = ROOT / "fixtures" / name
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        if args.check:
            if path.read_text() != text:
                raise SystemExit("Fixture differs: " + str(path))
        else:
            path.write_text(text)
    print("Synthetic transfer fixtures " + ("match" if args.check else "generated"))


if __name__ == "__main__":
    main()
