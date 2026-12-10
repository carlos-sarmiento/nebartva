"""Wire contract validation shared by Python resource adapters and clients."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, BinaryIO
from urllib.parse import urlsplit

EXTENSION_ID = "pw.oripoto/file-transfers"
CHUNK_SIZE_BYTES = 8 * 1024 * 1024
MAX_SAFE_INTEGER = 9007199254740991
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ROUTE = re.compile(
    rf"/mcp/transfers/(?P<id>{_UUID})/"
    r"(?P<action>content|complete|chunks/(?P<index>0|[1-9][0-9]*))"
    r"(?:\?offset=(?P<offset>0|[1-9][0-9]*)&length=(?P<length>[1-9][0-9]*))?"
)
_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_MIME = re.compile(rf"{_TOKEN}/{_TOKEN}")
_STATES = frozenset(
    {
        "reserved",
        "receiving",
        "preparing",
        "ready",
        "claimed",
        "consumed",
        "released",
        "expired",
        "failed",
    }
)
_ERROR_CODES = frozenset(
    {
        "invalid_argument",
        "unauthenticated",
        "permission_denied",
        "not_found",
        "transfer_not_ready",
        "transfer_in_use",
        "conflict",
        "transfer_expired",
        "too_large",
        "quota_exceeded",
        "unavailable",
    }
)


class ValidationError(ValueError):
    """Invalid extension wire value; contains no caller-supplied content."""


def _object(
    value: Any, required: set[str], optional: set[str] | None = None
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("Expected an object")
    keys = set(value)
    if not required <= keys or not keys <= required | (optional or set()):
        raise ValidationError("Missing or unknown object fields")
    return value


def _string(value: Any, name: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)
    ):
        raise ValidationError(f"Invalid {name}")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationError(f"Invalid {name}") from exc
    return value


def _integer(value: Any, name: str, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= MAX_SAFE_INTEGER:
        raise ValidationError(f"Invalid {name}")
    return value


def _enum(value: Any, allowed: set[str] | frozenset[str], name: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValidationError(f"Invalid {name}")
    return value


def _boolean(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise ValidationError(f"Invalid {name}")
    return value


def _filename(value: Any) -> str:
    value = _string(value, "filename")
    if len(value) > 255 or value in {".", ".."} or "/" in value or "\\" in value:
        raise ValidationError("Invalid filename")
    return value


def _mime(value: Any) -> str:
    if not isinstance(value, str) or _MIME.fullmatch(value) is None:
        raise ValidationError("Invalid mime_type")
    return value


def _transfer_id(value: Any) -> str:
    if not isinstance(value, str) or re.fullmatch(_UUID, value) is None:
        raise ValidationError("Invalid transfer_id")
    return value


def encode_sha256(raw: bytes) -> str:
    """Encode a raw 32-byte digest, never the file or an existing digest string."""
    if not isinstance(raw, bytes) or len(raw) != 32:
        raise ValidationError("SHA-256 digest must contain exactly 32 bytes")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_sha256(value: Any) -> bytes:
    """Require canonical 43-character unpadded base64url, including pad bits."""
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is None:
        raise ValidationError("SHA-256 digest must use canonical unpadded base64url")
    raw = base64.b64decode(value + "=", altchars=b"-_", validate=True)
    if len(raw) != 32 or encode_sha256(raw) != value:
        raise ValidationError("Noncanonical SHA-256 digest")
    return raw


def hash_bytes(body: bytes) -> str:
    return encode_sha256(hashlib.sha256(body).digest())


def hash_stream(stream: BinaryIO) -> tuple[int, str]:
    """Hash from the stream's current position using bounded reads."""
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not isinstance(chunk, bytes):
            raise ValidationError("Expected a binary stream")
        if not chunk:
            break
        size += len(chunk)
        digest.update(chunk)
    return size, encode_sha256(digest.digest())


EMPTY_SHA256 = hash_bytes(b"")


def load_json(source: str | bytes) -> Any:
    """Reject duplicate members and non-JSON numeric constants at the boundary."""

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValidationError("Duplicate JSON member")
            result[key] = value
        return result

    def constant(_: str) -> Any:
        raise ValidationError("Invalid JSON number")

    try:
        return json.loads(source, object_pairs_hook=unique, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValidationError("Invalid JSON document") from exc


def validate_origin(value: Any) -> str:
    value = _string(value, "origin")
    if value != value.strip() or any(c.isspace() for c in value):
        raise ValidationError("Invalid HTTPS origin")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("Invalid HTTPS origin") from exc
    if (
        not value.startswith("https://")
        or parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or "?" in value
        or "#" in value
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValidationError("Expected an exact HTTPS origin")
    host = parsed.hostname
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValidationError("Invalid HTTPS hostname") from exc
    elif len(host) > 253 or any(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) is None
        for label in host.split(".")
    ):
        raise ValidationError("Invalid HTTPS hostname")
    authority = parsed.netloc
    if not authority.startswith("[") and ":" in authority or "]:" in authority:
        port_text = authority.rsplit(":", 1)[1]
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port_text):
            raise ValidationError("Invalid HTTPS port")
    return value


@dataclass(frozen=True, slots=True)
class TransferRoute:
    transfer_id: str
    action: str
    index: int | None = None
    offset: int | None = None
    length: int | None = None


def parse_route(
    method: str, path_query: str, *, access: str = "read_write"
) -> TransferRoute:
    """Validate exact transfer routes before a signer or HTTP adapter uses them."""
    if (
        not isinstance(access, str)
        or access not in {"read", "read_write"}
        or not isinstance(path_query, str)
    ):
        raise ValidationError("Invalid transfer route policy")
    match = _ROUTE.fullmatch(path_query)
    if match is None:
        raise ValidationError("Invalid transfer route")
    action = match["action"]
    has_query = match["offset"] is not None
    allowed = (
        (method == "GET" and action == "content")
        or (
            access == "read_write"
            and method == "PUT"
            and (action == "content" or match["index"] is not None)
            and not has_query
        )
        or (
            access == "read_write"
            and method == "POST"
            and action == "complete"
            and not has_query
        )
    )
    if not allowed:
        raise ValidationError("Method or query is not allowed for this transfer route")
    try:
        route = TransferRoute(
            match["id"],
            "chunk" if match["index"] is not None else action,
            int(match["index"]) if match["index"] is not None else None,
            int(match["offset"]) if has_query else None,
            int(match["length"]) if has_query else None,
        )
        for name in ("index", "offset", "length"):
            number = getattr(route, name)
            if number is not None:
                _integer(number, name, 1 if name == "length" else 0)
        return route
    except ValueError as exc:
        raise ValidationError("Invalid transfer route integer") from exc


def validate_error(value: Any) -> dict[str, Any]:
    value = _object(value, {"code", "message", "retryable"})
    _enum(value["code"], _ERROR_CODES, "error code")
    _string(value["message"], "error message")
    if _boolean(value["retryable"], "retryable") != (
        value["code"] in {"quota_exceeded", "unavailable"}
    ):
        raise ValidationError("Invalid error retryability")
    return dict(value)


@dataclass(frozen=True, slots=True)
class Descriptor:
    transfer_id: str
    service_id: str
    direction: str
    status: str
    filename: str
    mime_type: str
    size_bytes: int | None
    sha256: str | None
    expires_at: int
    url: str
    chunk_size_bytes: int
    error: Mapping[str, Any] | None = None

    @classmethod
    def from_dict(cls, value: Any, *, expected_origin: str | None = None) -> Descriptor:
        required = {
            "transfer_id",
            "service_id",
            "direction",
            "status",
            "filename",
            "mime_type",
            "size_bytes",
            "sha256",
            "expires_at",
            "url",
            "chunk_size_bytes",
        }
        value = _object(value, required, {"error"})
        transfer_id = _transfer_id(value["transfer_id"])
        _string(value["service_id"], "service_id")
        if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value["service_id"]) is None:
            raise ValidationError("Invalid service_id")
        direction = _enum(value["direction"], {"upload", "download"}, "direction")
        status = _enum(value["status"], _STATES, "status")
        if (direction == "upload" and status == "preparing") or (
            direction == "download"
            and status in {"reserved", "receiving", "claimed", "consumed"}
        ):
            raise ValidationError("Invalid state for transfer direction")
        _filename(value["filename"])
        _mime(value["mime_type"])
        nullable = value["direction"] == "download" and value["status"] in {
            "preparing",
            "failed",
            "released",
            "expired",
        }
        if value["size_bytes"] is not None or not nullable:
            _integer(value["size_bytes"], "size_bytes")
        if value["sha256"] is not None or not nullable:
            decode_sha256(value["sha256"])
        _integer(value["expires_at"], "expires_at")
        if _integer(value["chunk_size_bytes"], "chunk_size_bytes") != CHUNK_SIZE_BYTES:
            raise ValidationError("Invalid chunk size")
        url = _string(value["url"], "url")
        suffix = f"/mcp/transfers/{transfer_id}/content"
        if not url.endswith(suffix):
            raise ValidationError("Invalid descriptor URL")
        origin = validate_origin(url[: -len(suffix)])
        if expected_origin is not None and origin != validate_origin(expected_origin):
            raise ValidationError("Descriptor origin does not match registration")
        if (value["status"] == "failed") != ("error" in value):
            raise ValidationError("Error is required only for failed transfers")
        error = (
            MappingProxyType(validate_error(value["error"]))
            if "error" in value
            else None
        )
        return cls(**{key: value[key] for key in required}, error=error)

    def to_dict(self) -> dict[str, Any]:
        result = {
            key: getattr(self, key)
            for key in self.__dataclass_fields__
            if key != "error"
        }
        if self.error is not None:
            result["error"] = dict(self.error)
        return result

    def check_interval(self, offset: int, length: int) -> None:
        _integer(offset, "offset")
        _integer(length, "length", 1)
        if (
            self.size_bytes is None
            or offset >= self.size_bytes
            or length > self.size_bytes - offset
        ):
            raise ValidationError("Download interval is outside the file")


def validate_prepare_upload(value: Any) -> dict[str, Any]:
    """Structural validation only; the service MUST validate operation/context."""
    value = _object(
        value, {"operation", "context", "filename", "mime_type", "size_bytes", "sha256"}
    )
    _string(value["operation"], "operation")
    if not isinstance(value["context"], dict):
        raise ValidationError("Invalid context")
    _filename(value["filename"])
    _mime(value["mime_type"])
    _integer(value["size_bytes"], "size_bytes")
    decode_sha256(value["sha256"])
    return dict(value)


def validate_signing_input(value: Any, *, access: str = "read_write") -> dict[str, Any]:
    value = _object(
        value,
        {"server", "method", "path_query", "content_type", "body_sha256"},
        {"idempotency_key"},
    )
    _string(value["server"], "server")
    parse_route(value["method"], value["path_query"], access=access)
    if not isinstance(value["content_type"], str):
        raise ValidationError("Invalid content_type header value")
    decode_sha256(value["body_sha256"])
    if value["method"] in {"GET", "POST"} and value["body_sha256"] != EMPTY_SHA256:
        raise ValidationError("GET and completion require the empty-body digest")
    if "idempotency_key" in value:
        key = _string(value["idempotency_key"], "idempotency_key")
        if (
            len(key) > 256
            or key != key.strip()
            or any(not 32 <= ord(c) <= 126 or c == "," for c in key)
        ):
            raise ValidationError("Invalid idempotency_key")
    return dict(value)


def validate_signing_output(
    value: Any,
    *,
    expected_origin: str | None = None,
    method: str | None = None,
    path_query: str | None = None,
) -> dict[str, Any]:
    """Validate output; clients must pass the registered origin and signed input."""
    value = _object(value, {"url", "header_name", "attestation", "expires_at"})
    url = _string(value["url"], "signing URL")
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise ValidationError("Invalid signing URL") from exc
    origin = validate_origin("https://" + parsed.netloc)
    actual_path = parsed.path + ("?" + parsed.query if parsed.query else "")
    if "#" in url or url != origin + actual_path:
        raise ValidationError("Invalid signing URL")
    inferred_method = (
        "POST"
        if parsed.path.endswith("/complete")
        else ("PUT" if "/chunks/" in parsed.path else "GET")
    )
    parse_route(method or inferred_method, actual_path)
    if expected_origin is not None and origin != validate_origin(expected_origin):
        raise ValidationError("Signing origin does not match registration")
    if (path_query is not None and actual_path != path_query) or value[
        "header_name"
    ] != "Nebartva-Request":
        raise ValidationError("Invalid signing destination or header")
    _string(value["attestation"], "attestation")
    _integer(value["expires_at"], "expires_at")
    return dict(value)


def validate_capability(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("Invalid capability")
    if value.get("role") == "gateway":
        _object(value, {"role", "discoveryTool", "signerTool"})
        for key in ("discoveryTool", "signerTool"):
            _string(value[key], key)
    else:
        _object(
            value,
            {
                "role",
                "upload",
                "download",
                "auth",
                "chunkSizeBytes",
                "maxFileBytes",
                "tools",
            },
        )
        if value["role"] != "resource" or value["auth"] != "nebartva-request":
            raise ValidationError("Invalid resource capability")
        upload = _boolean(value["upload"], "upload")
        _boolean(value["download"], "download")
        if _integer(value["chunkSizeBytes"], "chunkSizeBytes") != CHUNK_SIZE_BYTES:
            raise ValidationError("Invalid chunk size")
        _integer(value["maxFileBytes"], "maxFileBytes")
        tools = _object(
            value["tools"],
            {"status", "release"} | ({"prepareUpload"} if upload else set()),
        )
        for key, tool in tools.items():
            _string(tool, key)
    return dict(value)


def validate_operation_metadata(value: Any) -> dict[str, Any]:
    value = _object(value, {"kind"})
    kind = value["kind"]
    if isinstance(kind, list):
        if kind != ["produces-download", "consumes-upload"]:
            raise ValidationError("Invalid combined transfer metadata")
    else:
        _enum(
            kind,
            {
                "prepare-upload",
                "status",
                "release",
                "produces-download",
                "consumes-upload",
            },
            "transfer metadata",
        )
    return dict(value)


def validate_error_envelope(value: Any) -> dict[str, Any]:
    value = _object(value, {"error"})
    return {"error": validate_error(value["error"])}


def validate_lifecycle_input(value: Any) -> dict[str, Any]:
    value = _object(value, {"transfer_id"})
    _transfer_id(value["transfer_id"])
    return dict(value)


def validate_file_services(value: Any) -> dict[str, Any]:
    value = _object(value, {"services", "unavailable"})
    if not isinstance(value["services"], list) or not isinstance(
        value["unavailable"], list
    ):
        raise ValidationError("Invalid file-services arrays")
    aliases = []
    for item in value["services"]:
        item = _object(
            item, {"server", "service_id", "origin", "access", "capabilities"}
        )
        aliases.append(_string(item["server"], "server"))
        _string(item["service_id"], "service_id")
        validate_origin(item["origin"])
        _enum(item["access"], {"read", "read_write"}, "access")
        validate_capability(item["capabilities"])
        if item["capabilities"]["role"] != "resource":
            raise ValidationError("Gateway capability is not a resource service")
        if item["access"] == "read" and item["capabilities"]["upload"]:
            raise ValidationError("Read-only registration cannot advertise uploads")
    unavailable = [
        _string(alias, "unavailable alias") for alias in value["unavailable"]
    ]
    if (
        aliases != sorted(set(aliases))
        or unavailable != sorted(set(unavailable))
        or set(aliases) & set(unavailable)
    ):
        raise ValidationError(
            "File-service aliases must be unique, sorted and disjoint"
        )
    return dict(value)
