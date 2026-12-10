"""The ``nebartva`` configuration block and durations."""

from __future__ import annotations

import base64
import binascii
import os
import re
import ssl
import stat
from collections.abc import Mapping
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    PrivateAttr,
    SecretStr,
    ValidationError,
    field_serializer,
    field_validator,
    model_validator,
)

from ._errors import ConfigError, DurationError
from ._types import SERVICE_ID

# Durations: one non-negative integer without leading zeros and one unit; d is 24 hours.
DURATION = re.compile(r"(0|[1-9][0-9]*)(ms|s|m|h|d)", re.ASCII)
_UNIT_MILLISECONDS = {"ms": 1, "s": 1_000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
DEFAULT_TIMEOUT = timedelta(seconds=5)
MAXIMUM_TIMEOUT = timedelta(seconds=30)
TOKEN_MINIMUM, TOKEN_MAXIMUM = 32, 4096
TOKEN_NAMES = ("service_token", "validation_token")
CA_FILE_MAXIMUM = 1024 * 1024
_PEM_CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----\r?\n(.*?)-----END CERTIFICATE-----", re.ASCII | re.DOTALL
)


def parse_duration(value: object) -> timedelta:
    """Return the duration of a duration string such as ``5s`` or ``250ms``.

    Bare numbers, fractions, signs, compound values such as ``1h30m``,
    whitespace, and uppercase or unknown units raise ``DurationError``.
    """
    match = DURATION.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise DurationError(
            "a duration is one non-negative integer and one unit (ms, s, m, h, d), for example 5s"
        )
    try:
        return timedelta(milliseconds=int(match[1]) * _UNIT_MILLISECONDS[match[2]])
    except OverflowError:
        raise DurationError("duration out of range") from None


def format_duration(value: timedelta) -> str:
    """The duration string for a whole number of milliseconds."""
    return f"{value // timedelta(milliseconds=1)}ms"


def _token(value: object) -> str:
    if isinstance(value, SecretStr):
        value = value.get_secret_value()
    if (
        not isinstance(value, str)
        or not TOKEN_MINIMUM <= len(value) <= TOKEN_MAXIMUM
        or any(not "\x21" <= character <= "\x7e" for character in value)
    ):
        raise ValueError(f"a token is {TOKEN_MINIMUM} to {TOKEN_MAXIMUM} visible ASCII characters")
    return value


def read_token_file(path: object) -> str:
    """Read a token file: an absolute path to a regular, non-empty file.

    One trailing LF or CRLF is removed and nothing else is trimmed. There is
    no owner or mode policy, because containers run as arbitrary UIDs.
    """
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError("a token file is an absolute path")
    try:
        with open(path, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
                raise ValueError("a token file must be a regular, non-empty file")
            data = stream.read(TOKEN_MAXIMUM + 3)
    except OSError:
        raise ValueError(f"token file {path} cannot be read") from None
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n"):
        data = data[:-1]
    try:
        return _token(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError(
            f"token file {path} must hold {TOKEN_MINIMUM} to {TOKEN_MAXIMUM} visible ASCII "
            "characters and at most one trailing newline"
        ) from None


def read_ca_file(path: object) -> str:
    """Read ``ca_file``: an absolute path to a regular, non-empty PEM file of
    at most 1 MiB holding at least one ``CERTIFICATE`` block, each of which
    must decode and load as a root certificate. Returns the PEM text."""
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError("ca_file is an absolute path")
    try:
        with open(path, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
                raise ValueError("ca_file must be a regular, non-empty file")
            data = stream.read(CA_FILE_MAXIMUM + 1)
    except OSError:
        raise ValueError(f"ca_file {path} cannot be read") from None
    invalid = ValueError(f"ca_file {path} must hold PEM CERTIFICATE blocks")
    if len(data) > CA_FILE_MAXIMUM:
        raise ValueError("ca_file is at most 1 MiB")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise invalid from None
    blocks = _PEM_CERTIFICATE.findall(text)
    if not blocks:
        raise invalid
    try:
        for block in blocks:
            if not base64.b64decode("".join(block.split()), validate=True):
                raise invalid
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=text)
    except (binascii.Error, ssl.SSLError, ValueError):
        raise invalid from None
    return text


class _Rejected:
    """A token problem found before field validation; never holds the token."""

    def __init__(self, message: str) -> None:
        self.message = message

    def __repr__(self) -> str:
        return "<rejected token>"


class ResourceConfig(BaseModel):
    """The ``nebartva`` block. Embed it in a service's own model.

    Each token comes from exactly one of the inline key and the ``_file`` key
    (read once, at load). ``timeout`` is a duration string above ``0s`` and at
    most ``30s``. Secrets never appear in ``str``, ``repr``, or serialized
    forms, and validation errors never echo input values.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    authority_url: str
    service_id: str
    service_token: SecretStr
    validation_token: SecretStr
    timeout: timedelta = DEFAULT_TIMEOUT
    # Extra root certificates (PEM), added to the default roots, for an
    # authority behind a private CA such as a TLS fake in a consumer's CI.
    ca_file: str | None = None
    _ca_pem: str | None = PrivateAttr(default=None)

    @model_validator(mode="before")
    @classmethod
    def _token_files(cls, data: Any) -> Any:
        # Never raise here: a model-level error would echo the whole mapping,
        # tokens included. Wrap every token first, so field errors show only
        # the redacted SecretStr, and defer problems to the field validator.
        if not isinstance(data, Mapping):
            return data
        resolved = dict(data)
        for name in TOKEN_NAMES:
            key = name + "_file"
            if isinstance(resolved.get(name), str):
                resolved[name] = SecretStr(resolved[name])
            if key not in resolved:
                continue
            path = resolved.pop(key)
            if name in resolved:
                resolved[name] = _Rejected(f"set only one of {name} and {key}")
                continue
            try:
                resolved[name] = SecretStr(read_token_file(path))
            except ValueError as error:
                resolved[name] = _Rejected(str(error))
        return resolved

    @field_validator("authority_url", mode="before")
    @classmethod
    def _authority_url(cls, value: object) -> str:
        if not isinstance(value, str) or "?" in value or "#" in value:
            raise ValueError(
                "authority_url is an HTTPS URL without credentials, query, or fragment"
            )
        try:
            url = urlsplit(value)
            url.port  # noqa: B018 - raises ValueError for an invalid port
        except ValueError:
            raise ValueError("authority_url is not a valid URL") from None
        if url.scheme != "https" or not url.hostname or url.username is not None or url.password:
            raise ValueError(
                "authority_url is an HTTPS URL without credentials, query, or fragment"
            )
        return value

    @field_validator("service_id", mode="before")
    @classmethod
    def _service_id(cls, value: object) -> str:
        if not isinstance(value, str) or SERVICE_ID.fullmatch(value) is None:
            raise ValueError("service_id must match [a-z0-9][a-z0-9_-]{0,63}")
        return value

    @field_validator("service_token", "validation_token", mode="before")
    @classmethod
    def _tokens(cls, value: object) -> SecretStr:
        if isinstance(value, _Rejected):
            raise ValueError(value.message)
        return SecretStr(_token(value))

    @field_validator("timeout", mode="before")
    @classmethod
    def _timeout(cls, value: object) -> timedelta:
        duration = value if isinstance(value, timedelta) else parse_duration(value)
        if not timedelta(0) < duration <= MAXIMUM_TIMEOUT:
            raise ValueError("timeout must be above 0s and at most 30s")
        return duration

    @field_validator("ca_file", mode="before")
    @classmethod
    def _ca_file(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str) or not os.path.isabs(value):
            raise ValueError("ca_file is an absolute path")
        return value

    @model_validator(mode="after")
    def _load_ca(self) -> ResourceConfig:
        if self.ca_file is not None:
            self._ca_pem = read_ca_file(self.ca_file)
        return self

    @property
    def ca_pem(self) -> str | None:
        """The ``ca_file`` PEM text, read once at load, or ``None``."""
        return self._ca_pem

    @field_serializer("timeout")
    def _serialize_timeout(self, value: timedelta) -> str:
        return format_duration(value)

    @property
    def timeout_seconds(self) -> float:
        return self.timeout.total_seconds()

    def endpoint(self, path: str) -> str:
        """The authority URL for ``path``, after one trailing ``/`` is removed."""
        return self.authority_url.removesuffix("/") + path


# The name the vendored helper used; kept so consumers can migrate in place.
NebartvaConfig = ResourceConfig


def load_config(mapping: Mapping[str, Any]) -> ResourceConfig:
    """Load the decoded ``nebartva`` mapping, raising ``ConfigError``.

    The error names the failing keys and rules, never their values.
    """
    if not isinstance(mapping, Mapping):
        raise ConfigError("the nebartva block must be a mapping")
    try:
        return ResourceConfig.model_validate(dict(mapping))
    except ValidationError as error:
        problems = "; ".join(
            ".".join(str(part) for part in item["loc"]) + ": " + item["msg"]
            if item["loc"]
            else item["msg"]
            for item in error.errors(include_input=False, include_url=False)
        )
        raise ConfigError(problems) from None
