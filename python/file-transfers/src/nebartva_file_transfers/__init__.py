"""Strict primitives for the private pw.oripoto/file-transfers extension.

This module does not authenticate callers, authorize operations, or move bytes.
Resource adapters must obtain identity and current grants from Nebartva before
accepting a transfer request. No caller-supplied descriptor proves authority.
"""

from .contract import (
    CHUNK_SIZE_BYTES,
    EMPTY_SHA256,
    EXTENSION_ID,
    Descriptor,
    TransferRoute,
    ValidationError,
    decode_sha256,
    encode_sha256,
    hash_bytes,
    hash_stream,
    load_json,
    parse_route,
    validate_capability,
    validate_error,
    validate_error_envelope,
    validate_file_services,
    validate_lifecycle_input,
    validate_operation_metadata,
    validate_origin,
    validate_prepare_upload,
    validate_signing_input,
    validate_signing_output,
)

__all__ = [
    "CHUNK_SIZE_BYTES",
    "EMPTY_SHA256",
    "EXTENSION_ID",
    "Descriptor",
    "TransferRoute",
    "ValidationError",
    "decode_sha256",
    "encode_sha256",
    "hash_bytes",
    "hash_stream",
    "load_json",
    "parse_route",
    "validate_capability",
    "validate_error",
    "validate_error_envelope",
    "validate_file_services",
    "validate_lifecycle_input",
    "validate_operation_metadata",
    "validate_origin",
    "validate_prepare_upload",
    "validate_signing_input",
    "validate_signing_output",
]
