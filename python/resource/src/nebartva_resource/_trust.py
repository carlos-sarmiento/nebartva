"""The pinned root set the authority transport trusts."""

from __future__ import annotations

import re
import ssl
from importlib.resources import files

#: The date of the Mozilla CA bundle snapshot (curl's ``cacert-<date>.pem``).
TRUST_ROOTS_VERSION = "2026-11-05"

#: The pinned Mozilla CA bundle, byte for byte as published. The authority
#: transport trusts these roots and nothing from the platform's store;
#: ``ca_file`` adds to them.
TRUST_ROOTS_PEM: str = files(__package__).joinpath("mozilla_roots.pem").read_bytes().decode("utf-8")

# The bundle's labels are UTF-8; OpenSSL is given only the ASCII PEM blocks.
_PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
_BLOCKS = "\n".join(_PEM_BLOCK.findall(TRUST_ROOTS_PEM))


def trust_context(ca_pem: str | None = None) -> ssl.SSLContext:
    """A verifying TLS client context that trusts exactly the pinned roots,
    plus ``ca_pem`` (the ``ca_file`` bundle) when given."""
    context = ssl.create_default_context(cadata=_BLOCKS)
    if ca_pem is not None:
        context.load_verify_locations(cadata=ca_pem)
    return context
