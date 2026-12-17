"""Run the shared resource conformance vectors against nebartva_resource.

The vectors in conformance/resource/ are the language-neutral contract of
every Nebartva resource package. This runner drives the
package's real code paths: request facts into Authorizer.verify with an
in-process HTTPX transport standing in for the authority and a frozen clock,
the callback handlers with real body readers, and the config loader with real
token files in a temporary directory. It validates request construction and
answer handling only; it does not exercise a real authority.

Run from python/resource with the package importable:

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import inspect
import json
import os
import re
import ssl
import sys
import tempfile
import threading
import unittest
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

import httpx

import nebartva_resource as nr

VECTORS = Path(__file__).resolve().parents[3] / "conformance" / "resource"
SUITE = "nebartva.resource-conformance.v1"
KNOWN_FEATURES = frozenset(
    {
        "body_digest_override",
        "ca_file",
        "capability_override",
        "coverage_detail",
        "decision_policy",
        "default_capability",
        "discovery_options",
        "explicit_attestation",
        "other_credentials",
        "renderers",
        "trust_roots",
        "authority_transport",
        "grant_table_policy",
        "principal_on_denial",
        "request_channel",
        "revocation",
        "session_id",
        "strict_json",
        "token_charset",
        "token_files",
        "validation_response_builder",
        "grant_status",
    }
)
# The package implements every optional feature.
SUPPORTED = KNOWN_FEATURES
DEFAULT_CONFIG = {
    "authority_url": "https://nebartva.example",
    "service_id": "example",
    "service_token": "synthetic-service-token-000000000000000",
    "validation_token": "synthetic-validation-token-0000000000000",
    "timeout": "5s",
}
TALLY: Counter[str] = Counter()


def load(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / name).read_text())
    assert document["suite"] == SUITE, name
    return document


def body_bytes(value: dict[str, str] | None) -> bytes:
    if not value:
        return b""
    if "utf8" in value:
        return value["utf8"].encode("utf-8")
    encoded = value["base64url"]
    return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))


def padded(text: str, pad_to: int | None) -> bytes:
    data = text.encode("utf-8")
    if pad_to is not None:
        assert len(data) <= pad_to
        data += b" " * (pad_to - len(data))
    return data


def response_bytes(response: dict[str, Any]) -> bytes:
    text = response["body_text"] if "body_text" in response else json.dumps(response["body"])
    return padded(text, response.get("pad_to_bytes"))


def facts_for(request: dict[str, Any]) -> nr.RequestFacts:
    target = request.get("target", request.get("path", "/"))
    return nr.RequestFacts(
        method=request.get("method", "POST"),
        target=target,
        path=request.get("path", target.partition("?")[0]),
        headers=tuple((name, value) for name, value in request.get("headers", [])),
        body=body_bytes(request.get("body")),
        body_sha256=request.get("body_sha256"),
        mount_prefix=request.get("mount_prefix"),
    )


def config_for(overrides: dict[str, Any] | None = None) -> nr.ResourceConfig:
    return nr.load_config({**DEFAULT_CONFIG, **(overrides or {})})


def capability_for(value: dict[str, Any] | None) -> nr.Capability | None:
    if value is None:
        return None
    return nr.Capability(
        value["type"],
        value["payload"],
        allow_target_subset=value.get("allow_target_subset", False),
        allow_field_subset=value.get("allow_field_subset", False),
    )


def policy_for(value: dict[str, Any] | None) -> nr.DecisionPolicy | None:
    return None if value is None else nr.DecisionPolicy(**value)


def discovery_options_for(value: dict[str, Any] | None) -> nr.DiscoveryOptions | None:
    if value is None:
        return None
    return nr.DiscoveryOptions.build(
        paths=value.get("paths"),
        extra_methods=value.get("extra_methods", ()),
        get_is_discovery=value.get("get_is_discovery", False),
    )


def error_of(error: nr.ResourceError, expect: dict[str, Any] | None = None) -> dict[str, Any]:
    """The error as a vector compares it: status, category, the denial
    principal, and, when the vector names them, the reason and the body."""
    value: dict[str, Any] = {"status": error.status, "category": error.category}
    if error.principal is not None:
        value["principal"] = error.principal.as_dict()
    if expect is not None and "reason" in expect:
        value["reason"] = error.reason
    if expect is not None and "body" in expect:
        value["body"] = error.body()
    return value


def pem_ders(pem: str) -> list[bytes]:
    """The DER bytes of every CERTIFICATE block in a PEM bundle."""
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    return [ssl.PEM_cert_to_DER_cert(block) for block in blocks]


@contextmanager
def tls_authority(defaults: dict[str, Any], directory: Path) -> Iterator[str]:
    """A local HTTPS fake authority whose certificate is issued by the
    vector's synthetic CA; yields its origin."""
    (directory / "server.pem").write_text(defaults["server_certificate"])
    (directory / "server.key").write_text(defaults["server_key"])
    body = json.dumps(defaults["authority_response"]["body"]).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(defaults["authority_response"]["status"])
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "server.pem", directory / "server.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


class Outcome:
    """What one verify call produced."""

    def __init__(self) -> None:
        self.result: nr.Verified | None = None
        self.error: nr.ResourceError | None = None
        self.usage = False
        self.sent: list[httpx.Request] = []

    def error_dict(self, expect: dict[str, Any] | None = None) -> dict[str, Any] | None:
        return None if self.error is None else error_of(self.error, expect)


def run_verify(
    config: nr.ResourceConfig,
    facts: nr.RequestFacts,
    authority: dict[str, Any] | None,
    now: int,
    options: dict[str, Any] | None = None,
    authorizer_options: dict[str, Any] | None = None,
    call: str = "verify",
) -> Outcome:
    """Run Authorizer.verify against a fake authority. A usage error (an
    invalid capability or policy, raised before any request) sets ``usage``."""
    outcome = Outcome()
    options = options or {}

    def handler(outgoing: httpx.Request) -> httpx.Response:
        outcome.sent.append(outgoing)
        if authority is None:
            raise AssertionError("the authority must not be called")
        headers = {"content-type": "application/json"}
        if 300 <= authority["status"] < 400:
            headers["location"] = "https://elsewhere.example/"
        return httpx.Response(
            authority["status"], headers=headers, content=response_bytes(authority)
        )

    try:
        default = (authorizer_options or {}).get("default_capability")
        authorizer = nr.Authorizer(
            config,
            transport=httpx.MockTransport(handler),
            clock=lambda: now,
            default_capability=capability_for(default),
        )
        result: nr.Verified
        if call == "authenticate":
            result = asyncio.run(
                authorizer.authenticate(
                    facts,
                    include_session_id=options.get("include_session_id", False),
                    attestation=options.get("attestation"),
                    reject_other_credentials=options.get("reject_other_credentials", False),
                )
            )
        elif call == "authorize":
            result = asyncio.run(
                authorizer.authorize(
                    facts,
                    capability=capability_for(options.get("capability")),
                    policy=policy_for(options.get("policy")),
                    include_request_channel=options.get("include_request_channel", False),
                    response_detail=options.get("response_detail"),
                    include_session_id=options.get("include_session_id", False),
                    include_principal_on_denial=options.get("include_principal_on_denial", False),
                    attestation=options.get("attestation"),
                    reject_other_credentials=options.get("reject_other_credentials", False),
                )
            )
        else:
            result = asyncio.run(
                authorizer.verify(
                    facts,
                    capability=capability_for(options.get("capability")),
                    policy=policy_for(options.get("policy")),
                    discovery_options=discovery_options_for(options.get("discovery_options")),
                    include_request_channel=options.get("include_request_channel", False),
                    response_detail=options.get("response_detail"),
                    include_session_id=options.get("include_session_id", False),
                    include_principal_on_denial=options.get("include_principal_on_denial", False),
                    attestation=options.get("attestation"),
                    reject_other_credentials=options.get("reject_other_credentials", False),
                )
            )
    except nr.ResourceError as error:
        outcome.error = error
    except ValueError:
        outcome.usage = True
    else:
        outcome.result = result
    return outcome


def verify(
    config: nr.ResourceConfig,
    facts: nr.RequestFacts,
    authority: dict[str, Any] | None,
    now: int,
    options: dict[str, Any] | None = None,
) -> tuple[nr.Verified | None, dict[str, Any] | None, list[httpx.Request]]:
    """Run Authorizer.verify against a fake authority; return (result, error, sent)."""
    outcome = run_verify(config, facts, authority, now, options)
    assert not outcome.usage, "unexpected usage error"
    return outcome.result, outcome.error_dict(), outcome.sent


def valid_answer(facts: nr.RequestFacts) -> dict[str, Any]:
    """A valid answer for whichever endpoint the request is classified to."""
    principal = {
        "agent_id": "agent-a",
        "runtime_id": "agent-runtime",
        "session_fingerprint": "synthetic-session-fingerprint",
    }
    if nr.is_discovery(facts.method, facts.routing_path, facts.body):
        return {
            "version": nr.AUTHENTICATION_VERSION,
            "authenticated": True,
            "agent_id": "agent-a",
            "expires_at": 1788100030,
            "retry": False,
            "principal": principal,
        }
    return {
        "version": nr.AUTHORIZATION_VERSION,
        "allowed": True,
        "grant_id": "synthetic-grant",
        "scope": "agent",
        "expires_at": None,
        "retry": False,
        "principal": principal,
    }


def body_reader(data: bytes) -> nr.BodyReader:
    async def read(limit: int) -> bytes:
        if len(data) > limit:
            raise nr.BodyTooLarge
        return data

    return read


def failing_policy(request: nr.ValidationRequest) -> nr.ValidationResult:
    raise RuntimeError("synthetic live-state failure")


def never_read() -> nr.BodyReader:
    async def read(limit: int) -> bytes:
        raise AssertionError("the body must not be read before the credential check")

    return read


class ResourceConformance(unittest.TestCase):
    maxDiff = None

    def cases(self, name: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """The supported cases of one vector file, each with the file's defaults."""
        document = load(name)
        selected = []
        for case in document["cases"]:
            requires = set(case.get("requires", []))
            unknown = requires - KNOWN_FEATURES
            self.assertFalse(unknown, f"{name}:{case['name']} unknown features {unknown}")
            if not requires <= SUPPORTED:
                TALLY["skipped"] += 1
                continue
            TALLY["run"] += 1
            selected.append((document.get("defaults", {}), case))
        return selected

    def assert_verified(self, expect: dict[str, Any], result: nr.Verified | None) -> None:
        assert result is not None
        if "allow" in expect:
            outcome = expect["allow"]
            assert isinstance(result, nr.Authorization)
            fields: dict[str, Any] = {
                "agent_id": result.agent_id,
                "principal": result.principal.as_dict(),
                "grant_id": result.grant_id,
                "scope": result.scope,
                "expires_at": result.expires_at,
            }
            if result.request_channel is not None:
                fields["request_channel"] = result.request_channel
            if result.coverage is not None:
                fields["coverage"] = {
                    "covered_by": result.coverage.covered_by,
                    "standing": result.coverage.standing,
                    "overridden": result.coverage.overridden,
                }
            self.assertEqual(fields, outcome)
        else:
            outcome = expect["authenticated"]
            assert isinstance(result, nr.Authentication)
            self.assertEqual(
                {"agent_id": result.agent_id, "principal": result.principal.as_dict()}, outcome
            )

    def test_observed_request(self) -> None:
        for _, case in self.cases("observed-request.json"):
            with self.subTest(case=case["name"]):
                expect, facts = case["expect"], facts_for(case["input"])
                authority = (
                    None if "error" in expect else {"status": 200, "body": valid_answer(facts)}
                )
                _, error, sent = verify(
                    config_for(), facts, authority, 1788100000, case.get("options")
                )
                if "error" in expect:
                    self.assertEqual(error, expect["error"])
                    self.assertEqual(sent, [])
                    continue
                self.assertIsNone(error)
                self.assertEqual(len(sent), 1)
                body = json.loads(sent[0].content)
                self.assertEqual(body["request_attestation"], expect["attestation"])
                self.assertEqual(body["observed_request"], expect["observed"])
                options = case.get("options", {})
                attestation, observed = nr.observe(
                    facts,
                    attestation=options.get("attestation"),
                    reject_other_credentials=options.get("reject_other_credentials", False),
                )
                self.assertEqual(attestation, expect["attestation"])
                self.assertEqual(observed.wire(), expect["observed"])

    def test_discovery(self) -> None:
        for _, case in self.cases("discovery.json"):
            with self.subTest(case=case["name"]):
                inp = case["input"]
                options = discovery_options_for(inp.get("options"))
                self.assertEqual(
                    nr.is_discovery(
                        inp["method"],
                        nr.routing_path(inp["path"], inp.get("mount_prefix")),
                        body_bytes(inp["body"]),
                        options,
                    ),
                    case["expect"]["discovery"],
                )

    def test_authority_request(self) -> None:
        for defaults, case in self.cases("authority-request.json"):
            with self.subTest(case=case["name"]):
                inp = case["input"]
                config = config_for({**defaults["config"], **inp.get("config", {})})
                outcome = run_verify(
                    config,
                    facts_for(inp["request"]),
                    inp["authority_response"],
                    defaults["now"],
                    inp.get("options"),
                    inp.get("authorizer"),
                )
                if case["expect"].get("usage_error"):
                    self.assertTrue(outcome.usage)
                    self.assertEqual(outcome.sent, [])
                    continue
                result, error, sent = outcome.result, outcome.error_dict(), outcome.sent
                self.assertIsNone(error)
                assert result is not None
                self.assertEqual(result.agent_id, case["expect"]["result"]["agent_id"])
                expected = case["expect"]["authority_request"]
                self.assertEqual(len(sent), 1)
                outgoing = sent[0]
                self.assertEqual(outgoing.method, expected["method"])
                self.assertEqual(str(outgoing.url), expected["url"])
                for name, value in expected["headers"].items():
                    self.assertEqual(outgoing.headers.get(name), value, name)
                self.assertEqual(json.loads(outgoing.content), expected["body"])

    def decisions(self, name: str, endpoint: str) -> None:
        for defaults, case in self.cases(name):
            with self.subTest(case=case["name"]):
                inp = case["input"]
                outcome = run_verify(
                    config_for(),
                    facts_for(inp.get("request", defaults["request"])),
                    inp["authority_response"],
                    defaults["now"],
                    inp.get("options"),
                    call=inp.get("call", "verify"),
                )
                if case["expect"].get("usage_error"):
                    self.assertTrue(outcome.usage)
                    self.assertEqual(outcome.sent, [])
                    continue
                result, sent = outcome.result, outcome.sent
                self.assertEqual(len(sent), 1)
                self.assertTrue(str(sent[0].url).endswith(endpoint))
                if "error" in case["expect"]:
                    self.assertIsNone(result)
                    self.assertEqual(
                        outcome.error_dict(case["expect"]["error"]), case["expect"]["error"]
                    )
                else:
                    self.assertIsNone(outcome.error)
                    self.assert_verified(case["expect"], result)

    def test_authorization_decision(self) -> None:
        self.decisions("authorization-decision.json", "/v1/request-authorize")

    def test_authentication_decision(self) -> None:
        self.decisions("authentication-decision.json", "/v1/request-authenticate")

    def test_principal(self) -> None:
        for _, case in self.cases("principal.json"):
            with self.subTest(case=case["name"]):
                expect = case["expect"]
                try:
                    principal = nr.parse_principal(
                        case["input"].get("principal"),
                        include_session_id=case["input"].get("include_session_id", False),
                    )
                except nr.PrincipalError:
                    self.assertEqual(expect, {"error": {"category": "principal_invalid"}})
                else:
                    self.assertEqual(principal.as_dict(), expect["principal"])

    def test_callback_auth(self) -> None:
        for defaults, case in self.cases("callback-auth.json"):
            with self.subTest(case=case["name"]):
                config = config_for(defaults["config"])
                try:
                    nr.check_callback(config, [tuple(pair) for pair in case["input"]["headers"]])
                except nr.ResourceError as error:
                    self.assertEqual(error_of(error), case["expect"]["error"])
                else:
                    self.assertEqual(case["expect"], {"authorized": True})

    def test_validate(self) -> None:
        for defaults, case in self.cases("validate.json"):
            with self.subTest(case=case["name"]):
                config = config_for(defaults["config"])
                inp = case["input"]
                policy = nr.standing_access_policy(config.service_id, defaults["summary"])
                if inp.get("policy") == "fail":
                    policy = failing_policy
                text = inp["body_text"] if "body_text" in inp else json.dumps(inp["body"])
                headers = [(name, value) for name, value in inp["headers"]]
                reader = body_reader(padded(text, inp.get("pad_to_bytes")))
                if not any(name.lower() == "authorization" for name, _ in headers):
                    reader = never_read()
                response = asyncio.run(
                    nr.handle_validation(config, policy, inp.get("method", "POST"), headers, reader)
                )
                self.assertIn(("content-type", "application/json"), response.headers)
                self.assertIn(("cache-control", "no-store"), response.headers)
                body = json.loads(response.body)
                if "error" in case["expect"]:
                    self.assertEqual(
                        {"status": response.status, "category": body["error"]},
                        case["expect"]["error"],
                    )
                else:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(body, case["expect"]["response"])

    def test_validation_response(self) -> None:
        for _, case in self.cases("validation-response.json"):
            with self.subTest(case=case["name"]):
                inp = case["input"]
                requested = nr.decode_validation_request(
                    {
                        "agent_id": "agent-a",
                        "session_fingerprint": "f",
                        "type": "example.restart",
                        "payload": {},
                        "requested": inp["requested"],
                    }
                )
                assert requested is not None
                result: nr.ValidationResult
                if "reject" in inp["result"]:
                    reject = inp["result"]["reject"]
                    result = nr.Reject(reject.get("code"), reject.get("max_ttl_seconds"))
                else:
                    accept = inp["result"]["accept"]
                    result = nr.Accept(
                        canonical_type=accept["canonical_type"],
                        canonical_payload=accept["canonical_payload"],
                        display=nr.Display(**accept["display"]),
                        approval_options=tuple(
                            nr.ApprovalOption(**option)
                            for option in accept.get("approval_options", [])
                        ),
                        additional_data=accept.get("additional_data"),
                    )
                try:
                    answer = nr.build_validation_answer(requested.requested, result)
                except nr.ValidationResponseError as error:
                    self.assertEqual(error.status, 500)
                    self.assertEqual(case["expect"], {"error": {"category": error.category}})
                else:
                    self.assertEqual(answer, case["expect"]["response"])

    def test_grant_table(self) -> None:
        def canonicalizer(marker: Any) -> Any:
            if marker == "none":
                return lambda payload: None
            if marker == "agent":
                return lambda payload, request: {"agent": request.agent_id}
            if marker == "fail":

                def fail(payload: Any) -> Any:
                    raise RuntimeError("synthetic live-state failure")

                return fail
            return lambda payload: nr.Reject(marker["reject"], marker.get("max_ttl_seconds"))

        def entry(row: dict[str, Any]) -> nr.GrantPolicy:
            arguments: dict[str, Any] = {
                "payload": canonicalizer(row["canonicalize"])
                if "canonicalize" in row
                else row["payload"],
                "title": row["title"],
                "summary": row["summary"],
                "approval_options": tuple(
                    nr.ApprovalOption(**option) for option in row.get("approval_options", [])
                ),
            }
            if "scopes" in row:
                arguments["scopes"] = frozenset(row["scopes"])
            for name in (
                "standing",
                "max_ttl_seconds",
                "min_ttl_seconds",
                "canonical_type",
                "additional_data",
            ):
                if name in row:
                    arguments[name] = row[name]
            return nr.GrantPolicy(**arguments)

        for defaults, case in self.cases("grant-table.json"):
            with self.subTest(case=case["name"]):
                inp, expect = case["input"], case["expect"]
                try:
                    if "standing_access" in inp:
                        spec = inp["standing_access"]
                        policy = nr.standing_access_policy(
                            spec["service_id"], spec["summary"], spec.get("title")
                        )
                    else:
                        policy = nr.grant_table_policy(
                            {
                                name: entry(row)
                                for name, row in inp.get("table", defaults["table"]).items()
                            }
                        )
                except ValueError:
                    self.assertEqual(expect, {"construction_error": True})
                    continue
                self.assertNotIn("construction_error", expect)
                request = nr.decode_validation_request(
                    {"agent_id": "agent-a", "session_fingerprint": "f", **inp["request"]}
                )
                assert request is not None

                async def decide(
                    request: nr.ValidationRequest = request, policy: Any = policy
                ) -> Any:
                    value = policy(request)
                    return await value if inspect.isawaitable(value) else value

                try:
                    result = asyncio.run(decide())
                except RuntimeError:
                    self.assertEqual(expect, {"policy_failure": True})
                    continue
                answer = nr.build_validation_answer(request.requested, result)
                self.assertEqual(answer, expect["response"])

    def test_render(self) -> None:
        from nebartva_resource.asgi import json_renderer, jsonrpc_renderer

        for defaults, case in self.cases("render.json"):
            with self.subTest(case=case["name"]):
                inp, expect = case["input"], case["expect"]
                facts = facts_for(inp.get("request", defaults["request"]))
                outcome = run_verify(
                    config_for(),
                    facts,
                    inp.get("authority_response"),
                    defaults["now"],
                    inp.get("options"),
                )
                assert outcome.error is not None
                spec = inp["renderer"]
                renderer = (
                    json_renderer
                    if spec["kind"] == "json"
                    else jsonrpc_renderer(
                        code=spec.get("code", -32001), http_status=spec.get("http_status")
                    )
                )
                response = renderer(outcome.error, facts, nr.parse_jsonrpc(facts.body))
                self.assertEqual(response.status, expect["status"])
                headers = {name.lower(): value for name, value in response.headers}
                for name, value in expect["headers"].items():
                    self.assertEqual(headers.get(name), value, name)
                self.assertEqual(json.loads(response.body), expect["body"])

    def test_revocation(self) -> None:
        for defaults, case in self.cases("revocation.json"):
            with self.subTest(case=case["name"]):
                config = config_for(defaults["config"])
                inp = case["input"]
                text = inp["body_text"] if "body_text" in inp else json.dumps(inp["body"])
                notices: list[nr.RevocationNotice] = []

                def hook(
                    notice: nr.RevocationNotice,
                    fail: bool = inp.get("hook") == "fail",
                    notices: list[nr.RevocationNotice] = notices,
                ) -> None:
                    if fail:
                        raise RuntimeError("synthetic hook failure")
                    notices.append(notice)

                response = asyncio.run(
                    nr.handle_revocation(
                        config,
                        hook,
                        inp.get("method", "POST"),
                        [tuple(pair) for pair in inp["headers"]],
                        body_reader(padded(text, inp.get("pad_to_bytes"))),
                    )
                )
                self.assertIn(("cache-control", "no-store"), response.headers)
                expect = case["expect"]
                if "error" in expect:
                    self.assertEqual(
                        {"status": response.status, "category": json.loads(response.body)["error"]},
                        expect["error"],
                    )
                    self.assertEqual(notices, [])
                    continue
                self.assertEqual(response.status, expect["status"])
                self.assertEqual(response.body, b"")
                [notice] = notices
                self.assertEqual(
                    {
                        "grant_id": notice.grant_id,
                        "revoked_at": None
                        if notice.revoked_at is None
                        else {"unix": notice.revoked_at},
                        "reason": notice.reason,
                    },
                    expect["notice"],
                )

    def test_grant_status(self) -> None:
        for defaults, case in self.cases("grant-status.json"):
            with self.subTest(case=case["name"]):
                inp, expect = case["input"], case["expect"]
                authority = inp["authority_response"]
                sent: list[httpx.Request] = []

                def handler(
                    outgoing: httpx.Request,
                    authority: Any = authority,
                    sent: list[httpx.Request] = sent,
                ) -> httpx.Response:
                    sent.append(outgoing)
                    headers = {"content-type": "application/json"}
                    if 300 <= authority["status"] < 400:
                        headers["location"] = "https://elsewhere.example/"
                    return httpx.Response(
                        authority["status"], headers=headers, content=response_bytes(authority)
                    )

                authorizer = nr.Authorizer(
                    config_for(defaults["config"]),
                    transport=httpx.MockTransport(handler),
                    clock=functools.partial(float, defaults["now"]),
                )
                try:
                    status = asyncio.run(authorizer.grant_status(inp["grant_id"]))
                except nr.ResourceError as error:
                    self.assertEqual(error_of(error), expect["error"])
                    continue
                self.assertEqual(
                    {
                        "grant_id": status.grant_id,
                        "active": status.active,
                        "expires_at": status.expires_at,
                        "revoked_at": status.revoked_at,
                    },
                    expect["status"],
                )
                [outgoing] = sent
                expected = expect["authority_request"]
                self.assertEqual(outgoing.method, expected["method"])
                self.assertEqual(str(outgoing.url), expected["url"])
                for name, value in expected["headers"].items():
                    self.assertEqual(outgoing.headers.get(name), value, name)

    def test_trust_store(self) -> None:
        for defaults, case in self.cases("trust-store.json"):
            with self.subTest(case=case["name"]):
                inp, expect = case["input"], case["expect"]
                if "roots" in expect:
                    roots = expect["roots"]
                    self.assertEqual(nr.TRUST_ROOTS_VERSION, roots["version"])
                    data = nr.TRUST_ROOTS_PEM.encode("utf-8")
                    self.assertEqual(hashlib.sha256(data).hexdigest(), roots["sha256"])
                    self.assertEqual(len(pem_ders(nr.TRUST_ROOTS_PEM)), roots["certificates"])
                    continue
                if "fingerprint_sha256" in inp:
                    fingerprints = {
                        hashlib.sha256(der).hexdigest() for der in pem_ders(nr.TRUST_ROOTS_PEM)
                    }
                    self.assertEqual(inp["fingerprint_sha256"] in fingerprints, expect["trusted"])
                    continue
                connect = inp["connect"]
                with tempfile.TemporaryDirectory() as name:
                    directory = Path(name)
                    (directory / "ca.pem").write_text(defaults["test_ca"])
                    environment = (
                        {"SSL_CERT_FILE": str(directory / "ca.pem")}
                        if connect.get("ssl_cert_file")
                        else {}
                    )
                    with tls_authority(defaults, directory) as origin:
                        block = dict(defaults["config"], authority_url=origin)
                        if connect["ca_file"]:
                            block["ca_file"] = str(directory / "ca.pem")
                        with mock.patch.dict(os.environ, environment):
                            authorizer = nr.Authorizer(nr.load_config(block))
                            try:
                                status = asyncio.run(authorizer.grant_status(defaults["grant_id"]))
                            except nr.ResourceError as error:
                                self.assertEqual(error_of(error), expect["error"])
                                continue
                self.assertNotIn("error", expect)
                self.assertEqual(
                    {
                        "grant_id": status.grant_id,
                        "active": status.active,
                        "expires_at": status.expires_at,
                        "revoked_at": status.revoked_at,
                    },
                    expect["status"],
                )

    def test_body_digest(self) -> None:
        for _, case in self.cases("body-digest.json"):
            with self.subTest(case=case["name"]):
                inp, expect = case["input"], case["expect"]
                chunks = [body_bytes(chunk) for chunk in inp["chunks"]]

                async def source(chunks: list[bytes] = chunks) -> AsyncIterator[bytes]:
                    for chunk in chunks:
                        yield chunk

                async def consume(expected: str = inp["body_sha256"]) -> bytes:
                    received = bytearray()
                    async for chunk in nr.verified_chunks(source(), expected):
                        received.extend(chunk)
                    return bytes(received)

                try:
                    received = asyncio.run(consume())
                except nr.ResourceError as error:
                    self.assertEqual(error_of(error), expect["error"])
                    whole = b"".join(chunks)
                    with self.assertRaises(nr.ResourceError):
                        nr.check_body_digest(whole, inp["body_sha256"])
                    continue
                self.assertEqual(received, body_bytes(expect["body"]))
                nr.check_body_digest(received, inp["body_sha256"])

    def test_config(self) -> None:
        for _, case in self.cases("config.json"):
            with self.subTest(case=case["name"]):
                expect = case["expect"]
                with tempfile.TemporaryDirectory() as directory:
                    block = dict(case["input"]["nebartva"])
                    for path, contents in case["input"].get("files", {}).items():
                        real = Path(directory) / path.lstrip("/") if path.startswith("/") else None
                        if real is not None:
                            real.parent.mkdir(parents=True, exist_ok=True)
                            real.write_text(contents)
                    for key in ("service_token_file", "validation_token_file", "ca_file"):
                        if isinstance(block.get(key), str) and block[key].startswith("/"):
                            block[key] = str(Path(directory) / block[key].lstrip("/"))
                    try:
                        config = nr.load_config(block)
                    except nr.ConfigError as error:
                        self.assertEqual(expect, {"error": {"category": error.category}})
                        for secret in ("synthetic-service-token", "synthetic-validation-token"):
                            self.assertNotIn(secret, str(error))
                        continue
                self.assertEqual(
                    {
                        "authority_url": config.authority_url,
                        "service_id": config.service_id,
                        "service_token": config.service_token.get_secret_value(),
                        "validation_token": config.validation_token.get_secret_value(),
                        "timeout_ms": config.timeout // nr.parse_duration("1ms"),
                        **(
                            {"ca_file": case["input"]["nebartva"]["ca_file"]}
                            if config.ca_file is not None
                            else {}
                        ),
                    },
                    expect["config"],
                )
                if config.ca_file is not None:
                    self.assertIn("BEGIN CERTIFICATE", config.ca_pem or "")
                    # The PEM is loaded into the authority TLS context.
                    nr.Authorizer(config)._client()

    def test_duration(self) -> None:
        for _, case in self.cases("duration.json"):
            with self.subTest(case=case["name"]):
                expect = case["expect"]
                try:
                    duration = nr.parse_duration(case["input"]["value"])
                except nr.DurationError:
                    self.assertEqual(expect, {"error": {"category": "duration_invalid"}})
                else:
                    self.assertEqual(duration // nr.parse_duration("1ms"), expect["milliseconds"])

    def test_every_vector_file_has_a_runner(self) -> None:
        kinds = {load(path.name)["kind"] for path in VECTORS.glob("*.json")}
        runners = {
            name.removeprefix("test_").replace("_", "-")
            for name in dir(self)
            if name.startswith("test_") and name != "test_every_vector_file_has_a_runner"
        }
        self.assertEqual(kinds - runners, set())


def tearDownModule() -> None:
    print(
        f"\nresource conformance: {TALLY['run']} vectors run, {TALLY['skipped']} skipped",
        file=sys.stderr,
    )
    if TALLY["skipped"]:
        raise AssertionError("the package implements every feature; nothing may be skipped")


if __name__ == "__main__":
    unittest.main()
