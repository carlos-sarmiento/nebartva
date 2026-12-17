"""Unit validation of behaviour the shared vectors do not cover.

An in-process HTTPX transport stands in for the authority; nothing here
exercises a real authority.
"""

from __future__ import annotations

import asyncio
import json
import os
import pickle
import tempfile
import unittest
from datetime import timedelta
from typing import Any

import anyio
import httpx
from pydantic import BaseModel, ValidationError

import nebartva_resource as nr

SERVICE_TOKEN = "synthetic-service-token-000000000000000"
VALIDATION_TOKEN = "synthetic-validation-token-0000000000000"
CONFIG = {
    "authority_url": "https://nebartva.example/",
    "service_id": "example",
    "service_token": SERVICE_TOKEN,
    "validation_token": VALIDATION_TOKEN,
}
PRINCIPAL = {"agent_id": "agent-a", "runtime_id": "agent-runtime", "session_fingerprint": "fp"}
ALLOW = {
    "version": nr.AUTHORIZATION_VERSION,
    "allowed": True,
    "grant_id": "g-1",
    "scope": "session",
    "expires_at": 1788103600,
    "retry": False,
    "principal": PRINCIPAL,
}
NOW = 1788100000


def facts(body: bytes = b"{}", **overrides: Any) -> nr.RequestFacts:
    values: dict[str, Any] = {
        "method": "POST",
        "target": "/v1/things",
        "path": "/v1/things",
        "headers": (("nebartva-request", "synthetic.attestation"),),
        "body": body,
    }
    values.update(overrides)
    return nr.RequestFacts(**values)


def authorizer(
    answer: Any = ALLOW, status: int = 200, sent: list[httpx.Request] | None = None
) -> nr.Authorizer:
    def handler(request: httpx.Request) -> httpx.Response:
        if sent is not None:
            sent.append(request)
        return httpx.Response(status, json=answer)

    return nr.Authorizer(
        nr.load_config(CONFIG), transport=httpx.MockTransport(handler), clock=lambda: NOW
    )


class ConfigTests(unittest.TestCase):
    def test_secrets_are_redacted(self) -> None:
        config = nr.load_config(CONFIG)
        for text in (
            str(config),
            repr(config),
            config.model_dump_json(),
            repr(config.model_dump()),
        ):
            self.assertNotIn(SERVICE_TOKEN, text)
            self.assertNotIn(VALIDATION_TOKEN, text)
        self.assertEqual(json.loads(config.model_dump_json())["timeout"], "5000ms")
        self.assertEqual(config.timeout, timedelta(seconds=5))
        self.assertNotIn(SERVICE_TOKEN, repr(nr.Authorizer(config)))

    def test_round_trip_and_alias(self) -> None:
        config = nr.load_config({**CONFIG, "timeout": "2500ms"})
        dumped = {
            **config.model_dump(),
            "service_token": SERVICE_TOKEN,
            "validation_token": VALIDATION_TOKEN,
        }
        self.assertEqual(nr.NebartvaConfig.model_validate(dumped), config)
        self.assertEqual(config.endpoint("/v1/x"), "https://nebartva.example/v1/x")

    def test_embedded_model_errors_hide_input(self) -> None:
        class ServiceConfig(BaseModel):
            nebartva: nr.ResourceConfig

        with self.assertRaises(ValidationError) as caught:
            ServiceConfig.model_validate({"nebartva": {**CONFIG, "service_token": "short"}})
        self.assertNotIn("short", str(caught.exception))
        loaded = ServiceConfig.model_validate({"nebartva": CONFIG})
        self.assertEqual(loaded.nebartva.service_id, "example")

    def test_config_error_never_echoes_tokens(self) -> None:
        bad = {**CONFIG, "validation_token": "x" * 31}
        with self.assertRaises(nr.ConfigError) as caught:
            nr.load_config(bad)
        self.assertNotIn("x" * 31, str(caught.exception))
        self.assertIn("validation_token", str(caught.exception))

    def test_token_file_must_be_regular(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(nr.ConfigError):
                nr.load_config({**CONFIG, "service_token": None, "service_token_file": directory})
            block = {k: v for k, v in CONFIG.items() if k != "service_token"}
            with self.assertRaises(nr.ConfigError):
                nr.load_config({**block, "service_token_file": directory})
            path = os.path.join(directory, "token")
            with open(path, "w") as stream:
                stream.write(SERVICE_TOKEN + "\n")
            os.chmod(path, 0o644)  # no mode policy: containers run as arbitrary UIDs
            self.assertEqual(
                nr.load_config(
                    {**block, "service_token_file": path}
                ).service_token.get_secret_value(),
                SERVICE_TOKEN,
            )

    def test_duration_overflow(self) -> None:
        with self.assertRaises(nr.DurationError):
            nr.parse_duration("9" * 40 + "d")


class RoutingPathTests(unittest.TestCase):
    """The one strip rule, directly, including the wiring-mismatch cases."""

    def test_strip_rule(self) -> None:
        cases: list[tuple[str, str | None, str]] = [
            ("/ops/mcp", "/ops", "/mcp"),
            ("/ops/mcp/", "/ops", "/mcp/"),
            ("/ops/mcp", "/ops/", "/mcp"),
            ("/ops", "/ops", "/"),
            ("/opsmcp", "/ops", "/opsmcp"),
            ("/mcp", "/ops", "/mcp"),
            ("/mcp", "/", "/mcp"),
            ("/mcp", "", "/mcp"),
            ("/mcp", None, "/mcp"),
            ("/ops/mcp", "ops", "/mcp"),
            ("/", "/", "/"),
        ]
        for path, prefix, want in cases:
            with self.subTest(path=path, prefix=prefix):
                self.assertEqual(nr.routing_path(path, prefix), want)

    def test_facts_take_the_prefix_from_the_asgi_scope(self) -> None:
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/ops/mcp",
            "root_path": "/ops",
            "headers": [],
            "query_string": b"a=1",
        }
        facts = nr.RequestFacts.from_asgi(scope)
        self.assertEqual(facts.path, "/ops/mcp")
        self.assertEqual(facts.mount_prefix, "/ops")
        self.assertEqual(facts.routing_path, "/mcp")
        self.assertEqual(facts.target, "/ops/mcp?a=1")
        self.assertEqual(nr.observe(facts, attestation="a")[1].path_query, "/ops/mcp?a=1")

    def test_no_root_path_means_no_mount(self) -> None:
        for root_path in (None, "", "/"):
            scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": []}
            if root_path is not None:
                scope["root_path"] = root_path
            self.assertIsNone(nr.RequestFacts.from_asgi(scope).mount_prefix)


class AuthorizerTests(unittest.TestCase):
    def test_full_authorization_context(self) -> None:
        result = asyncio.run(authorizer().authorize(facts()))
        self.assertEqual(result.grant_id, "g-1")
        self.assertEqual(result.scope, "session")
        self.assertEqual(result.expires_at, 1788103600)
        self.assertEqual(result.capability, nr.Capability.default("example"))
        self.assertEqual(result.principal, nr.Principal("agent-a", "agent-runtime", "fp"))

    def test_denial_carries_grant_hint(self) -> None:
        denial = {
            "version": nr.AUTHORIZATION_VERSION,
            "allowed": False,
            "scope": "session",
            "expires_at": None,
            "reason": "no_matching_grant",
            "retry": False,
        }
        capability = nr.Capability("example.restart", {"container": "web"})
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(authorizer(denial).authorize(facts(), capability=capability))
        self.assertEqual(
            caught.exception.body(),
            {
                "error": "grant_required",
                "service": "example",
                "type": "example.restart",
                "payload": {"container": "web"},
                "reason": "no_matching_grant",
            },
        )

    def test_policy_refusal_names_rule(self) -> None:
        policy = nr.DecisionPolicy(max_remaining_ttl_seconds=60)
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(authorizer().authorize(facts(), policy=policy))
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(caught.exception.refused_by, "remaining_ttl_exceeded")
        self.assertEqual(caught.exception.reason, "remaining_ttl_exceeded")
        self.assertEqual(caught.exception.body()["reason"], "remaining_ttl_exceeded")

    def test_coverage_detail(self) -> None:
        answer = {**ALLOW, "covered_by": "agent", "standing": False, "overridden": True}
        result = asyncio.run(authorizer(answer).authorize(facts(), response_detail="coverage"))
        self.assertEqual(result.coverage, nr.Coverage("agent", False, True))
        bad = {**ALLOW, "covered_by": "global", "standing": False, "overridden": True}
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(authorizer(bad).authorize(facts(), response_detail="coverage"))
        self.assertEqual(caught.exception.status, 503)
        # Unrequested detail is ignored.
        self.assertIsNone(asyncio.run(authorizer(bad).authorize(facts())).coverage)

    def test_field_subset_flag_sent(self) -> None:
        sent: list[httpx.Request] = []
        capability = nr.Capability("vault.read", {"fields": ["a"]}, allow_field_subset=True)
        asyncio.run(authorizer(sent=sent).authorize(facts(), capability=capability))
        self.assertEqual(
            json.loads(sent[0].content)["capability"],
            {
                "type": "vault.read",
                "payload": {"fields": ["a"]},
                "scope": "session",
                "allow_field_subset": True,
            },
        )

    def test_forced_modes(self) -> None:
        sent: list[httpx.Request] = []
        discovery = facts(
            b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}', target="/mcp", path="/mcp"
        )
        asyncio.run(authorizer(sent=sent).verify(discovery, discovery="authorize"))
        self.assertTrue(str(sent[-1].url).endswith("/v1/request-authorize"))
        authenticated = {
            "version": nr.AUTHENTICATION_VERSION,
            "authenticated": True,
            "agent_id": "agent-a",
            "expires_at": NOW + 30,
            "retry": False,
            "principal": PRINCIPAL,
        }
        result = asyncio.run(
            authorizer(authenticated, sent=sent).verify(facts(), discovery="authenticate")
        )
        self.assertIsInstance(result, nr.Authentication)
        self.assertTrue(str(sent[-1].url).endswith("/v1/request-authenticate"))

    def test_get_stream_discovery_option(self) -> None:
        options = nr.DiscoveryOptions.build(get_is_discovery=True)
        self.assertTrue(nr.is_discovery("GET", "/mcp", b"", options))
        self.assertFalse(nr.is_discovery("GET", "/mcp", b"x", options))
        self.assertFalse(nr.is_discovery("GET", "/mcp", b""))

    def test_precomputed_digest_with_body_is_a_programming_error(self) -> None:
        with self.assertRaises(ValueError):
            nr.observe(facts(body=b"x", body_sha256=nr.body_digest(b"x")))

    def test_invalid_binding_is_400(self) -> None:
        for overrides in (
            {"method": "post"},
            {"target": "/a b"},
            {"target": "/a%zz"},
            {"target": "x"},
            {"body": b"", "body_sha256": "not-a-digest"},
            {"headers": (("nebartva-request", "a"), ("idempotency-key", "k" * 257))},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(nr.ResourceError) as caught:
                nr.observe(facts(**overrides))
            self.assertEqual(
                (caught.exception.status, caught.exception.category), (400, "request_invalid")
            )

    def test_timeout_is_a_total_deadline(self) -> None:
        async def slow(request: httpx.Request) -> httpx.Response:
            await anyio.sleep(5)
            return httpx.Response(200, json=ALLOW)

        config = nr.load_config({**CONFIG, "timeout": "50ms"})
        subject = nr.Authorizer(config, transport=httpx.MockTransport(slow), clock=lambda: NOW)
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(subject.authorize(facts()))
        self.assertEqual(caught.exception.status, 503)

    def test_transport_error_is_unavailable(self) -> None:
        def broken(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        subject = nr.Authorizer(nr.load_config(CONFIG), transport=httpx.MockTransport(broken))
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(subject.authorize(facts()))
        self.assertEqual(caught.exception.category, "authority_unavailable")

    def test_grant_status(self) -> None:
        sent: list[httpx.Request] = []
        status = {"grant_id": "g/1", "active": True, "expires_at": None, "revoked_at": None}
        result = asyncio.run(authorizer(status, sent=sent).grant_status("g/1"))
        self.assertEqual(result, nr.GrantStatus("g/1", True, None, None))
        self.assertEqual(str(sent[0].url), "https://nebartva.example/v1/grants/g%2F1")
        self.assertEqual(sent[0].method, "GET")
        self.assertEqual(sent[0].headers["authorization"], "Bearer " + SERVICE_TOKEN)
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(authorizer({"error": {"code": "grant_not_found"}}, 404).grant_status("x"))
        self.assertEqual(
            (caught.exception.status, caught.exception.category), (404, "grant_not_found")
        )
        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(authorizer({**status, "grant_id": "other"}).grant_status("g/1"))
        self.assertEqual(caught.exception.status, 503)

    def test_jsonrpc_call_helpers(self) -> None:
        call = nr.parse_jsonrpc(
            b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run","arguments":{"x":1}}}'
        )
        assert call is not None
        self.assertEqual(
            (call.tool_name, call.arguments, call.id, call.has_id), ("run", {"x": 1}, 7, True)
        )
        self.assertIsNone(nr.parse_jsonrpc(b'[{"jsonrpc":"2.0","method":"ping"}]'))

    def test_errors_pickle_free_of_secrets(self) -> None:
        error = nr.ResourceError(503, "authority_unavailable")
        self.assertEqual(str(error), "authority_unavailable")
        self.assertNotIn(SERVICE_TOKEN, repr(pickle.dumps(error)))


def request(
    requested: dict[str, Any], kind: str = "t.read", payload: Any = None
) -> nr.ValidationRequest:
    decoded = nr.decode_validation_request(
        {
            "agent_id": "agent-a",
            "session_fingerprint": "fp",
            "type": kind,
            "payload": {"id": 1} if payload is None else payload,
            "requested": requested,
        }
    )
    assert decoded is not None
    return decoded


class GrantTableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = nr.grant_table_policy(
            {
                "t.read": nr.GrantPolicy(
                    payload={"id": 1},
                    title="Read",
                    summary=lambda payload: f"Read {payload['id']}",
                    scopes=frozenset({"session", "agent"}),
                    max_ttl_seconds=3600,
                    approval_options=(
                        nr.ApprovalOption("1 hour", "session", False, 3600),
                        nr.ApprovalOption("15 minutes", "session", False, 900),
                    ),
                ),
                "t.write": nr.GrantPolicy(
                    payload=lambda value: (
                        {"id": value["id"]}
                        if isinstance(value, dict) and type(value.get("id")) is int
                        else nr.Reject("capability_invalid")
                    ),
                    title=lambda payload: f"Write {payload['id']}",
                    summary="Write one item.",
                    scopes=frozenset({"agent"}),
                    standing=True,
                ),
            }
        )

    def answer(self, validation: nr.ValidationRequest) -> dict[str, Any]:
        result = self.policy(validation)
        assert isinstance(result, nr.Accept | nr.Reject)
        return nr.build_validation_answer(validation.requested, result)

    def test_accept_deduplicates_presets(self) -> None:
        answer = self.answer(request({"scope": "session", "standing": False, "ttl_seconds": 900}))
        self.assertEqual(
            answer["approval_options"],
            [{"label": "1 hour", "scope": "session", "standing": False, "ttl_seconds": 3600}],
        )
        self.assertEqual(answer["display"], {"title": "Read", "summary": "Read 1"})

    def test_rejection_codes(self) -> None:
        cases = [
            (
                request({"scope": "session", "standing": False, "ttl_seconds": 7200}),
                {"valid": False, "rejection_code": "ttl_out_of_range", "max_ttl_seconds": 3600},
            ),
            (
                request({"scope": "agent", "standing": True}),
                {"valid": False, "rejection_code": "standing_unsupported"},
            ),
            (
                request({"scope": "agent", "standing": True}, payload={"id": True}),
                {"valid": False, "rejection_code": "capability_invalid"},
            ),
            (
                request({"scope": "agent", "standing": True}, kind="t.other"),
                {"valid": False, "rejection_code": "capability_invalid"},
            ),
            (
                request({"scope": "session", "standing": False, "ttl_seconds": 60}, kind="t.write"),
                {"valid": False, "rejection_code": "scope_unsupported"},
            ),
            (
                request({"scope": "agent", "standing": False, "ttl_seconds": 60}, kind="t.write"),
                {"valid": False, "rejection_code": "request_invalid"},
            ),
            (
                request({"scope": "agent", "standing": True}, kind="t.write", payload={"id": "1"}),
                {"valid": False, "rejection_code": "capability_invalid"},
            ),
        ]
        for validation, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(self.answer(validation), expected)

    def test_canonicalized_accept(self) -> None:
        answer = self.answer(
            request({"scope": "agent", "standing": True}, kind="t.write", payload={"id": 5})
        )
        self.assertEqual(answer["canonical_payload"], {"id": 5})
        self.assertEqual(answer["display"]["title"], "Write 5")

    def test_async_policy_through_handler(self) -> None:
        async def policy(validation: nr.ValidationRequest) -> nr.ValidationResult:
            return nr.Accept("t.read", {"id": 1}, nr.Display("Read", "Read it."))

        async def read(limit: int) -> bytes:
            return json.dumps(
                {
                    "agent_id": "agent-a",
                    "session_fingerprint": "fp",
                    "type": "t.read",
                    "payload": {"id": 1},
                    "requested": {"scope": "agent", "standing": True},
                }
            ).encode()

        config = nr.load_config(CONFIG)
        headers = [("authorization", "Bearer " + VALIDATION_TOKEN)]
        response = asyncio.run(nr.handle_validation(config, policy, "POST", headers, read))
        self.assertEqual(response.status, 200)
        self.assertTrue(json.loads(response.body)["valid"])
        self.assertEqual(
            asyncio.run(nr.handle_validation(config, policy, "GET", headers, read)).status, 405
        )

    def test_policy_bug_is_500(self) -> None:
        def policy(validation: nr.ValidationRequest) -> nr.ValidationResult:
            return nr.Accept("t.read", {"id": 1}, nr.Display("", "s"))

        async def read(limit: int) -> bytes:
            return json.dumps(
                {
                    "agent_id": "agent-a",
                    "session_fingerprint": "fp",
                    "type": "t.read",
                    "payload": {},
                    "requested": {"scope": "agent", "standing": True},
                }
            ).encode()

        config = nr.load_config(CONFIG)
        headers = [("authorization", "Bearer " + VALIDATION_TOKEN)]
        response = asyncio.run(nr.handle_validation(config, policy, "POST", headers, read))
        self.assertEqual(response.status, 500)
        self.assertEqual(json.loads(response.body), {"error": "validation_response_invalid"})

    def test_revocation_hook_failure_is_503(self) -> None:
        def hook(notice: nr.RevocationNotice) -> None:
            raise RuntimeError("store down")

        async def read(limit: int) -> bytes:
            return b'{"grant_id":"g"}'

        config = nr.load_config(CONFIG)
        headers = [("authorization", "Bearer " + VALIDATION_TOKEN)]
        self.assertEqual(
            asyncio.run(nr.handle_revocation(config, hook, "POST", headers, read)).status, 503
        )
        self.assertEqual(
            asyncio.run(nr.handle_revocation(config, None, "POST", headers, read)).status, 204
        )


class DigestTests(unittest.TestCase):
    def test_final_chunk_withheld_on_mismatch(self) -> None:
        async def source() -> Any:
            yield b"first"
            yield b"second"

        received: list[bytes] = []

        async def consume() -> None:
            async for chunk in nr.verified_chunks(source(), nr.body_digest(b"other")):
                received.append(chunk)

        with self.assertRaises(nr.ResourceError) as caught:
            asyncio.run(consume())
        self.assertEqual(
            (caught.exception.status, caught.exception.category), (400, "body_digest_mismatch")
        )
        self.assertEqual(received, [b"first"])

    def test_verifier_limit_and_invalid_digest(self) -> None:
        verifier = nr.DigestVerifier(nr.body_digest(b"abc"), limit=2)
        with self.assertRaises(nr.ResourceError) as caught:
            verifier.update(b"abc")
        self.assertEqual(caught.exception.status, 413)
        with self.assertRaises(ValueError):
            nr.DigestVerifier("not-a-digest")

    def test_async_policy_failure_is_503(self) -> None:
        async def policy(validation: nr.ValidationRequest) -> nr.ValidationResult:
            raise OSError("ports unavailable")

        async def read(limit: int) -> bytes:
            return json.dumps(
                {
                    "agent_id": "agent-a",
                    "session_fingerprint": "fp",
                    "type": "t.read",
                    "payload": {},
                    "requested": {"scope": "agent", "standing": True},
                }
            ).encode()

        config = nr.load_config(CONFIG)
        headers = [("authorization", "Bearer " + VALIDATION_TOKEN)]
        response = asyncio.run(nr.handle_validation(config, policy, "POST", headers, read))
        self.assertEqual(
            (response.status, json.loads(response.body)), (503, {"error": "validation_unavailable"})
        )


if __name__ == "__main__":
    unittest.main()
