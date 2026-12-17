"""Validation of the ASGI middleware, callback app, and FastAPI dependency.

Requests are driven through httpx.ASGITransport into Starlette and FastAPI
apps; an in-process HTTPX transport stands in for the authority. FastAPI is a
development dependency only.
"""

from __future__ import annotations

import asyncio
import json
import unittest
from collections.abc import MutableMapping
from typing import Any

import httpx
from fastapi import Depends, FastAPI
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount
from starlette.routing import Route as StarletteRoute

import nebartva_resource as nr
from nebartva_resource.asgi import (
    NebartvaMiddleware,
    Route,
    callback_app,
    jsonrpc_renderer,
    verified,
)
from nebartva_resource.fastapi import (
    NebartvaHTTPException,
    nebartva_dependency,
    resource_error_handler,
)

VALIDATION_TOKEN = "synthetic-validation-token-0000000000000"
CONFIG = nr.load_config(
    {
        "authority_url": "https://nebartva.example",
        "service_id": "example",
        "service_token": "synthetic-service-token-000000000000000",
        "validation_token": VALIDATION_TOKEN,
    }
)
PRINCIPAL = {"agent_id": "agent-a", "runtime_id": "agent-runtime", "session_fingerprint": "fp"}
ALLOW = {
    "version": nr.AUTHORIZATION_VERSION,
    "allowed": True,
    "grant_id": "g-1",
    "scope": "agent",
    "expires_at": None,
    "retry": False,
    "principal": PRINCIPAL,
}
DENY = {
    "version": nr.AUTHORIZATION_VERSION,
    "allowed": False,
    "scope": "session",
    "expires_at": None,
    "reason": "no_matching_grant",
    "retry": False,
}
AUTHENTICATED = {
    "version": nr.AUTHENTICATION_VERSION,
    "authenticated": True,
    "agent_id": "agent-a",
    "expires_at": 4102444800,
    "retry": False,
    "principal": PRINCIPAL,
}
ATTESTED = {"nebartva-request": "synthetic.attestation", "content-type": "application/json"}


class FakeAuthority:
    def __init__(self, answer: dict[str, Any] = ALLOW) -> None:
        self.answer = answer
        self.sent: list[dict[str, Any]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.sent.append({"url": str(request.url), "body": json.loads(request.content)})
        endpoint = request.url.path
        answer = AUTHENTICATED if endpoint.endswith("authenticate") else self.answer
        return httpx.Response(200, json=answer)

    def authorizer(self) -> nr.Authorizer:
        return nr.Authorizer(CONFIG, transport=httpx.MockTransport(self.handler))


async def echo(request: Request) -> JSONResponse:
    result = verified(request.scope)
    return JSONResponse(
        {
            "body": (await request.body()).decode(),
            "agent": None if result is None else result.agent_id,
            "kind": None if result is None else result.kind,
            "state": result is not None and getattr(request.state, "nebartva", None) is result,
        }
    )


def starlette_app() -> Starlette:
    return Starlette(
        routes=[
            StarletteRoute("/mcp", echo, methods=["POST", "GET"]),
            StarletteRoute("/v1/things", echo, methods=["POST", "GET"]),
            StarletteRoute("/healthz", echo, methods=["GET"]),
        ]
    )


def call(app: Any, method: str, path: str, **kwargs: Any) -> httpx.Response:
    async def run() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="https://service.example"
        ) as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(run())


def rpc(method: str, params: dict[str, Any] | None = None) -> bytes:
    value: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        value["params"] = params
    return json.dumps(value).encode()


class MountedAppTests(unittest.TestCase):
    """A Starlette app mounted under a prefix: the router strips root_path, so
    the package must classify there too while binding the received target."""

    def mounted(self, authority: FakeAuthority) -> Any:
        # The middleware runs inside the mount, as it does in a deployment: the
        # mount is what puts root_path in the scope.
        return Starlette(
            routes=[Mount("/ops", app=NebartvaMiddleware(starlette_app(), authority.authorizer()))]
        )

    def test_discovery_authenticates_under_a_prefix(self) -> None:
        authority = FakeAuthority()
        app = self.mounted(authority)
        response = call(app, "POST", "/ops/mcp", content=rpc("tools/list"), headers=ATTESTED)
        self.assertEqual(response.json()["kind"], "authentication")
        self.assertTrue(authority.sent[0]["url"].endswith("/v1/request-authenticate"))

    def test_service_identity_refused_under_a_prefix(self) -> None:
        authority = FakeAuthority(
            {
                **ALLOW,
                "principal": {
                    "agent_id": "service.notes",
                    "runtime_id": "service",
                    "session_fingerprint": "fp",
                },
            }
        )
        app = self.mounted(authority)
        body = rpc("tools/call", {"name": "read", "arguments": {}})
        response = call(app, "POST", "/ops/mcp", content=body, headers=ATTESTED)
        self.assertEqual(
            (response.status_code, response.json()), (403, {"error": "service_identity_http_only"})
        )

    def test_attestation_binds_the_received_path(self) -> None:
        authority = FakeAuthority()
        app = self.mounted(authority)
        body = rpc("tools/call", {"name": "read", "arguments": {}})
        response = call(app, "POST", "/ops/mcp?x=%2F", content=body, headers=ATTESTED)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            authority.sent[0]["body"]["observed_request"]["path_query"], "/ops/mcp?x=%2F"
        )

    def test_prefixed_http_path_is_not_mcp(self) -> None:
        authority = FakeAuthority()
        app = self.mounted(authority)
        response = call(app, "POST", "/ops/v1/things", content=b"{}", headers=ATTESTED)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["kind"], "authorization")


class MiddlewareTests(unittest.TestCase):
    def test_allow_replays_body_and_sets_state(self) -> None:
        authority = FakeAuthority()
        app = NebartvaMiddleware(starlette_app(), authority.authorizer())
        body = rpc("tools/call", {"name": "read", "arguments": {}})
        response = call(app, "POST", "/mcp?x=%2F", content=body, headers=ATTESTED)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"body": body.decode(), "agent": "agent-a", "kind": "authorization", "state": True},
        )
        observed = authority.sent[0]["body"]["observed_request"]
        self.assertEqual(observed["path_query"], "/mcp?x=%2F")
        self.assertEqual(observed["body_sha256"], nr.body_digest(body))

    def test_discovery_authenticates(self) -> None:
        authority = FakeAuthority()
        app = NebartvaMiddleware(starlette_app(), authority.authorizer())
        response = call(app, "POST", "/mcp", content=rpc("tools/list"), headers=ATTESTED)
        self.assertEqual(response.json()["kind"], "authentication")
        self.assertTrue(authority.sent[0]["url"].endswith("/v1/request-authenticate"))

    def test_missing_attestation_refused_before_body(self) -> None:
        authority = FakeAuthority()
        app = NebartvaMiddleware(starlette_app(), authority.authorizer())
        response = call(app, "POST", "/v1/things", content=b"{}")
        self.assertEqual(
            (response.status_code, response.json()), (401, {"error": "attestation_required"})
        )
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(authority.sent, [])

    def test_body_limit(self) -> None:
        app = NebartvaMiddleware(starlette_app(), FakeAuthority().authorizer(), body_limit=8)
        response = call(app, "POST", "/v1/things", content=b"x" * 9, headers=ATTESTED)
        self.assertEqual(
            (response.status_code, response.json()), (413, {"error": "request_too_large"})
        )

        async def chunks() -> Any:
            yield b"xxxxx"
            yield b"xxxxx"

        response = call(app, "POST", "/v1/things", content=chunks(), headers=ATTESTED)
        self.assertEqual(response.status_code, 413)

    def test_denial_hint_and_jsonrpc_renderer(self) -> None:
        authority = FakeAuthority(DENY)

        def resolver(facts: nr.RequestFacts, rpc_call: nr.JsonRpcCall | None) -> Route | None:
            if rpc_call is not None and rpc_call.tool_name == "restart":
                assert rpc_call.arguments is not None
                return Route(capability=nr.Capability("example.restart", dict(rpc_call.arguments)))
            return None

        app = NebartvaMiddleware(
            starlette_app(),
            authority.authorizer(),
            resolver=resolver,
            renderer=jsonrpc_renderer(http_status=200),
        )
        body = rpc("tools/call", {"name": "restart", "arguments": {"container": "web"}})
        response = call(app, "POST", "/mcp", content=body, headers=ATTESTED)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "jsonrpc": "2.0",
                "id": 1,
                "error": {
                    "code": -32001,
                    "message": "grant_required",
                    "data": {
                        "error": "grant_required",
                        "service": "example",
                        "type": "example.restart",
                        "payload": {"container": "web"},
                        "reason": "no_matching_grant",
                    },
                },
            },
        )
        self.assertEqual(authority.sent[0]["body"]["capability"]["type"], "example.restart")

    def test_async_resolver_public_route_and_public_paths(self) -> None:
        authority = FakeAuthority()

        async def resolver(facts: nr.RequestFacts, rpc_call: nr.JsonRpcCall | None) -> Route | None:
            return Route(public=True) if facts.path == "/v1/things" else None

        app = NebartvaMiddleware(
            starlette_app(), authority.authorizer(), resolver=resolver, public_paths={"/healthz"}
        )
        self.assertEqual(call(app, "GET", "/healthz").json()["agent"], None)
        response = call(app, "POST", "/v1/things", content=b"hi", headers=ATTESTED)
        self.assertEqual(
            response.json(), {"body": "hi", "agent": None, "kind": None, "state": False}
        )
        self.assertEqual(authority.sent, [])

    def test_reject_other_credentials(self) -> None:
        app = NebartvaMiddleware(
            starlette_app(), FakeAuthority().authorizer(), reject_other_credentials=True
        )
        headers = {**ATTESTED, "authorization": "Bearer other"}
        response = call(app, "POST", "/v1/things", content=b"{}", headers=headers)
        self.assertEqual(
            (response.status_code, response.json()), (401, {"error": "headers_invalid"})
        )

    def test_callbacks_served_by_middleware(self) -> None:
        revoked: list[nr.RevocationNotice] = []
        callbacks = callback_app(
            CONFIG, nr.standing_access_policy("example", "Use the example service."), revoked.append
        )
        app = NebartvaMiddleware(starlette_app(), FakeAuthority().authorizer(), callbacks=callbacks)
        auth = {"authorization": "Bearer " + VALIDATION_TOKEN}
        body = {
            "agent_id": "agent-a",
            "session_fingerprint": "fp",
            "type": "example.access",
            "payload": {"resource": "example"},
            "requested": {"scope": "agent", "standing": True},
        }
        response = call(app, "POST", "/.well-known/nebartva/validate", json=body, headers=auth)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/json")
        self.assertTrue(response.json()["valid"])
        self.assertEqual(
            call(app, "POST", "/.well-known/nebartva/validate", json=body).status_code, 401
        )
        response = call(
            app, "POST", "/.well-known/nebartva/validate", content=b"x" * 70000, headers=auth
        )
        self.assertEqual(response.status_code, 413)
        response = call(
            app, "POST", "/.well-known/nebartva/revocations", json={"grant_id": "g"}, headers=auth
        )
        self.assertEqual((response.status_code, response.content), (204, b""))
        self.assertEqual(revoked, [nr.RevocationNotice("g")])
        self.assertEqual(
            call(app, "GET", "/.well-known/nebartva/revocations", headers=auth).status_code, 405
        )

    def test_websocket_closed(self) -> None:
        sent: list[dict[str, Any]] = []

        async def run() -> None:
            async def receive() -> dict[str, Any]:
                return {"type": "websocket.connect"}

            async def send(message: MutableMapping[str, Any]) -> None:
                sent.append(dict(message))

            app = NebartvaMiddleware(starlette_app(), FakeAuthority().authorizer())
            await app({"type": "websocket", "path": "/mcp", "headers": []}, receive, send)

        asyncio.run(run())
        self.assertEqual(sent, [{"type": "websocket.close", "code": 1008}])


class FastAPITests(unittest.TestCase):
    def app(self, authority: FakeAuthority, *, handler: bool = True) -> FastAPI:
        app = FastAPI()
        if handler:
            app.add_exception_handler(NebartvaHTTPException, resource_error_handler)
        restart = nebartva_dependency(
            authority.authorizer(),
            capability=lambda facts, rpc_call: nr.Capability(
                "example.restart", {"container": "web"}
            ),
            policy=nr.DecisionPolicy(refuse_standing=True),
        )
        plain = nebartva_dependency(authority.authorizer())

        @app.post("/restart")
        async def do_restart(
            payload: dict[str, Any], result: nr.Verified = Depends(restart)
        ) -> dict[str, Any]:
            return {"agent": result.agent_id, "payload": payload}

        @app.post("/items")
        async def items(
            payload: dict[str, Any], result: nr.Verified = Depends(plain)
        ) -> dict[str, Any]:
            return {"agent": result.agent_id, "payload": payload}

        return app

    def test_dependency_allows_and_body_still_parses(self) -> None:
        authority = FakeAuthority()
        response = call(self.app(authority), "POST", "/items", content=b'{"a":1}', headers=ATTESTED)
        self.assertEqual(response.json(), {"agent": "agent-a", "payload": {"a": 1}})
        self.assertEqual(
            authority.sent[0]["body"]["observed_request"]["body_sha256"],
            nr.body_digest(b'{"a":1}'),
        )

    def test_dependency_policy_refusal(self) -> None:
        response = call(self.app(FakeAuthority()), "POST", "/restart", json={}, headers=ATTESTED)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(),
            {
                "error": "grant_required",
                "service": "example",
                "type": "example.restart",
                "payload": {"container": "web"},
                "reason": "standing_refused",
            },
        )

    def test_dependency_without_handler(self) -> None:
        response = call(self.app(FakeAuthority(), handler=False), "POST", "/items", json={})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json(), {"detail": {"error": "attestation_required"}})


if __name__ == "__main__":
    unittest.main()
