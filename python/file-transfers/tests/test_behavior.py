"""Run the shared behavior scenarios (contracts/file-transfers/fixtures/behavior.json).

Each scenario drives this package's real MCP extension (through MCPServer's
streamable HTTP app), its Starlette transfer routes, and its service hooks,
with a fake authority and a frozen clock. These are synthetic validation
fixtures, not system tests.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from nebartva_file_transfers import ValidationError
from nebartva_file_transfers.adapters import (
    CapabilityPreservingASGI,
    FileTransfersExtension,
    Operation,
    Resolution,
    _failure,
    register_fastapi,
)
from nebartva_file_transfers.store import Access, Limits, Store, TransferError

FIXTURES = Path(__file__).resolve().parents[3] / "contracts" / "file-transfers" / "fixtures"
ACTIONS = ("tool", "http", "export", "consume", "reconcile")


@functools.lru_cache(maxsize=16)
def generated(n: int, offset: int = 0) -> bytes:
    pattern = bytes(range(256)) * (n // 256 + 2)
    start = offset % 256
    return pattern[start : start + n]


def body_of(spec: Any) -> bytes:
    if "utf8" in spec:
        return spec["utf8"].encode()
    return generated(spec["generate"], spec.get("offset", 0))


def b64(digest: bytes) -> str:
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def normalize_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The compared tool fields, by name. An absent readOnlyHint is false (the
    MCP default), and a top-level $schema an SDK adds is ignored."""
    out = []
    for tool in tools:
        schema = {k: v for k, v in tool.get("inputSchema", {}).items() if k != "$schema"}
        annotations = {"readOnlyHint": False, **(tool.get("annotations") or {})}
        out.append(
            {
                "name": tool["name"],
                "description": tool.get("description"),
                "inputSchema": schema,
                "annotations": annotations,
                "_meta": tool.get("_meta"),
            }
        )
    return sorted(out, key=lambda tool: tool["name"])


class Harness:
    def __init__(self, document: dict[str, Any], case: dict[str, Any], directory: Path):
        self.document = document
        service = {**document["service"], **case.get("service", {})}
        self.service = service
        self.now = float(document["now"])
        self.authority = dict(document["default_authority"])
        self.calls: list[dict[str, Any]] = []
        self.saved: dict[str, str] = {}
        self.hold = threading.Event()
        self.started = 0
        self.arrived = threading.Condition()
        limits = dict(service.get("limits", {}))
        names = {
            "max_file_bytes": "max_file_bytes",
            "max_reserved_bytes": "global_bytes",
            "max_session_bytes": "session_bytes",
            "max_handles": "global_handles",
            "max_session_handles": "session_handles",
        }
        self.store = Store(
            directory,
            service_id=service["service_id"],
            origin=service["origin"],
            authorize=self.http_authority,
            limits=Limits(**{names[key]: value for key, value in limits.items()}),
            access=service["access"],
            clock=lambda: self.now,
        )
        accepted = service["accepted_context"]

        def resolver(operation_id: str):
            def resolve(context):
                if dict(context) != accepted:
                    raise ValidationError("Context is not the fixture account")
                return Resolution(dict(accepted), dict(service["authorization"][operation_id]))

            return resolve

        self.operations = [
            Operation(
                op["id"],
                op["upload"],
                op["download"],
                service["operation_max_file_bytes"],
                resolver(op["id"]),
                service["context_schema"],
            )
            for op in service["operations"]
        ]
        self.extension = FileTransfersExtension(
            self.store, self.operations, authorize_mcp=self.mcp_authority
        )
        self.app = FastAPI()
        register_fastapi(self.app, self.extension)

    # --- authority ---
    def decide(self, requirement: Any, binding: dict[str, Any] | None) -> Access:
        call: dict[str, Any] = {"requirement": requirement}
        if binding is not None:
            call["binding"] = binding
        self.calls.append(call)
        result = self.authority["result"]
        if result == "deny":
            raise TransferError("permission_denied")
        if result == "unauthenticated":
            raise TransferError("unauthenticated")
        if result == "fail":
            raise RuntimeError("fixture authority diagnostics")
        expires = self.authority["grant_expires_in"]
        return Access(
            self.authority["agent"],
            self.authority["session"],
            None if expires is None else self.now + expires,
        )

    def http_authority(self, request, binding):
        observed = {
            "method": request.method,
            "path_query": request.path_query,
            "content_type": request.content_type,
            "body_sha256": request.body_sha256,
        }
        if request.idempotency_key is not None:
            observed["idempotency_key"] = request.idempotency_key
        return self.decide(dict(binding.requirement) if binding else None, observed)

    def mcp_authority(self, request, binding):
        return self.decide(dict(binding.requirement) if binding else None, None)

    # --- helpers ---
    def substitute(self, value: Any) -> Any:
        if isinstance(value, str):
            for name, transfer_id in self.saved.items():
                value = value.replace("{" + name + "}", transfer_id)
            return value
        if isinstance(value, dict):
            return {key: self.substitute(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.substitute(item) for item in value]
        return value

    def save(self, step: dict[str, Any], value: Any) -> None:
        if "save" in step:
            transfer_id = value.get("transfer_id") if isinstance(value, dict) else None
            if not transfer_id:
                raise AssertionError(f"no transfer to save from {value}")
            self.saved[step["save"]] = transfer_id

    def check(self, test, label, step, value, error):
        expect = step.get("expect") or {}
        if "error" in expect:
            test.assertIsNotNone(error, f"{label}: expected an error, got {value}")
            test.assertEqual(_failure(error)[1], self.substitute(expect["error"]), label)
            return
        if error is not None:
            raise AssertionError(f"{label}: unexpected {_failure(error)[1]}") from error
        if "result" in expect:
            test.assertEqual(value, self.substitute(expect["result"]), label)


class BehaviorScenarios(unittest.IsolatedAsyncioTestCase):
    async def test_behavior_scenarios(self):
        document = json.loads((FIXTURES / "behavior.json").read_text())
        self.assertTrue(document["cases"])
        for case in document["cases"]:
            with self.subTest(case=case["name"]):
                with tempfile.TemporaryDirectory() as name:
                    await asyncio.wait_for(
                        self.run_case(document, case, Path(name) / "staging"), 60
                    )
        print(f"\nfile-transfer behavior: {len(document['cases'])} scenarios")

    async def run_case(self, document, case, directory):
        first = case["steps"][0]
        if "construct" in first:
            construct = {**case, "service": {**case.get("service", {}), **first["construct"]}}
            try:
                h = Harness(document, construct, directory)
            except (ValidationError, TransferError, TypeError, ValueError):
                self.assertFalse(first["expect"]["ok"], case["name"])
                return
            try:
                self.assertTrue(first["expect"]["ok"], case["name"])
            finally:
                h.store.close()
            return
        h = Harness(document, case, directory)
        server = MCPServer("fixture", version="1", extensions=[h.extension])
        mcp_app = server.streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
        threads: list[threading.Thread] = []
        try:
            async with (
                mcp_app.router.lifespan_context(mcp_app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=CapabilityPreservingASGI(mcp_app, h.extension)),
                    base_url="https://files.example.test",
                ) as mcp,
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=h.app), base_url="https://files.example.test"
                ) as http,
            ):
                for index, step in enumerate(case["steps"]):
                    await self.run_step(h, f"step {index}", step, mcp, http, threads)
        finally:
            h.hold.set()
            for thread in threads:
                thread.join(10)
            await h.extension.aclose()

    async def rpc(self, client, method, params):
        params = {
            **params,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {"extensions": {}},
            },
        }
        response = await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            headers={
                "accept": "application/json,text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
                "MCP-Method": method,
                **({"MCP-Name": params["name"]} if "name" in params else {}),
                **({"MCP-Name": params["uri"]} if "uri" in params else {}),
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def run_step(self, h, label, step, mcp, http, threads):
        if any(action in step for action in ACTIONS):
            h.calls = []
        expect = step.get("expect") or {}
        if "authority" in step:
            h.authority = dict(step["authority"])
        elif "advance" in step:
            h.now += step["advance"]
        elif "authority_calls" in step:
            self.assertEqual(h.calls, h.substitute(step["authority_calls"]), label)
        elif "usage" in step:
            listed = await self.rpc(mcp, "resources/list", {})
            resource = next(
                r for r in listed["result"]["resources"] if r["uri"] == expect["uri"]
            )
            self.assertEqual(
                (resource["name"], resource.get("mimeType")),
                (expect["name"], expect["mime_type"]),
                label,
            )
            read = await self.rpc(mcp, "resources/read", {"uri": expect["uri"]})
            [content] = read["result"]["contents"]
            self.assertEqual(content["text"], expect["text"], label)
            self.assertEqual(content.get("mimeType"), expect["mime_type"], label)
        elif "list_tools" in step:
            answer = await self.rpc(mcp, "tools/list", {})
            self.assertEqual(normalize_tools(answer["result"]["tools"]), normalize_tools(expect["tools"]), label)
        elif "capability" in step:
            self.assertEqual(h.extension.settings(), expect, label)
        elif "tool" in step:
            answer = await self.rpc(
                mcp,
                "tools/call",
                {"name": step["tool"], "arguments": h.substitute(step["arguments"])},
            )
            self.assertIn("result", answer, f"{label}: {answer}")
            result = answer["result"]
            if "error" in expect:
                self.assertTrue(result.get("isError"), f"{label}: {result}")
                self.assertEqual(result.get("structuredContent"), h.substitute(expect["error"]), label)
            else:
                self.assertFalse(result.get("isError"), f"{label}: {result}")
                h.save(step, result.get("structuredContent"))
                if "result" in expect:
                    self.assertEqual(result.get("structuredContent"), h.substitute(expect["result"]), label)
        elif "http" in step:
            await self.http_step(h, label, step, http)
        elif "export" in step:
            spec = step["export"]

            class Source(io.RawIOBase):
                def __init__(self):
                    self.data = io.BytesIO(generated(spec["size"]))
                    self.barrier_passed = False

                def readable(self):
                    return True

                def readinto(self, buffer):
                    if spec.get("hold"):
                        h.hold.wait(20)
                        raise OSError("held")
                    if spec.get("fail"):
                        raise OSError("fixture producer failure")
                    if spec.get("barrier") and not self.barrier_passed:
                        # Count this producer as started; wait for all of
                        # them, so serialized producers never pass.
                        with h.arrived:
                            h.started += 1
                            h.arrived.notify_all()
                            if not h.arrived.wait_for(
                                lambda: h.started >= spec["barrier"], timeout=10
                            ):
                                raise OSError("producers did not run concurrently")
                        self.barrier_passed = True
                    return self.data.readinto(buffer)

            value = error = None
            try:
                descriptor = await h.extension.prepare_download(
                    None,
                    operation="fixture.export",
                    context=spec.get("context", h.service["accepted_context"]),
                    filename=h.service["export"]["filename"],
                    mime_type=h.service["export"]["mime_type"],
                    source=io.BufferedReader(Source()),
                )
                value = descriptor.to_dict()
                h.save(step, value)
            except Exception as failure:  # noqa: BLE001 - compared with the expectation
                error = failure
            h.check(self, label, step, value, error)
        elif "settle" in step:
            for _ in range(2000):
                pending = False
                for transfer_id in h.saved.values():
                    try:
                        status = h.store.status(
                            Access("agent-a", "session-a", None), transfer_id
                        )
                    except TransferError:
                        continue
                    pending = pending or status.status == "preparing"
                if not pending:
                    break
                await asyncio.sleep(0.005)
            else:
                raise AssertionError("download preparation did not settle")
        elif "consume" in step:
            spec = step["consume"]
            transfer_id = h.saved[spec["transfer"]] if "transfer" in spec else spec["transfer_id"]
            read: dict[str, Any] = {}

            def consumer(source):
                data = source.read()
                read.update({"size_bytes": len(data), "sha256": b64(hashlib.sha256(data).digest())})
                return spec["outcome"]

            error = None
            try:
                await h.extension.consume_upload(
                    None,
                    transfer_id,
                    operation="fixture.import",
                    context=spec.get("context", h.service["accepted_context"]),
                    consumer=consumer,
                )
            except Exception as failure:  # noqa: BLE001 - compared with the expectation
                error = failure
            if "error" in expect:
                self.assertIsNotNone(error, label)
                self.assertEqual(_failure(error)[1], expect["error"], label)
            else:
                if error is not None:
                    raise AssertionError(f"{label}: {_failure(error)[1]}") from error
                if "read" in expect:
                    self.assertEqual(read, expect["read"], label)
        elif "reconcile" in step:
            spec = step["reconcile"]
            error = None
            try:
                await h.extension.reconcile_upload(
                    None,
                    h.saved[spec["transfer"]],
                    operation="fixture.import",
                    context=h.service["accepted_context"],
                    outcome=spec["outcome"],
                )
            except Exception as failure:  # noqa: BLE001 - compared with the expectation
                error = failure
            if "error" in expect:
                self.assertIsNotNone(error, label)
                self.assertEqual(_failure(error)[1], expect["error"], label)
            elif error is not None:
                raise AssertionError(f"{label}: {_failure(error)[1]}") from error
        else:
            raise AssertionError(f"{label}: unknown step {step}")

    async def http_step(self, h, label, step, http):
        spec = step["http"]
        path = h.substitute(spec["path"])
        headers = [tuple(pair) for pair in spec.get("headers", h.document["default_headers"])]
        remove = {name.lower() for name in spec.get("remove_headers", [])}
        add = spec.get("add_headers", {})
        added = {name.lower() for name in add}
        headers = [
            (name, value)
            for name, value in headers
            if name.lower() not in remove and name.lower() not in added
        ] + list(add.items())
        content = body_of(spec["body"]) if "body" in spec else b""
        request = http.build_request(spec["method"], path, headers=headers, content=content)
        if not content:
            request.headers.pop("content-length", None)
        response = await http.send(request)
        expect = step["expect"]
        self.assertEqual(response.status_code, expect["status"], f"{label}: {response.text[:300]}")
        for name, value in expect.get("headers", {}).items():
            self.assertEqual(response.headers.get(name), value, f"{label}: header {name}")
        if "json" in expect:
            self.assertEqual(response.json(), h.substitute(expect["json"]), label)
        if "body" in expect:
            self.assertEqual(response.content, body_of(expect["body"]), label)


if __name__ == "__main__":
    unittest.main()
