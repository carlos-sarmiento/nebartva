"""Framework/fixture-authority validation; these are not real system tests."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

import httpx
from fastapi import FastAPI
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.responses import PlainTextResponse
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from nebartva_file_transfers import (
    CHUNK_SIZE_BYTES,
    EMPTY_SHA256,
    EXTENSION_ID,
    hash_bytes,
)
from nebartva_file_transfers.adapters import (
    CapabilityPreservingASGI,
    FileTransfersExtension,
    Operation,
    Resolution,
    register_fastapi,
    register_starlette,
)
from nebartva_file_transfers.store import Access, Store, TransferError


async def asettle(store, timeout=5.0):
    """Wait for background download producers to finish."""
    deadline = time.monotonic() + timeout
    while store._producers:
        if time.monotonic() > deadline:
            raise AssertionError("download producers did not finish")
        await asyncio.sleep(0.005)


class AdapterValidation(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.calls = []
        self.denied = False
        # When set, maps an opaque attestation to the digest the agent signed,
        # standing in for Nebartva's comparison with the observed binding.
        self.signed = None
        self.access = Access("synthetic-agent", "synthetic-session", time.time() + 600)

        def authority(request, binding):
            self.calls.append(("http", binding, request))
            if self.signed is not None and self.signed.get(request.attestation) != request.body_sha256:
                raise TransferError("unauthenticated")
            if self.denied:
                raise TransferError("permission_denied")
            return self.access

        async def mcp_authority(request, binding):
            self.calls.append(("mcp", binding, request))
            if self.denied:
                raise TransferError("permission_denied")
            return self.access

        self.store = Store(
            Path(self.temporary.name),
            service_id="synthetic-files",
            origin="https://files.example.test",
            authorize=authority,
        )

        def resolve(context):
            if set(context) != {"account"} or not isinstance(context["account"], str):
                from nebartva_file_transfers import ValidationError

                raise ValidationError("Strict context")
            return Resolution(
                {"account": context["account"]}, {"resource": context["account"]}
            )

        self.operation = Operation(
            "synthetic.import",
            True,
            True,
            CHUNK_SIZE_BYTES,
            resolve,
            {
                "type": "object",
                "properties": {"account": {"type": "string"}},
                "required": ["account"],
                "additionalProperties": False,
            },
        )
        self.extension = FileTransfersExtension(
            self.store, [self.operation], authorize_mcp=mcp_authority
        )
        self.app = FastAPI()
        register_fastapi(self.app, self.extension)
        self.http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="https://files.example.test",
        )

    async def asyncTearDown(self):
        await self.http.aclose()
        self.store.close()
        self.temporary.cleanup()

    def headers(self, digest=EMPTY_SHA256):
        # The digest argument is the agent's claim. The adapter never reads it.
        return {
            "nebartva-request": "synthetic-not-cryptographic",
            "content-type": "application/octet-stream",
            "x-synthetic-digest": digest,
        }

    def sign(self, digest, claim):
        """An attestation over digest whose readable payload claims claim."""
        payload = base64.urlsafe_b64encode(
            json.dumps({"request": {"body_sha256": claim}}).encode()
        ).rstrip(b"=").decode()
        token = f"synthetic.{payload}.{len(self.signed)}"
        self.signed[token] = digest
        return {
            "nebartva-request": token,
            "content-type": "application/octet-stream",
        }

    def prepare(self, data):
        return self.store.prepare_upload(
            self.access,
            operation=self.operation.id,
            context={"account": "test"},
            requirement={"resource": "test"},
            filename="x.bin",
            mime_type="application/octet-stream",
            size_bytes=len(data),
            sha256=hash_bytes(data),
        )

    async def test_fastapi_upload_and_no_fallback_credentials(self):
        data = b"\x00\xff"
        descriptor = self.prepare(data)
        missing = await self.http.put(descriptor.url, content=data)
        self.assertEqual(missing.status_code, 401)
        for credential in ("Authorization", "Proxy-Authorization", "Cookie", "Agent-Session"):
            mixed = await self.http.put(
                descriptor.url,
                headers=self.headers(descriptor.sha256) | {credential: "forbidden"},
                content=data,
            )
            self.assertEqual(mixed.status_code, 401, credential)
        self.denied = True
        denied = await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=data
        )
        self.assertEqual(denied.status_code, 403)
        self.denied = False
        uploaded = await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=data
        )
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        self.assertEqual(uploaded.json()["status"], "ready")
        self.assertEqual(uploaded.headers["cache-control"], "no-store")
        invalid_complete = await self.http.post(
            descriptor.url.replace("/content", "/complete"),
            headers=self.headers(),
            content=b"not-empty",
        )
        self.assertEqual(invalid_complete.status_code, 400)
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )
        complete = await self.http.post(
            descriptor.url.replace("/content", "/complete"), headers=self.headers()
        )
        self.assertEqual(complete.status_code, 200, complete.text)

    async def test_fastapi_download_stream_and_interval(self):
        data = b"\x00\xff\x01\x02"
        descriptor = await self.extension.prepare_download(
            None,
            operation=self.operation.id,
            context={"account": "test"},
            filename="x.bin",
            mime_type="application/octet-stream",
            source=io.BytesIO(data),
        )
        await asettle(self.store)
        downloaded = await self.http.get(descriptor.url, headers=self.headers())
        self.assertEqual(downloaded.status_code, 200, downloaded.text)
        self.assertEqual(downloaded.content, data)
        interval = await self.http.get(
            descriptor.url + "?offset=1&length=2", headers=self.headers()
        )
        self.assertEqual(interval.content, data[1:3])
        self.assertEqual(interval.headers["content-length"], "2")
        ranged = await self.http.get(
            descriptor.url, headers=self.headers() | {"Range": "bytes=0-1"}
        )
        self.assertEqual(ranged.status_code, 400)

    async def test_body_deadline_bounds_blocked_asgi_reads(self):
        data = b"x"
        descriptor = self.prepare(data)
        self.access = Access("synthetic-agent", "synthetic-session", time.time() + 0.15)
        touched = False

        async def stalled():
            nonlocal touched
            touched = True
            await asyncio.sleep(10)
            yield data

        response = await asyncio.wait_for(
            self.http.put(
                descriptor.url,
                headers=self.headers(descriptor.sha256),
                content=stalled(),
            ),
            timeout=2,
        )
        self.assertTrue(touched)
        self.assertEqual(response.status_code, 410, response.text)
        self.assertFalse(list(Path(self.temporary.name).glob("*.partial")))

    async def test_http_authorization_precedes_any_body_read(self):
        descriptor = self.prepare(b"x")
        self.denied = True
        touched = False

        async def source():
            nonlocal touched
            touched = True
            yield b"x"

        response = await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=source()
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(touched)

    async def test_attestation_digest_claim_has_no_effect(self):
        self.signed = {}
        forged = hash_bytes(b"attacker-chosen")
        # Whole upload: bound to the reservation digest before any read.
        data = b"whole-file"
        descriptor = self.prepare(data)
        refused = await self.http.put(
            descriptor.url, headers=self.sign(forged, forged), content=data
        )
        self.assertEqual(refused.status_code, 401, refused.text)
        self.assertEqual(self.calls[-1][2].body_sha256, descriptor.sha256)
        mismatched = await self.http.put(
            descriptor.url,
            headers=self.sign(descriptor.sha256, hash_bytes(b"other-file")),
            content=b"other-file",
        )
        self.assertEqual(mismatched.status_code, 400, mismatched.text)
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "reserved"
        )
        uploaded = await self.http.put(
            descriptor.url, headers=self.sign(descriptor.sha256, forged), content=data
        )
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        self.assertEqual(uploaded.json()["status"], "ready")

        # Chunked upload: each chunk is bound to the digest of received bytes.
        data = b"a" + b"c" * CHUNK_SIZE_BYTES + b"z"
        descriptor = self.store.prepare_upload(
            self.access,
            operation=self.operation.id,
            context={"account": "test"},
            requirement={"resource": "test"},
            filename="chunked.bin",
            mime_type="application/octet-stream",
            size_bytes=len(data),
            sha256=hash_bytes(data),
            domain_max_bytes=len(data),
        )
        base = descriptor.url.removesuffix("/content")
        first, last = data[:CHUNK_SIZE_BYTES], data[CHUNK_SIZE_BYTES:]
        tampered = b"x" + first[1:]
        refused = await self.http.put(
            base + "/chunks/0",
            headers=self.sign(hash_bytes(first), hash_bytes(tampered)),
            content=tampered,
        )
        self.assertEqual(refused.status_code, 401, refused.text)
        early = await self.http.post(
            base + "/complete", headers=self.sign(EMPTY_SHA256, forged)
        )
        self.assertEqual(early.status_code, 409, early.text)
        for index, chunk in enumerate((first, last)):
            response = await self.http.put(
                f"{base}/chunks/{index}",
                headers=self.sign(hash_bytes(chunk), forged),
                content=chunk,
            )
            self.assertEqual(response.status_code, 200, response.text)
        complete = await self.http.post(
            base + "/complete", headers=self.sign(EMPTY_SHA256, forged)
        )
        self.assertEqual(complete.status_code, 200, complete.text)
        self.assertEqual(complete.json()["status"], "ready")

        # A body longer than one chunk is refused before the authority is asked.
        calls = len(self.calls)
        oversized = await self.http.put(
            base + "/chunks/0",
            headers=self.sign(hash_bytes(first + b"x"), forged),
            content=first + b"x",
        )
        self.assertEqual(oversized.status_code, 413, oversized.text)
        self.assertEqual(len(self.calls), calls)

    async def test_unknown_transfer_binds_observed_body(self):
        self.signed = {}
        data = b"unknown"
        response = await self.http.put(
            "https://files.example.test/mcp/transfers/00000000-0000-4000-8000-000000000000/content",
            headers=self.sign(hash_bytes(data), hash_bytes(b"forged")),
            content=data,
        )
        self.assertEqual(response.status_code, 404, response.text)
        _, binding, request = self.calls[-1]
        self.assertIsNone(binding)
        self.assertEqual(request.body_sha256, hash_bytes(data))

    async def test_buffered_bodies_are_bounded(self):
        import nebartva_file_transfers.adapters as adapters

        original = adapters.MAX_BUFFERED_UPLOADS
        adapters.MAX_BUFFERED_UPLOADS = 0
        try:
            app = FastAPI()
            register_fastapi(app, self.extension)
        finally:
            adapters.MAX_BUFFERED_UPLOADS = original
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://files.example.test",
        ) as client:
            response = await client.put(
                "/mcp/transfers/00000000-0000-4000-8000-000000000000/chunks/0",
                headers=self.headers(),
                content=b"chunk",
            )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertFalse(self.calls)

    @contextlib.asynccontextmanager
    async def mcp_harness(self, configure=None, extensions=None, metadata_only=False):
        server = MCPServer(
            "synthetic-transfer-fixture",
            version="2026.11.05",
            extensions=[self.extension],
        )
        if configure is not None:
            configure(server)
        app = server.streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=False
            ),
        )
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(
                    app=CapabilityPreservingASGI(app, None if metadata_only else self.extension, extensions=extensions)
                ),
                base_url="https://files.example.test",
            ) as client,
        ):
            yield server, client

    async def rpc(self, client, method, params=None, version="2026-07-28"):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if version == "2026-07-28":
            params = {
                **(params or {}),
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": version,
                    "io.modelcontextprotocol/clientCapabilities": {
                        "extensions": {EXTENSION_ID: {}}
                    },
                },
            }
        if params is not None:
            body["params"] = params
        response = await client.post(
            "/mcp",
            json=body,
            headers={
                "content-type": "application/json",
                "accept": "application/json,text/event-stream",
                "MCP-Protocol-Version": version,
                "MCP-Method": method,
                **({"MCP-Name": params["name"]} if params and "name" in params else {}),
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def test_legacy_host_extensions_without_transfer_storage(self):
        settings = {"io.modelcontextprotocol/skills": {}}
        async with self.mcp_harness(extensions=settings, metadata_only=True) as (_, client):
            initialized = await self.rpc(
                client,
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "synthetic", "version": "1"},
                },
                version="2025-11-25",
            )
            self.assertEqual(initialized["result"]["capabilities"]["extensions"], settings)

    async def test_legacy_host_extensions_preserved(self):
        settings = {"io.modelcontextprotocol/skills": {"marker": "host-setting"}}
        async with self.mcp_harness(extensions=settings) as (_, client):
            initialized = await self.rpc(
                client,
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "synthetic", "version": "1"},
                },
                version="2025-11-25",
            )
            extensions = initialized["result"]["capabilities"]["extensions"]
            self.assertEqual(extensions["io.modelcontextprotocol/skills"], settings["io.modelcontextprotocol/skills"])
            self.assertEqual(extensions[EXTENSION_ID], self.extension.settings())
        with self.assertRaises(ValueError):
            CapabilityPreservingASGI(self.app, self.extension, extensions={EXTENSION_ID: {}})

    async def test_native_mcp2_discovery_and_initialization_capabilities(self):
        async with self.mcp_harness() as (_, client):
            discovery = await self.rpc(client, "server/discover")
            self.assertEqual(
                discovery["result"]["capabilities"]["extensions"][EXTENSION_ID],
                self.extension.settings(),
            )
            initialized = await self.rpc(
                client,
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "synthetic", "version": "1"},
                },
                version="2025-11-25",
            )
            self.assertEqual(
                initialized["result"]["capabilities"]["extensions"][EXTENSION_ID],
                self.extension.settings(),
            )
            tools = await self.rpc(client, "tools/list")
            names = {tool["name"]: tool for tool in tools["result"]["tools"]}
            self.assertEqual(
                set(names),
                {
                    "files_prepare_upload",
                    "files_transfer_status",
                    "files_release_transfer",
                },
            )
            self.assertEqual(
                names["files_prepare_upload"]["_meta"][EXTENSION_ID],
                {"kind": "prepare-upload"},
            )

            schema = names["files_prepare_upload"]["inputSchema"]
            self.assertFalse(schema["additionalProperties"])
            self.assertEqual(
                schema["properties"]["operation"]["enum"], [self.operation.id]
            )
            self.assertEqual(
                schema["allOf"][0]["then"]["properties"]["context"],
                dict(self.operation.context_schema),
            )
            from jsonschema import Draft202012Validator

            valid = {
                "operation": self.operation.id,
                "context": {"account": "test"},
                "filename": "x",
                "mime_type": "text/plain",
                "size_bytes": 0,
                "sha256": EMPTY_SHA256,
            }
            self.assertTrue(Draft202012Validator(schema).is_valid(valid))
            self.assertFalse(
                Draft202012Validator(schema).is_valid(valid | {"context": {"extra": 1}})
            )

    async def test_mcp_lifecycle_strict_registry_and_context(self):
        async with self.mcp_harness() as (_, client):
            arguments = {
                "operation": self.operation.id,
                "context": {"account": "test"},
                "filename": "x",
                "mime_type": "application/octet-stream",
                "size_bytes": 0,
                "sha256": EMPTY_SHA256,
            }
            for changed in [
                arguments | {"capability": "forbidden"},
                arguments | {"operation": "unknown"},
                arguments | {"context": {"account": "test", "extra": 1}},
            ]:
                response = await self.rpc(
                    client,
                    "tools/call",
                    {"name": "files_prepare_upload", "arguments": changed},
                )
                self.assertTrue(response["result"]["isError"], response)
            prepared = await self.rpc(
                client,
                "tools/call",
                {"name": "files_prepare_upload", "arguments": arguments},
            )
            self.assertNotIn("error", prepared, prepared)
            self.assertFalse(prepared["result"].get("isError", False), prepared)
            result = prepared["result"].get("structuredContent") or json.loads(
                prepared["result"]["content"][0]["text"]
            )
            transfer_id = result["transfer_id"]
            status = await self.rpc(
                client,
                "tools/call",
                {
                    "name": "files_transfer_status",
                    "arguments": {"transfer_id": transfer_id},
                },
            )
            self.assertFalse(status["result"].get("isError", False), status)
            released = await self.rpc(
                client,
                "tools/call",
                {
                    "name": "files_release_transfer",
                    "arguments": {"transfer_id": transfer_id},
                },
            )
            self.assertFalse(released["result"].get("isError", False), released)

    async def test_async_close_drains_callback_that_needs_event_loop(self):
        descriptor = self.prepare(b"x")
        await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=b"x"
        )
        entered = threading.Event()
        resumed = asyncio.Event()

        async def native_completion():
            await resumed.wait()

        def consume(source):
            source.read()
            entered.set()
            import anyio

            anyio.from_thread.run(native_completion)
            return "succeeded"

        task = asyncio.create_task(
            self.extension.consume_upload(
                None,
                descriptor.transfer_id,
                operation=self.operation.id,
                context={"account": "test"},
                consumer=consume,
            )
        )
        for _ in range(200):
            if entered.is_set():
                break
            await asyncio.sleep(0.005)
        self.assertTrue(entered.is_set())
        close = asyncio.create_task(self.extension.aclose(timeout=1))
        await asyncio.sleep(0.02)
        self.assertFalse(close.done())
        self.assertTrue(self.store._closing)
        resumed.set()
        self.assertEqual(await task, "succeeded")
        await close
        self.assertTrue(self.store._closed)
        reopened = Store(
            Path(self.temporary.name),
            service_id="synthetic-files",
            origin="https://files.example.test",
            authorize=lambda *_: self.access,
        )
        try:
            self.assertEqual(
                reopened.status(self.access, descriptor.transfer_id).status, "consumed"
            )
        finally:
            reopened.close()

    async def test_async_close_timeout_retains_ownership_until_callback_drains(self):
        descriptor = self.prepare(b"x")
        await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=b"x"
        )
        entered, resume = threading.Event(), threading.Event()

        def consume(source):
            entered.set()
            resume.wait(2)
            return "uncertain"

        task = asyncio.create_task(
            self.extension.consume_upload(
                None,
                descriptor.transfer_id,
                operation=self.operation.id,
                context={"account": "test"},
                consumer=consume,
            )
        )
        try:
            for _ in range(200):
                if entered.is_set():
                    break
                await asyncio.sleep(0.005)
            self.assertTrue(entered.is_set())
            with self.assertRaises(TransferError) as caught:
                await self.extension.aclose(timeout=0.01)
            self.assertEqual(caught.exception.code, "transfer_in_use")
            self.assertFalse(self.store._closed)
            with self.assertRaises(TransferError):
                Store(
                    Path(self.temporary.name),
                    service_id="synthetic-files",
                    origin="https://files.example.test",
                    authorize=lambda *_: self.access,
                )
        finally:
            resume.set()
        self.assertEqual(await task, "uncertain")
        await self.extension.aclose(timeout=1)
        self.assertTrue(self.store._closed)

    async def test_asgi_disconnect_invalidates_inherited_consumer_lease(self):
        descriptor = self.prepare(b"x")
        await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=b"x"
        )
        entered, resume = threading.Event(), threading.Event()
        effects, denied = [], []

        def consume(source):
            entered.set()
            resume.wait(2)
            try:
                source.admit()
                effects.append("provider-effect")
                return "succeeded"
            except TransferError as error:
                denied.append(error.code)
                return "before_effect_failure"

        async def app(scope, receive, send):
            task = asyncio.create_task(
                self.extension.consume_upload(
                    None,
                    descriptor.transfer_id,
                    operation=self.operation.id,
                    context={"account": "test"},
                    consumer=consume,
                )
            )
            try:
                for _ in range(200):
                    if entered.is_set():
                        break
                    await asyncio.sleep(0.005)
                self.assertTrue(entered.is_set())
                self.assertEqual((await receive())["type"], "http.disconnect")
            finally:
                resume.set()
            await task

        async def receive():
            return {"type": "http.disconnect"}

        async def send(event):
            self.fail("Disconnected fixture must not send a response")

        await CapabilityPreservingASGI(app, self.extension)(
            {"type": "http"}, receive, send
        )
        self.assertEqual(effects, [])
        self.assertEqual(denied, ["transfer_in_use"])
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )

    async def test_mcp2_http_cancellation_invalidates_independent_tool_worker(self):
        descriptor = self.prepare(b"x")
        await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=b"x"
        )
        entered, resume, finished = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )
        effects, denied = [], []

        def consume(source):
            entered.set()
            try:
                resume.wait(2)
                source.admit()
                effects.append("provider-effect")
                return "succeeded"
            except TransferError as error:
                denied.append(error.code)
                return "before_effect_failure"
            finally:
                finished.set()

        def configure(server):
            @server.tool()
            async def synthetic_import(transfer_id: str) -> dict:
                outcome = await self.extension.consume_upload(
                    None,
                    transfer_id,
                    operation=self.operation.id,
                    context={"account": "test"},
                    consumer=consume,
                )
                return {"outcome": outcome}

        async with self.mcp_harness(configure) as (_, client):
            task = asyncio.create_task(
                self.rpc(
                    client,
                    "tools/call",
                    {
                        "name": "synthetic_import",
                        "arguments": {"transfer_id": descriptor.transfer_id},
                    },
                )
            )
            try:
                for _ in range(200):
                    if entered.is_set():
                        break
                    await asyncio.sleep(0.005)
                self.assertTrue(entered.is_set())
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                resume.set()
            for _ in range(200):
                if (
                    finished.is_set()
                    and self.store.status(self.access, descriptor.transfer_id).status
                    == "ready"
                ):
                    break
                await asyncio.sleep(0.005)
            self.assertEqual(effects, [])
            self.assertEqual(denied, ["transfer_in_use"])
            self.assertEqual(
                self.store.status(self.access, descriptor.transfer_id).status, "ready"
            )

    async def test_cancelled_consumer_cannot_admit_late_provider_effect(self):
        descriptor = self.prepare(b"x")
        await self.http.put(
            descriptor.url, headers=self.headers(descriptor.sha256), content=b"x"
        )
        entered, resume, finished = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )
        readers, effects, errors = [], [], []

        def consume(source):
            readers.append(source)
            entered.set()
            try:
                resume.wait(2)
                source.admit()
                effects.append("provider-effect")
                return "succeeded"
            except TransferError as error:
                errors.append(error.code)
                raise
            finally:
                finished.set()

        task = asyncio.create_task(
            self.extension.consume_upload(
                None,
                descriptor.transfer_id,
                operation=self.operation.id,
                context={"account": "test"},
                consumer=consume,
            )
        )
        try:
            for _ in range(200):
                if entered.is_set():
                    break
                await asyncio.sleep(0.005)
            self.assertTrue(entered.is_set())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        finally:
            resume.set()
        for _ in range(200):
            if finished.is_set() and readers[0].closed:
                break
            await asyncio.sleep(0.005)
        self.assertTrue(finished.is_set())
        self.assertTrue(readers[0].closed)
        self.assertEqual(effects, [])
        self.assertEqual(errors, ["transfer_in_use"])
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "claimed"
        )

    async def test_unknown_lifecycle_has_structured_sanitized_error(self):
        async with self.mcp_harness() as (_, client):
            for name in ("files_transfer_status", "files_release_transfer"):
                response = await self.rpc(
                    client,
                    "tools/call",
                    {
                        "name": name,
                        "arguments": {
                            "transfer_id": "00000000-0000-4000-8000-000000000000"
                        },
                    },
                )
                result = response["result"]
                self.assertTrue(result["isError"], response)
                self.assertIn("structuredContent", result, response)
                self.assertEqual(
                    result["structuredContent"]["error"]["code"], "not_found"
                )
                self.assertEqual(
                    json.loads(result["content"][0]["text"]),
                    result["structuredContent"],
                )

    async def test_readonly_mcp_hides_upload_and_releases_owned_download(self):
        descriptor = await self.extension.prepare_download(
            None,
            operation=self.operation.id,
            context={"account": "test"},
            filename="x.bin",
            mime_type="application/octet-stream",
            source=io.BytesIO(b"x"),
        )
        await asettle(self.store)
        self.store.access = "read"
        async with self.mcp_harness() as (_, client):
            tools = await self.rpc(client, "tools/list")
            self.assertEqual(
                {tool["name"] for tool in tools["result"]["tools"]},
                {"files_transfer_status", "files_release_transfer"},
            )
            released = await self.rpc(
                client,
                "tools/call",
                {
                    "name": "files_release_transfer",
                    "arguments": {"transfer_id": descriptor.transfer_id},
                },
            )
            self.assertFalse(released["result"].get("isError", False), released)
            self.assertEqual(
                self.store.status(self.access, descriptor.transfer_id).status,
                "released",
            )

    async def test_context_schema_conditions_bind_each_operation(self):
        second = Operation(
            "synthetic.other",
            True,
            False,
            10,
            lambda context: Resolution(context, {"resource": "other"}),
            {
                "type": "object",
                "properties": {"folder": {"type": "string"}},
                "required": ["folder"],
                "additionalProperties": False,
            },
        )
        extension = FileTransfersExtension(
            self.store, [self.operation, second], authorize_mcp=lambda *_: self.access
        )
        from jsonschema import Draft202012Validator

        schema = Draft202012Validator(extension.upload_input_schema())
        rest = {
            "filename": "x.bin",
            "mime_type": "application/octet-stream",
            "size_bytes": 1,
            "sha256": EMPTY_SHA256,
        }

        class validator:  # noqa: N801 - adds the fixed fields to each instance
            @staticmethod
            def is_valid(value):
                return schema.is_valid({**value, **rest})

        self.assertTrue(
            validator.is_valid(
                {"operation": self.operation.id, "context": {"account": "work"}}
            )
        )
        self.assertTrue(
            validator.is_valid({"operation": second.id, "context": {"folder": "inbox"}})
        )
        self.assertFalse(
            validator.is_valid(
                {"operation": self.operation.id, "context": {"folder": "inbox"}}
            )
        )
        self.assertFalse(
            validator.is_valid({"operation": second.id, "context": {"account": "work"}})
        )


class StarletteAdapterValidation(AdapterValidation):
    """Run the same boundaries on plain Starlette, ahead of a catch-all MCP mount."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        await self.http.aclose()
        self.lifespan_events = []

        @contextlib.asynccontextmanager
        async def lifespan(app):
            self.lifespan_events.append("start")
            yield
            self.lifespan_events.append("stop")

        async def fallback(scope, receive, send):
            await PlainTextResponse("MCP fallback", status_code=404)(scope, receive, send)

        self.app = Starlette(routes=[Mount("/mcp", app=fallback)], lifespan=lifespan)
        register_starlette(self.app, self.extension)
        self.http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="https://files.example.test",
        )

    async def test_host_lifespan_preserved(self):
        async with self.app.router.lifespan_context(self.app):
            self.assertEqual(self.lifespan_events, ["start"])
        self.assertEqual(self.lifespan_events, ["start", "stop"])
