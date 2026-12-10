"""SQLite/filesystem validation with a synthetic authority, not system tests."""

import io
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path

from nebartva_file_transfers import CHUNK_SIZE_BYTES, ValidationError, hash_bytes
from nebartva_file_transfers.store import Access, Limits, Request, Store, TransferError


def settle(store, timeout=5.0):
    """Wait for background download producers to finish."""
    deadline = time.monotonic() + timeout
    while store._producers:
        if time.monotonic() > deadline:
            raise AssertionError("download producers did not finish")
        time.sleep(0.005)


class Clock:
    def __init__(self):
        self.now = 1793836800.0

    def __call__(self):
        return self.now


class Unreadable:
    def read(self, _):
        raise AssertionError("Body read before authorization")


class StagingValidation(unittest.TestCase):
    def test_content_type_is_passed_to_service_policy(self):
        for content_type in ("image/jpeg", "text/plain; charset=utf-8", "custom", ""):
            with self.subTest(content_type=content_type):
                descriptor = self.prepare()
                request = replace(self.request(descriptor), content_type=content_type)
                result = self.store.receive(request, io.BytesIO(b"abc"))
                self.assertEqual(result.status, "ready")
                self.assertEqual(self.calls[-1][0].content_type, content_type)

        def reject_type(request, binding):
            self.assertEqual(request.content_type, "image/jpeg")
            raise TransferError("permission_denied")

        descriptor = self.prepare()
        self.store.authorize = reject_type
        self.assert_code(
            "permission_denied",
            lambda: self.store.receive(
                replace(self.request(descriptor), content_type="image/jpeg"), Unreadable()
            ),
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.access = Access("agent-a", "session-a", self.clock() + 3600)
        self.calls = []
        self.store = self.open_store()

    def open_store(self, **kwargs):
        return Store(
            self.temp.name,
            service_id="example",
            origin="https://files.example.test",
            authorize=self.authorize,
            clock=self.clock,
            **kwargs,
        )

    def authorize(self, request, binding):
        self.calls.append((request, binding))
        if request.attestation != "allowed":
            raise TransferError("unauthenticated")
        return self.access

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def prepare(self, body=b"abc", **kwargs):
        return self.store.prepare_upload(
            self.access,
            operation="attach",
            context={"account": "a"},
            requirement={"type": "example.write"},
            filename="a.bin",
            mime_type="application/octet-stream",
            size_bytes=len(body),
            sha256=hash_bytes(body),
            **kwargs,
        )

    def request(
        self,
        descriptor,
        method="PUT",
        body=b"abc",
        suffix="content",
        attestation="allowed",
    ):
        return Request(
            method,
            f"/mcp/transfers/{descriptor.transfer_id}/{suffix}",
            hash_bytes(body),
            attestation,
        )

    def assert_code(self, expected, callback):
        with self.assertRaises(TransferError) as caught:
            callback()
        self.assertEqual(caught.exception.code, expected)

    def test_live_consumer_blocks_reconcile_and_close_retains_ownership(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        entered, resume = threading.Event(), threading.Event()
        outcomes, errors = [], []

        def consume(source):
            self.assertEqual(source.read(), b"abc")
            entered.set()
            resume.wait(2)
            self.assert_code("unavailable", source.admit)
            # A provider already accepted before shutdown; record confirmation.
            return "succeeded"

        def run():
            try:
                outcomes.append(
                    self.store.consume_upload(
                        self.access,
                        descriptor.transfer_id,
                        operation="attach",
                        context={"account": "a"},
                        consumer=consume,
                    )
                )
            except Exception as error:  # noqa: BLE001 - capture worker failures for assertion
                errors.append(error)

        worker = threading.Thread(target=run)
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            for outcome in ("succeeded", "before_effect_failure"):
                self.assert_code(
                    "transfer_in_use",
                    lambda outcome=outcome: self.store.reconcile_upload(
                        self.access,
                        descriptor.transfer_id,
                        operation="attach",
                        context={"account": "a"},
                        outcome=outcome,
                    ),
                )
            # Simulate the ready-state window before the original callback's
            # finalizer removes its active marker. A second consumer must wait.
            self.store._db.execute(
                "UPDATE transfers SET status='ready' WHERE id=?",
                (descriptor.transfer_id,),
            )
            self.assert_code(
                "transfer_in_use",
                lambda: self.store.consume_upload(
                    self.access,
                    descriptor.transfer_id,
                    operation="attach",
                    context={"account": "a"},
                    consumer=lambda source: "succeeded",
                ),
            )
            self.store._db.execute(
                "UPDATE transfers SET status='claimed' WHERE id=?",
                (descriptor.transfer_id,),
            )
            self.assert_code("transfer_in_use", self.store.close)
            self.assert_code("unavailable", self.open_store)
        finally:
            resume.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(outcomes, ["succeeded"])
        self.assertEqual(
            self.store._record(descriptor.transfer_id)["status"], "consumed"
        )
        self.store.close()
        self.store = self.open_store()
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "consumed"
        )

    def test_close_during_http_receive_retains_ownership_and_revokes_copy(self):
        descriptor = self.prepare()
        entered, resume = threading.Event(), threading.Event()
        errors = []

        class QueuedBody(io.BytesIO):
            def read(self, size=-1):
                entered.set()
                resume.wait(2)
                return super().read(size)

        def run():
            try:
                self.store.receive(self.request(descriptor), QueuedBody(b"abc"))
            except TransferError as error:
                errors.append(error.code)

        worker = threading.Thread(target=run)
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assert_code("transfer_in_use", self.store.close)
            self.assert_code("unavailable", self.open_store)
        finally:
            resume.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, ["unavailable"])
        self.store.close()
        self.store = self.open_store()

    def test_cancelled_before_callback_restores_ready_without_effect(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        cancelled = threading.Event()
        cancelled.set()
        calls = []
        self.assert_code(
            "transfer_in_use",
            lambda: self.store.consume_upload(
                self.access,
                descriptor.transfer_id,
                operation="attach",
                context={"account": "a"},
                consumer=lambda source: calls.append(source),
                cancelled=cancelled,
            ),
        )
        self.assertEqual(calls, [])
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )

    def test_upload_complete_consume_and_tombstone(self):
        descriptor = self.prepare()
        ready = self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        self.assertEqual(ready.status, "ready")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][1].operation, "attach")
        self.assertEqual(self.calls[0][1].context, {"account": "a"})

        def consume(source):
            self.assertEqual(source.read(), b"abc")
            self.assertFalse(source.writable())
            return "succeeded"

        outcome = self.store.consume_upload(
            self.access,
            descriptor.transfer_id,
            operation="attach",
            context={"account": "a"},
            consumer=consume,
        )
        self.assertEqual(outcome, "succeeded")
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "consumed"
        )
        self.assertEqual(list(Path(self.temp.name).glob("*.data")), [])

    def test_zero_byte_upload_and_download(self):
        descriptor = self.prepare(b"")
        self.assertEqual(
            self.store.receive(
                self.request(descriptor, body=b""), io.BytesIO(b"")
            ).status,
            "ready",
        )
        download = self.download(b"")
        output = io.BytesIO()
        self.assertEqual(
            self.store.download(self.request(download, "GET", b""), output), 0
        )
        self.assertEqual(output.getvalue(), b"")

    def test_authority_before_body_and_unknown_record_disclosure(self):
        descriptor = self.prepare()
        self.assert_code(
            "unauthenticated",
            lambda: self.store.receive(
                self.request(descriptor, attestation="denied"), Unreadable()
            ),
        )
        unknown = Request(
            "PUT",
            "/mcp/transfers/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/content",
            hash_bytes(b"abc"),
            "denied",
        )
        self.assert_code(
            "unauthenticated", lambda: self.store.receive(unknown, Unreadable())
        )
        unknown = Request("PUT", unknown.path_query, unknown.body_sha256, "allowed")
        self.assert_code("not_found", lambda: self.store.receive(unknown, Unreadable()))
        self.assertIsNone(self.calls[-1][1])

    def test_authority_expiry_denies_before_body(self):
        descriptor = self.prepare()
        self.access = Access("agent-a", "session-a", self.clock() - 1)
        self.assert_code(
            "permission_denied",
            lambda: self.store.receive(self.request(descriptor), Unreadable()),
        )

    def test_wrong_owner_and_session(self):
        descriptor = self.prepare()
        for agent, session in (("agent-b", "session-a"), ("agent-a", "session-b")):
            self.access = Access(agent, session, self.clock() + 3600)
            self.assert_code(
                "not_found",
                lambda: self.store.receive(self.request(descriptor), Unreadable()),
            )

    def test_tampering_overflow_and_interruption_leave_no_file(self):
        descriptor = self.prepare()
        for body, expected in (
            (b"abd", "invalid_argument"),
            (b"abcd", "too_large"),
            (b"ab", "invalid_argument"),
        ):
            self.assert_code(
                expected,
                lambda body=body: self.store.receive(
                    self.request(descriptor), io.BytesIO(body)
                ),
            )
            self.assertEqual(
                self.store.status(self.access, descriptor.transfer_id).status,
                "reserved",
            )
            self.assertEqual(list(Path(self.temp.name).glob("*.partial")), [])
            self.assertEqual(list(Path(self.temp.name).glob("*.data")), [])

        class Interrupted:
            def read(self, _):
                raise OSError("socket lost")

        with self.assertRaises(OSError):
            self.store.receive(self.request(descriptor), Interrupted())
        self.assertEqual(list(Path(self.temp.name).glob("*.partial")), [])

    def test_signed_hash_matches_body_but_not_reservation(self):
        descriptor = self.prepare()
        self.assert_code(
            "invalid_argument",
            lambda: self.store.receive(
                self.request(descriptor, body=b"abd"), io.BytesIO(b"abd")
            ),
        )
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "reserved"
        )

    def test_whole_upload_retry_reverifies_body(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        self.assertEqual(
            self.store.receive(self.request(descriptor), io.BytesIO(b"abc")).status,
            "ready",
        )
        self.assert_code(
            "invalid_argument",
            lambda: self.store.receive(self.request(descriptor), io.BytesIO(b"abd")),
        )
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )

    def test_chunks_retry_conflict_and_completion(self):
        body = b"a" * CHUNK_SIZE_BYTES + b"z"
        descriptor = self.prepare(body)
        first = self.request(descriptor, body=body[:-1], suffix="chunks/0")
        self.store.receive(first, io.BytesIO(body[:-1]))
        self.store.receive(first, io.BytesIO(body[:-1]))
        self.assert_code(
            "conflict",
            lambda: self.store.receive(
                self.request(
                    descriptor, body=b"b" * CHUNK_SIZE_BYTES, suffix="chunks/0"
                ),
                io.BytesIO(b"b" * CHUNK_SIZE_BYTES),
            ),
        )
        self.assert_code(
            "transfer_not_ready",
            lambda: self.store.complete(
                self.request(descriptor, "POST", b"", "complete")
            ),
        )
        self.store.receive(
            self.request(descriptor, body=b"z", suffix="chunks/1"), io.BytesIO(b"z")
        )
        ready = self.store.complete(self.request(descriptor, "POST", b"", "complete"))
        self.assertEqual(ready.status, "ready")
        self.assertEqual(ready.sha256, hash_bytes(body))
        self.assertEqual(list(Path(self.temp.name).glob("*.chunk.*")), [])
        self.assertEqual(
            self.store.complete(
                self.request(descriptor, "POST", b"", "complete")
            ).status,
            "ready",
        )

    def test_completion_rehashes_whole_file(self):
        body = b"a" * CHUNK_SIZE_BYTES + b"z"
        descriptor = self.prepare(body)
        self.store.receive(
            self.request(descriptor, body=body[:-1], suffix="chunks/0"),
            io.BytesIO(body[:-1]),
        )
        self.store.receive(
            self.request(descriptor, body=b"y", suffix="chunks/1"), io.BytesIO(b"y")
        )
        self.assert_code(
            "invalid_argument",
            lambda: self.store.complete(
                self.request(descriptor, "POST", b"", "complete")
            ),
        )
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "reserved"
        )

    def test_quota_session_global_handles_and_release(self):
        self.store.close()
        self.store = self.open_store(
            limits=Limits(
                max_file_bytes=6,
                global_bytes=8,
                session_bytes=6,
                global_handles=3,
                session_handles=2,
            )
        )
        a = self.prepare(b"abc")
        self.prepare(b"abc")
        self.assert_code("quota_exceeded", lambda: self.prepare(b""))
        self.access = Access("agent-b", "session-b", self.clock() + 3600)
        self.assert_code("quota_exceeded", lambda: self.prepare(b"abc"))
        self.prepare(b"ab")
        self.assert_code("quota_exceeded", lambda: self.prepare(b""))
        self.access = Access("agent-a", "session-a", self.clock() + 3600)
        self.store.release(self.access, a.transfer_id)
        self.prepare(b"abc")

    def test_default_sixty_four_handles_per_session(self):
        for _ in range(64):
            self.prepare(b"")
        self.assert_code("quota_exceeded", lambda: self.prepare(b""))

    def test_expiry_cleanup_and_tombstone_retention(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        self.clock.now += 1800
        self.assert_code(
            "transfer_expired",
            lambda: self.store.status(self.access, descriptor.transfer_id),
        )
        self.assertEqual(list(Path(self.temp.name).glob("*.data")), [])
        self.assertIsNotNone(self.store._record(descriptor.transfer_id))
        self.clock.now += 3601
        self.store.cleanup()
        self.assertIsNone(self.store._record(descriptor.transfer_id))

    def test_admitted_stream_deadline(self):
        descriptor = self.prepare()
        clock = self.clock

        class Slow:
            def read(self, _):
                clock.now += 301
                return b"abc"

        self.assert_code(
            "transfer_expired",
            lambda: self.store.receive(self.request(descriptor), Slow()),
        )
        self.assertEqual(list(Path(self.temp.name).glob("*.data")), [])
        self.assertEqual(list(Path(self.temp.name).glob("*.partial")), [])

    def test_concurrent_receive_rejected_and_release_blocked(self):
        descriptor = self.prepare()
        admitted, finish = threading.Event(), threading.Event()
        errors = []

        class Blocked(io.BytesIO):
            def read(self, size):
                admitted.set()
                if not finish.wait(5):
                    raise RuntimeError("Validation receiver timed out")
                return super().read(size)

        def receive():
            try:
                self.store.receive(self.request(descriptor), Blocked(b"abc"))
            except (OSError, TransferError, AssertionError, RuntimeError) as exc:
                errors.append(exc)

        worker = threading.Thread(target=receive)
        worker.start()
        self.assertTrue(admitted.wait(5))
        try:
            self.assert_code(
                "conflict",
                lambda: self.store.receive(self.request(descriptor), Unreadable()),
            )
            self.assert_code(
                "transfer_in_use",
                lambda descriptor=descriptor: self.store.release(
                    self.access, descriptor.transfer_id
                ),
            )
        finally:
            finish.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )

    def download(self, body):
        descriptor = self.store.prepare_download(
            self.access,
            operation="export",
            context={"account": "a"},
            requirement={"type": "example.read"},
            filename="a.bin",
            mime_type="application/octet-stream",
            source=io.BytesIO(body),
        )
        self.assertEqual(descriptor.status, "preparing")
        settle(self.store)
        return self.store.status(self.access, descriptor.transfer_id)

    def test_download_intervals_release_and_readonly(self):
        descriptor = self.download(b"abcdef")
        output = io.BytesIO()
        request = self.request(descriptor, "GET", b"", "content?offset=2&length=3")
        self.assertEqual(self.store.download(request, output), 3)
        self.assertEqual(output.getvalue(), b"cde")
        self.store.close()
        self.store = self.open_store(access="read")
        output = io.BytesIO()
        self.store.download(self.request(descriptor, "GET", b""), output)
        self.assertEqual(output.getvalue(), b"abcdef")
        self.store.release(self.access, descriptor.transfer_id)
        self.assert_code("permission_denied", lambda: self.prepare())
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "released"
        )

    def test_uncertain_and_exceptions_remain_claimed(self):
        for raises in (False, True):
            descriptor = self.prepare()
            self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))

            def consume(_, raises=raises):
                if raises:
                    raise OSError("provider result unknown")
                return "uncertain"

            if raises:
                with self.assertRaises(OSError):
                    self.store.consume_upload(
                        self.access,
                        descriptor.transfer_id,
                        operation="attach",
                        context={"account": "a"},
                        consumer=consume,
                    )
            else:
                self.store.consume_upload(
                    self.access,
                    descriptor.transfer_id,
                    operation="attach",
                    context={"account": "a"},
                    consumer=consume,
                )
            self.assertEqual(
                self.store.status(self.access, descriptor.transfer_id).status, "claimed"
            )
            self.assert_code(
                "transfer_in_use",
                lambda descriptor=descriptor: self.store.release(
                    self.access, descriptor.transfer_id
                ),
            )
            self.store.close()
            self.store = self.open_store()
            self.assertEqual(
                self.store.status(self.access, descriptor.transfer_id).status, "claimed"
            )

    def test_consumer_lease_expiry_forbids_queued_provider_effect_and_late_reads(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        access = Access(
            self.access.agent_id, self.access.session_fingerprint, self.clock() + 5
        )
        effects = []

        def consume(source):
            self.assertEqual(source.read(), b"abc")
            self.clock.now += 6
            source.admit()
            effects.append("provider called")
            return "succeeded"

        self.assert_code(
            "transfer_expired",
            lambda: self.store.consume_upload(
                access,
                descriptor.transfer_id,
                operation="attach",
                context={"account": "a"},
                consumer=consume,
            ),
        )
        self.assertEqual(effects, [])
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "claimed"
        )

    def test_consumer_lease_scope_and_cancellation_do_not_expose_raw_files(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        retained = []
        cancelled = threading.Event()

        def consume(source):
            retained.append(source)
            with self.assertRaises(io.UnsupportedOperation):
                source.fileno()
            cancelled.set()
            self.assert_code("transfer_in_use", source.admit)
            self.assert_code("transfer_in_use", source.read)
            return "uncertain"

        self.store.consume_upload(
            self.access,
            descriptor.transfer_id,
            operation="attach",
            context={"account": "a"},
            consumer=consume,
            cancelled=cancelled,
        )
        self.assertTrue(retained[0].closed)
        self.assert_code("transfer_in_use", retained[0].read)
        self.assert_code("transfer_in_use", retained[0].admit)
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "claimed"
        )

    def test_consumer_lease_has_fixed_five_minute_admission_ceiling(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))

        def consume(source):
            self.clock.now += 301
            return source.read()

        self.assert_code(
            "transfer_expired",
            lambda: self.store.consume_upload(
                self.access,
                descriptor.transfer_id,
                operation="attach",
                context={"account": "a"},
                consumer=consume,
            ),
        )

    def test_proven_pre_effect_failure_restores_ready(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        self.store.consume_upload(
            self.access,
            descriptor.transfer_id,
            operation="attach",
            context={"account": "a"},
            consumer=lambda _: "before_effect_failure",
        )
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )
        self.assert_code(
            "not_found",
            lambda: self.store.consume_upload(
                self.access,
                descriptor.transfer_id,
                operation="other",
                context={"account": "a"},
                consumer=lambda _: "succeeded",
            ),
        )
        self.assert_code(
            "not_found",
            lambda: self.store.consume_upload(
                self.access,
                descriptor.transfer_id,
                operation="attach",
                context={"account": "b"},
                consumer=lambda _: "succeeded",
            ),
        )

    def test_restart_removes_partials_preserves_chunks_and_permissions(self):
        body = b"a" * CHUNK_SIZE_BYTES + b"z"
        descriptor = self.prepare(body)
        self.store.receive(
            self.request(descriptor, body=body[:-1], suffix="chunks/0"),
            io.BytesIO(body[:-1]),
        )
        self.store._db.execute(
            "UPDATE transfers SET status='receiving' WHERE id=?",
            (descriptor.transfer_id,),
        )
        partial = Path(self.temp.name) / "abandoned.partial"
        partial.write_bytes(b"unverified")
        self.store.close()
        self.store = self.open_store()
        self.assertFalse(partial.exists())
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "reserved"
        )
        self.assertEqual(len(list(Path(self.temp.name).glob("*.chunk.*"))), 1)
        self.assertEqual(os.stat(self.temp.name).st_mode & 0o777, 0o700)
        for file in Path(self.temp.name).iterdir():
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_storage_rejects_unsafe_existing_paths_without_chmod(self):
        with tempfile.TemporaryDirectory() as root:
            unsafe = Path(root) / "unsafe"
            unsafe.mkdir(mode=0o755)
            unsafe.chmod(0o755)
            with self.assertRaises(ValidationError):
                Store(
                    unsafe,
                    service_id="example",
                    origin="https://files.example.test",
                    authorize=self.authorize,
                )
            self.assertEqual(unsafe.stat().st_mode & 0o777, 0o755)
            alias = Path(root) / "alias"
            alias.symlink_to(self.temp.name, target_is_directory=True)
            with self.assertRaises(ValidationError):
                Store(
                    alias / "nested",
                    service_id="example",
                    origin="https://files.example.test",
                    authorize=self.authorize,
                )
            private = Path(root) / "private"
            private.mkdir(mode=0o700)
            (private / "transfers.sqlite3-journal").symlink_to(Path(root) / "victim")
            with self.assertRaises(ValidationError):
                Store(
                    private,
                    service_id="example",
                    origin="https://files.example.test",
                    authorize=self.authorize,
                )

    def test_download_release_during_production_never_resurrects(self):
        store, access = self.store, self.access
        ids = []

        class Released(io.BytesIO):
            def read(self, size):
                if not ids:
                    row = store._db.execute(
                        "SELECT id FROM transfers WHERE status='preparing'"
                    ).fetchone()
                    ids.append(row["id"])
                    store.release(access, row["id"])
                return super().read(size)

        store.prepare_download(
            access,
            operation="export",
            context={},
            requirement={},
            filename="a.bin",
            mime_type="application/octet-stream",
            source=Released(b"abc"),
        )
        settle(store)
        self.assertEqual(store.status(access, ids[0]).status, "released")
        self.assertEqual(list(Path(self.temp.name).glob("*.data")), [])
        self.assertEqual(list(Path(self.temp.name).glob("*.partial")), [])
        self.assertEqual(store._producers, {})

    def test_single_store_owner_prevents_concurrent_restart_cleanup(self):
        self.assert_code("unavailable", self.open_store)


if __name__ == "__main__":
    unittest.main()


class ReadyRetryValidation(unittest.TestCase):
    setUp = StagingValidation.setUp
    tearDown = StagingValidation.tearDown
    open_store = StagingValidation.open_store
    authorize = StagingValidation.authorize
    prepare = StagingValidation.prepare
    request = StagingValidation.request
    assert_code = StagingValidation.assert_code

    def test_ready_retry_lease_keeps_durable_state_and_blocks_consumer(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        started = threading.Event()
        proceed = threading.Event()
        result = []

        class SlowSource(io.BytesIO):
            def read(inner, size):
                started.set()
                if not proceed.wait(2):
                    raise RuntimeError("validation latch timed out")
                return super().read(size)

        def retry():
            try:
                result.append(
                    self.store.receive(self.request(descriptor), SlowSource(b"abc"))
                )
            except BaseException as error:  # noqa: BLE001 - collect worker failure for the assertion
                result.append(error)

        worker = threading.Thread(target=retry)
        worker.start()
        try:
            self.assertTrue(started.wait(2))
            self.assertEqual(
                self.store.status(self.access, descriptor.transfer_id).status, "ready"
            )
            self.assert_code(
                "transfer_in_use",
                lambda: self.store.consume_upload(
                    self.access,
                    descriptor.transfer_id,
                    operation="attach",
                    context={"account": "a"},
                    consumer=lambda _: "succeeded",
                ),
            )
        finally:
            proceed.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result[0].status, "ready")
        self.store.close()
        self.store = self.open_store()
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "ready"
        )
        self.assertEqual(self.store._path(descriptor.transfer_id).read_bytes(), b"abc")

    def test_complete_deletes_chunk_bytes_and_preserves_exact_retry_receipts(self):
        descriptor = self.prepare()
        request = self.request(descriptor, suffix="chunks/0")
        self.store.receive(request, io.BytesIO(b"abc"))
        self.store.complete(
            self.request(descriptor, method="POST", body=b"", suffix="complete")
        )
        self.assertEqual(list(Path(self.temp.name).glob("*.chunk.*")), [])
        self.assertEqual(
            self.store.receive(request, io.BytesIO(b"abc")).status, "ready"
        )
        self.assert_code(
            "conflict",
            lambda: self.store.receive(
                self.request(descriptor, body=b"bad", suffix="chunks/0"),
                io.BytesIO(b"bad"),
            ),
        )

    def test_claim_reconciliation_requires_proof_and_never_restores_missing_bytes(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        self.assertEqual(
            self.store.consume_upload(
                self.access,
                descriptor.transfer_id,
                operation="attach",
                context={"account": "a"},
                consumer=lambda _: "uncertain",
            ),
            "uncertain",
        )
        self.store._path(descriptor.transfer_id).unlink()
        self.store.reconcile_upload(
            self.access,
            descriptor.transfer_id,
            operation="attach",
            context={"account": "a"},
            outcome="before_effect_failure",
        )
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "failed"
        )

    def test_claim_reconciliation_success_is_service_only_and_cleans_staging(self):
        descriptor = self.prepare()
        self.store.receive(self.request(descriptor), io.BytesIO(b"abc"))
        self.store.consume_upload(
            self.access,
            descriptor.transfer_id,
            operation="attach",
            context={"account": "a"},
            consumer=lambda _: "uncertain",
        )
        self.assert_code(
            "not_found",
            lambda: self.store.reconcile_upload(
                self.access,
                descriptor.transfer_id,
                operation="wrong",
                context={"account": "a"},
                outcome="succeeded",
            ),
        )
        self.store.reconcile_upload(
            self.access,
            descriptor.transfer_id,
            operation="attach",
            context={"account": "a"},
            outcome="succeeded",
        )
        self.assertEqual(
            self.store.status(self.access, descriptor.transfer_id).status, "consumed"
        )
        self.assertFalse(self.store._path(descriptor.transfer_id).exists())
