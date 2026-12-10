import { test } from "node:test";
import type { TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readdir, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  TransferStore,
  TransferFailure,
  CHUNK_SIZE_BYTES,
  sha256,
  EMPTY_SHA256,
} from "../src/index.ts";
import type {
  Authority,
  Operation,
  RequestBinding,
  StoreOptions,
  TransferDescriptor,
} from "../src/index.ts";

interface Request {
  agent: string;
  session: string;
  denied?: boolean;
}
const owner = { agent: "synthetic-agent", session: "synthetic-session" };
const operation: Operation = {
  id: "synthetic.import",
  upload: true,
  download: true,
  maxFileBytes: CHUNK_SIZE_BYTES * 3,
  contextSchema: {
    type: "object",
    properties: { account: { type: "string" } },
    required: ["account"],
    additionalProperties: false,
  },
  resolve(context) {
    if (
      Object.keys(context).length !== 1 ||
      typeof context.account !== "string"
    )
      throw new TransferFailure("invalid_argument", "Invalid context");
    return {
      context: { account: context.account },
      authorization: { resource: context.account },
    };
  },
};
const binary = async function* (bytes: Uint8Array) {
  yield bytes;
};
function binding(
  id: string,
  method: "PUT" | "POST" | "GET",
  digest: string,
  suffix = "content",
): RequestBinding {
  return {
    method,
    path_query: `/mcp/transfers/${id}/${suffix}`,
    content_type: "application/octet-stream",
    body_sha256: digest,
  };
}
const failure = (code: string) => (error: unknown) =>
  error instanceof TransferFailure && error.code === code;
async function harness(
  t: TestContext,
  overrides: Partial<StoreOptions<Request>> = {},
) {
  const directory = await mkdtemp(join(tmpdir(), "nebartva-ts-"));
  let now = 1793836800000;
  const checks: unknown[] = [];
  const authority: Authority<Request> = {
    async authorize(request, requirement, observed) {
      checks.push({ requirement, observed });
      if (request.denied)
        throw new TransferFailure("permission_denied", "Denied");
      return {
        agentId: request.agent,
        sessionFingerprint: request.session,
        grantExpiresAt: Math.floor(now / 1000) + 600,
      };
    },
  };
  const options: StoreOptions<Request> = {
    directory,
    origin: "https://files.example.test",
    serviceId: "synthetic-files",
    operations: [operation],
    authority,
    now: () => now,
    ...overrides,
  };
  let store = await TransferStore.create(options);
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  return {
    get store() {
      return store;
    },
    directory,
    checks,
    options,
    advance(seconds: number) {
      now += seconds * 1000;
    },
    async restart() {
      await store.close();
      store = await TransferStore.create(options);
      return store;
    },
    async prepare(bytes: Uint8Array) {
      return store.prepareUpload(owner, {
        operation: operation.id,
        context: { account: "synthetic" },
        filename: "fixture.bin",
        mime_type: "application/octet-stream",
        size_bytes: bytes.length,
        sha256: sha256(bytes),
      });
    },
  };
}
async function ready(
  store: TransferStore<Request>,
  id: string,
): Promise<TransferDescriptor> {
  for (let i = 0; i < 100; i++) {
    const descriptor = await store.status(owner, id);
    if (descriptor.status !== "preparing") return descriptor;
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
  throw new Error("Producer did not finish");
}
async function collect(body: AsyncIterable<Uint8Array>) {
  const chunks = [];
  for await (const bytes of body) chunks.push(bytes);
  return Buffer.concat(chunks);
}

test("content type passes unchanged to the service authority", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("abc");
  for (const contentType of [
    "image/jpeg",
    "text/plain; charset=utf-8",
    "custom",
    "",
  ]) {
    const descriptor = await h.prepare(bytes);
    const observed = {
      ...binding(descriptor.transfer_id, "PUT", sha256(bytes)),
      content_type: contentType,
    };
    const uploaded = await h.store.receive(owner, observed, binary(bytes));
    assert.equal(uploaded.status, "ready");
    assert.deepEqual((h.checks.at(-1) as { observed: unknown }).observed, observed);
  }
});

test("disk staging: authorize before body, reject wrong session and bad bytes without advancing", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from([0, 255, 10]);
  const descriptor = await h.prepare(bytes);
  let touched = false;
  async function* source() {
    touched = true;
    yield bytes;
  }
  await assert.rejects(
    h.store.receive(
      { ...owner, denied: true },
      binding(descriptor.transfer_id, "PUT", descriptor.sha256!),
      source(),
    ),
    failure("permission_denied"),
  );
  assert.equal(touched, false);
  await assert.rejects(
    h.store.receive(
      { ...owner, session: "other" },
      binding(descriptor.transfer_id, "PUT", descriptor.sha256!),
      source(),
    ),
    failure("not_found"),
  );
  assert.equal(touched, false);
  await assert.rejects(
    h.store.receive(
      owner,
      binding(descriptor.transfer_id, "PUT", descriptor.sha256!),
      binary(Buffer.from([1, 2, 3])),
    ),
    failure("invalid_argument"),
  );
  assert.equal(
    (await h.store.status(owner, descriptor.transfer_id)).status,
    "reserved",
  );
  assert.ok(
    !(await readdir(h.directory)).some((name) => name.endsWith(".partial")),
  );
  const uploaded = await h.store.receive(
    owner,
    binding(descriptor.transfer_id, "PUT", descriptor.sha256!),
    binary(bytes),
  );
  assert.equal(uploaded.status, "ready");
  assert.equal(
    (await stat(join(h.directory, `${descriptor.transfer_id}.content`))).mode &
      0o777,
    0o600,
  );
  assert.equal((await stat(h.directory)).mode & 0o777, 0o700);
  assert.equal(
    (await stat(join(h.directory, "transfers.sqlite"))).mode & 0o777,
    0o600,
  );
});
test("disk staging: chunk receipts survive restart, exact retry succeeds and changed chunk conflicts", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.alloc(CHUNK_SIZE_BYTES + 1, 57);
  bytes[bytes.length - 1] = 255;
  const descriptor = await h.prepare(bytes);
  const id = descriptor.transfer_id;
  const first = bytes.subarray(0, CHUNK_SIZE_BYTES);
  const last = bytes.subarray(CHUNK_SIZE_BYTES);
  await h.store.receive(
    owner,
    binding(id, "PUT", sha256(first), "chunks/0"),
    binary(first),
  );
  await h.restart();
  await h.store.receive(
    owner,
    binding(id, "PUT", sha256(first), "chunks/0"),
    binary(first),
  );
  await assert.rejects(
    h.store.receive(
      owner,
      binding(id, "PUT", sha256(Buffer.from("different")), "chunks/0"),
      binary(Buffer.from("different")),
    ),
    failure("conflict"),
  );
  await assert.rejects(
    h.store.complete(owner, binding(id, "POST", EMPTY_SHA256, "complete")),
    failure("transfer_not_ready"),
  );
  await h.store.receive(
    owner,
    binding(id, "PUT", sha256(last), "chunks/1"),
    binary(last),
  );
  assert.equal(
    (
      await h.store.complete(
        owner,
        binding(id, "POST", EMPTY_SHA256, "complete"),
      )
    ).status,
    "ready",
  );
  assert.ok(
    (await readdir(h.directory)).every((name) => !name.includes(".chunk.")),
  );
  await h.restart();
  assert.equal(
    (
      await h.store.receive(
        owner,
        binding(id, "PUT", sha256(first), "chunks/0"),
        binary(first),
      )
    ).status,
    "ready",
  );
  assert.equal(
    (
      await h.store.complete(
        owner,
        binding(id, "POST", EMPTY_SHA256, "complete"),
      )
    ).status,
    "ready",
  );
  const outcome = await h.store.consumeUpload(
    owner,
    id,
    operation.id,
    { account: "synthetic" },
    async (reader) => {
      assert.deepEqual(await collect(reader.open()), bytes);
      return { outcome: "succeeded", receiptRef: "provider:synthetic" };
    },
  );
  assert.equal(outcome.outcome, "succeeded");
  assert.equal((await h.store.status(owner, id)).status, "consumed");
  assert.ok(!(await readdir(h.directory)).some((name) => name.includes(id)));
});
test("disk staging: whole-file completion detects independently mismatched reservation", async (t) => {
  const h = await harness(t);
  const reserved = Buffer.from([1, 2]);
  const descriptor = await h.prepare(reserved);
  const changed = Buffer.from([3, 4]);
  await h.store.receive(
    owner,
    binding(descriptor.transfer_id, "PUT", sha256(changed), "chunks/0"),
    binary(changed),
  );
  await assert.rejects(
    h.store.complete(
      owner,
      binding(descriptor.transfer_id, "POST", EMPTY_SHA256, "complete"),
    ),
    failure("invalid_argument"),
  );
  assert.equal(
    (await h.store.status(owner, descriptor.transfer_id)).status,
    "reserved",
  );
});
test("disk staging: generic consumer exception retains uncertain claim across restart", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("x");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    binary(bytes),
  );
  assert.equal(
    (
      await h.store.consumeUpload(
        owner,
        d.transfer_id,
        operation.id,
        { account: "synthetic" },
        async () => {
          throw new Error("after provider call");
        },
      )
    ).outcome,
    "uncertain",
  );
  await h.restart();
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "claimed");
  await assert.rejects(
    h.store.release(owner, d.transfer_id),
    failure("transfer_in_use"),
  );
  await assert.rejects(
    h.store.consumeUpload(
      owner,
      d.transfer_id,
      operation.id,
      { account: "synthetic" },
      async () => ({ outcome: "succeeded" }),
    ),
    failure("transfer_in_use"),
  );
});
test("disk staging: proven pre-effect failure restores ready, operation/context mismatch rejects", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("x");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    binary(bytes),
  );
  await assert.rejects(
    h.store.consumeUpload(
      owner,
      d.transfer_id,
      operation.id,
      { account: "different" },
      async () => ({ outcome: "succeeded" }),
    ),
    failure("not_found"),
  );
  assert.equal(
    (
      await h.store.consumeUpload(
        owner,
        d.transfer_id,
        operation.id,
        { account: "synthetic" },
        async () => ({ outcome: "before_effect_failure" }),
      )
    ).outcome,
    "before_effect_failure",
  );
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
});
test("disk staging: unknown download reserves maximum, finalizes actual hash and serves exact interval", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from([0, 255, 1, 2]);
  const d = await h.store.prepareDownload(
    owner,
    {
      operation: operation.id,
      context: { account: "synthetic" },
      filename: "download.bin",
      mimeType: "application/octet-stream",
    },
    () => binary(bytes),
  );
  const final = await ready(h.store, d.transfer_id);
  assert.equal(final.status, "ready");
  assert.equal(final.sha256, sha256(bytes));
  assert.equal(final.size_bytes, bytes.length);
  const download = await h.store.download(
    owner,
    binding(d.transfer_id, "GET", EMPTY_SHA256, "content?offset=1&length=2"),
  );
  assert.equal(download.sizeBytes, 2);
  assert.deepEqual(await collect(download.body), bytes.subarray(1, 3));
  await assert.rejects(
    h.store.download(
      owner,
      binding(d.transfer_id, "GET", EMPTY_SHA256, "content?offset=3&length=2"),
    ),
    failure("invalid_argument"),
  );
  await h.store.release(owner, d.transfer_id);
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "released");
});
test("disk staging: quotas include zero-byte handles and reservations release on cleanup", async (t) => {
  const h = await harness(t, {
    limits: { globalHandles: 1, sessionHandles: 1 },
  });
  const d = await h.prepare(Buffer.alloc(0));
  await assert.rejects(h.prepare(Buffer.alloc(0)), failure("quota_exceeded"));
  await h.store.release(owner, d.transfer_id);
  await h.prepare(Buffer.alloc(0));
});
test("disk staging: expiry rejects only after current authorization and cleans bytes", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("x");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    binary(bytes),
  );
  h.advance(1800);
  await assert.rejects(
    h.store.status({ ...owner, denied: true }, d.transfer_id),
    failure("permission_denied"),
  );
  await assert.rejects(
    h.store.status(owner, d.transfer_id),
    failure("transfer_expired"),
  );
  assert.ok(
    !(await readdir(h.directory)).some((name) => name.includes(d.transfer_id)),
  );
});
test("disk staging: crash recovery never promotes abandoned partials or receiving bytes", async (t) => {
  const h = await harness(t);
  const d = await h.prepare(Buffer.from("x"));
  await h.store.close();
  const db = new DatabaseSync(join(h.directory, "transfers.sqlite"));
  db.prepare("UPDATE transfers SET descriptor=? WHERE id=?").run(
    JSON.stringify({ ...d, status: "receiving" }),
    d.transfer_id,
  );
  db.close();
  await writeFile(join(h.directory, `${d.transfer_id}.content`), "unverified");
  await writeFile(
    join(
      h.directory,
      `${d.transfer_id}.00000000-0000-0000-0000-000000000000.partial`,
    ),
    "partial",
  );
  await h.restart();
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "reserved");
  assert.ok(
    !(await readdir(h.directory)).some((name) => name.includes(d.transfer_id)),
  );
});
test("disk staging: exclusive ownership prevents a second engine recovering active work", async (t) => {
  const h = await harness(t);
  await assert.rejects(TransferStore.create(h.options), failure("unavailable"));
  await h.prepare(Buffer.alloc(0));
});
test("disk staging: release cancels an unfinished producer without inventing a digest", async (t) => {
  const h = await harness(t);
  const d = await h.store.prepareDownload(
    owner,
    {
      operation: operation.id,
      context: { account: "synthetic" },
      filename: "download.bin",
      mimeType: "application/octet-stream",
    },
    async function* () {
      await new Promise(() => {});
      yield Buffer.from("never");
    },
  );
  await h.store.release(owner, d.transfer_id);
  const status = await h.store.status(owner, d.transfer_id);
  assert.equal(status.status, "released");
  assert.equal(status.sha256, null);
  assert.equal(status.size_bytes, null);
});

test("disk staging: concurrent preparations are bounded only by handle reservations", async (t) => {
  const h = await harness(t, { limits: { sessionHandles: 1 } });
  const input = {
    operation: operation.id,
    context: { account: "synthetic" },
    filename: "download.bin",
    mimeType: "application/octet-stream",
  };
  const producer = async function* () {
    await new Promise(() => {});
    yield Buffer.from("never");
  };
  const first = await h.store.prepareDownload(owner, input, producer);
  await assert.rejects(
    h.store.prepareDownload(owner, input, producer),
    failure("quota_exceeded"),
  );
  await h.store.release(owner, first.transfer_id);
});
test("disk staging: receiver lock rejects concurrent receive and release aborts blocked source", async (t) => {
  const h = await harness(t);
  const d = await h.prepare(Buffer.from("x"));
  let started!: () => void;
  const entered = new Promise<void>((resolve) => {
    started = resolve;
  });
  async function* blocked() {
    started();
    await new Promise(() => {});
    yield Buffer.from("x");
  }
  const receiving = h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    blocked(),
  );
  const rejection = assert.rejects(receiving, failure("unavailable"));
  await entered;
  await assert.rejects(
    h.store.receive(
      owner,
      binding(d.transfer_id, "PUT", d.sha256!),
      binary(Buffer.from("x")),
    ),
    failure("conflict"),
  );
  await h.store.release(owner, d.transfer_id);
  await rejection;
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "released");
  assert.ok(
    !(await readdir(h.directory)).some((name) => name.endsWith(".partial")),
  );
});
test("disk staging: authority outage is sanitized and unknown lookup authenticates identity only", async (t) => {
  const h = await harness(t);
  await assert.rejects(
    h.store.status(owner, "00112233-4455-6677-8899-aabbccddeeff"),
    failure("not_found"),
  );
  assert.deepEqual(h.checks.at(-1), { requirement: null, observed: undefined });
  const h2 = await harness(t, {
    authority: {
      async authorize() {
        throw new Error("credential=do-not-leak");
      },
    },
  });
  await assert.rejects(
    h2.prepare(Buffer.alloc(0)),
    (error) =>
      error instanceof TransferFailure &&
      error.code === "unavailable" &&
      !error.message.includes("credential"),
  );
});
test("disk staging: rejects insecure metadata and symlink parents without changing them", async (t) => {
  const h = await harness(t);
  await h.store.close();
  const { chmod, symlink } = await import("node:fs/promises");
  const path = join(h.directory, "transfers.sqlite");
  await chmod(path, 0o644);
  await assert.rejects(
    TransferStore.create(h.options),
    failure("invalid_argument"),
  );
  assert.equal((await stat(path)).mode & 0o777, 0o644);
  await chmod(path, 0o600);
  const target = await mkdtemp(join(tmpdir(), "nebartva-real-"));
  t.after(() => rm(target, { recursive: true, force: true }));
  const link = join(h.directory, "linked");
  await symlink(target, link);
  await assert.rejects(
    TransferStore.create({ ...h.options, directory: link }),
    failure("invalid_argument"),
  );
});

test("disk staging: interrupted ready retry preserves committed content across restart", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("committed");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    binary(bytes),
  );
  let started!: () => void;
  const entered = new Promise<void>((resolve) => {
    started = resolve;
  });
  async function* stalled() {
    started();
    await new Promise(() => {});
    yield bytes;
  }
  const retry = h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    stalled(),
  );
  const rejected = assert.rejects(retry, failure("unavailable"));
  await entered;
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
  await assert.rejects(
    h.store.consumeUpload(
      owner,
      d.transfer_id,
      operation.id,
      { account: "synthetic" },
      async () => ({ outcome: "succeeded" }),
    ),
    failure("transfer_in_use"),
  );
  await h.restart();
  await rejected;
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
  assert.equal(
    (
      await h.store.consumeUpload(
        owner,
        d.transfer_id,
        operation.id,
        { account: "synthetic" },
        async (reader) => {
          assert.deepEqual(await collect(reader.open()), bytes);
          return { outcome: "succeeded" };
        },
      )
    ).outcome,
    "succeeded",
  );
});

test("disk staging: service reconciliation requires fresh owner auth and never restores missing bytes", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("pending");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", d.sha256!),
    binary(bytes),
  );
  await h.store.consumeUpload(
    owner,
    d.transfer_id,
    operation.id,
    { account: "synthetic" },
    async () => ({ outcome: "uncertain" }),
  );
  await assert.rejects(
    h.store.reconcileUpload(
      { ...owner, denied: true },
      d.transfer_id,
      operation.id,
      { account: "synthetic" },
      { outcome: "succeeded" },
    ),
    failure("permission_denied"),
  );
  await assert.rejects(
    h.store.reconcileUpload(
      { ...owner, session: "another" },
      d.transfer_id,
      operation.id,
      { account: "synthetic" },
      { outcome: "succeeded" },
    ),
    failure("not_found"),
  );
  assert.equal(
    (
      await h.store.reconcileUpload(
        owner,
        d.transfer_id,
        operation.id,
        { account: "synthetic" },
        { outcome: "before_effect_failure" },
      )
    ).status,
    "ready",
  );
  await rm(join(h.directory, `${d.transfer_id}.content`));
  let invoked = false;
  assert.equal(
    (
      await h.store.consumeUpload(
        owner,
        d.transfer_id,
        operation.id,
        { account: "synthetic" },
        async () => {
          invoked = true;
          return { outcome: "succeeded" };
        },
      )
    ).outcome,
    "uncertain",
  );
  assert.equal(invoked, false);
  assert.equal(
    (
      await h.store.reconcileUpload(
        owner,
        d.transfer_id,
        operation.id,
        { account: "synthetic" },
        { outcome: "before_effect_failure" },
      )
    ).status,
    "failed",
  );
});

test("disk staging: GET rejects observed nonempty bytes after authority and closes source", async (t) => {
  const h = await harness(t);
  const d = await h.store.prepareDownload(
    owner,
    {
      operation: operation.id,
      context: { account: "synthetic" },
      filename: "x",
      mimeType: "application/octet-stream",
    },
    () => binary(Buffer.from("x")),
  );
  await ready(h.store, d.transfer_id);
  let closed = false;
  async function* body() {
    try {
      yield Buffer.from("unexpected");
    } finally {
      closed = true;
    }
  }
  await assert.rejects(
    h.store.download(
      owner,
      binding(d.transfer_id, "GET", EMPTY_SHA256),
      body(),
    ),
    failure("invalid_argument"),
  );
  assert.equal(closed, true);
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
});

test("upload callback leases close independent readers and cannot reopen after return", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("independent lease readers");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", sha256(bytes)),
    binary(bytes),
  );
  let retained!: import("../src/index.ts").UploadReader;
  let stream!: ReturnType<typeof import("node:fs").createReadStream>;
  await h.store.consumeUpload(
    owner,
    d.transfer_id,
    operation.id,
    { account: "synthetic" },
    async (reader) => {
      retained = reader;
      assert.deepEqual(await collect(reader.open()), bytes);
      assert.deepEqual(await collect(reader.open()), bytes);
      stream = reader.open() as typeof stream;
      return { outcome: "before_effect_failure" };
    },
  );
  assert.equal(retained.signal.aborted, true);
  assert.equal(stream.destroyed, true);
  assert.throws(() => retained.open(), failure("transfer_in_use"));
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
});

test("upload grant deadlines use millisecond precision and retain uncertain effects", async (t) => {
  const expires = 1793836801;
  const h = await harness(t, {
    now: () => expires * 1000 - 30,
    authority: {
      async authorize(request) {
        return {
          agentId: request.agent,
          sessionFingerprint: request.session,
          grantExpiresAt: expires,
        };
      },
    },
  });
  const bytes = Buffer.from("deadline fixture");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", sha256(bytes)),
    binary(bytes),
  );
  let retained!: import("../src/index.ts").UploadReader;
  const outcome = await h.store.consumeUpload(
    owner,
    d.transfer_id,
    operation.id,
    { account: "synthetic" },
    async (reader) => {
      retained = reader;
      await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(
          () => reject(new Error("grant deadline rounded into another second")),
          500,
        );
        reader.signal.addEventListener(
          "abort",
          () => {
            clearTimeout(timeout);
            resolve();
          },
          { once: true },
        );
      });
      assert.throws(() => reader.open(), failure("transfer_in_use"));
      return { outcome: "uncertain" };
    },
  );
  assert.equal(outcome.outcome, "uncertain");
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "claimed");
  assert.throws(() => retained.open(), failure("transfer_in_use"));
});

test("request cancellation revokes upload reads while explicit no-effect proof restores ready", async (t) => {
  const cancel = new AbortController();
  const h = await harness(t, { requestSignal: () => cancel.signal });
  const bytes = Buffer.from("request fixture");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", sha256(bytes)),
    binary(bytes),
  );
  const outcome = await h.store.consumeUpload(
    owner,
    d.transfer_id,
    operation.id,
    { account: "synthetic" },
    async (reader) => {
      assert.deepEqual(await collect(reader.open()), bytes);
      cancel.abort();
      assert.equal(reader.signal.aborted, true);
      assert.throws(() => reader.open(), failure("transfer_in_use"));
      return { outcome: "before_effect_failure" };
    },
  );
  assert.equal(outcome.outcome, "before_effect_failure");
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
  let called = false;
  await h.store.consumeUpload(
    owner,
    d.transfer_id,
    operation.id,
    { account: "synthetic" },
    async () => {
      called = true;
      return { outcome: "succeeded" };
    },
  );
  assert.equal(called, false);
  assert.equal((await h.store.status(owner, d.transfer_id)).status, "ready");
});

test("upload admission checks absolute clock before pending deadline timers run", async (t) => {
  const h = await harness(t);
  const bytes = Buffer.from("absolute admission");
  const d = await h.prepare(bytes);
  await h.store.receive(
    owner,
    binding(d.transfer_id, "PUT", sha256(bytes)),
    binary(bytes),
  );
  const outcome = await h.store.consumeUpload(
    owner,
    d.transfer_id,
    operation.id,
    { account: "synthetic" },
    async (reader) => {
      reader.admit();
      h.advance(601);
      assert.equal(reader.signal.aborted, false); // no event-loop turn or timer.
      assert.throws(() => reader.admit(), failure("transfer_in_use"));
      assert.equal(reader.signal.aborted, true);
      assert.throws(() => reader.open(), failure("transfer_in_use"));
      return { outcome: "before_effect_failure" };
    },
  );
  assert.equal(outcome.outcome, "before_effect_failure");
});
