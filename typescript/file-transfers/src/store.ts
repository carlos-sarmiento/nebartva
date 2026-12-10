import { z } from "zod";
import { DatabaseSync } from "node:sqlite";
import { randomUUID, createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import {
  mkdir,
  chmod,
  open,
  readdir,
  rename,
  unlink,
  lstat,
} from "node:fs/promises";
import { join, resolve, dirname, parse } from "node:path";
import {
  CHUNK_SIZE_BYTES,
  TRANSFER_TTL_SECONDS,
  EMPTY_SHA256,
  validateDescriptor,
  validateDigest,
  validateFilename,
  validateMimeType,
  validateOrigin,
  validatePrepareUpload,
  validateLifecycleInput,
  parseTransferRoute,
} from "./index.ts";
import type {
  TransferDescriptor,
  PrepareUploadInput,
  TransferError,
  TransferState,
} from "./index.ts";

export type JsonObject = { [key: string]: unknown };
export interface RequestBinding {
  method: "GET" | "PUT" | "POST";
  path_query: string;
  content_type: string;
  body_sha256: string;
  idempotency_key?: string;
}
/** Only a service-owned Nebartva adapter may construct this result. */
export interface VerifiedAccess {
  agentId: string;
  sessionFingerprint: string;
  /** Unix seconds the grant expires at; null is an approved standing grant. */
  grantExpiresAt: number | null;
}
export interface OperationResolution {
  context: JsonObject;
  authorization: JsonObject;
}
export interface Operation {
  id: string;
  upload: boolean;
  download: boolean;
  maxFileBytes: number;
  /** Strict JSON Schema shared by discovery and runtime context validation. */
  contextSchema: JsonObject;
  /** Reject unknown context fields and return the canonical domain selector. */
  resolve(context: JsonObject): OperationResolution;
}
export interface Authority<Request> {
  /**
   * Exactly one online Nebartva check per request. A null requirement means
   * identity-only authentication for an unknown transfer. For HTTP, verify the
   * observed binding against the attestation; never trust the claimed hash.
   * Return only Nebartva's verified principal/session and current grant expiry.
   */
  authorize(
    request: Request,
    requirement: JsonObject | null,
    binding?: RequestBinding,
  ): Promise<VerifiedAccess>;
}
export interface Limits {
  maxFileBytes: number;
  globalReservedBytes: number;
  sessionReservedBytes: number;
  globalHandles: number;
  sessionHandles: number;
}
export const DEFAULT_LIMITS: Readonly<Limits> = Object.freeze({
  maxFileBytes: 2147483648,
  globalReservedBytes: 34359738368,
  sessionReservedBytes: 8589934592,
  globalHandles: 256,
  sessionHandles: 64,
});
export interface StoreOptions<Request> {
  directory: string;
  serviceId: string;
  origin: string;
  operations: Operation[];
  authority: Authority<Request>;
  limits?: Partial<Limits>;
  access?: "read" | "read_write";
  /** Injectable clock is for deterministic validation; production uses Date.now. */
  now?: () => number;
  /** Trusted transport cancellation; never supplied by operation metadata. */
  requestSignal?: (request: Request) => AbortSignal | undefined;
}
interface RecordRow {
  id: string;
  descriptor: string;
  agent: string;
  session: string;
  operation: string;
  context: string;
  requirement: string;
  reserved: number;
  created: number;
  expires: number;
  receipt: string | null;
}
interface ChunkRow {
  idx: number;
  size: number;
  digest: string;
}
/** Keywords that change resolution scope or point elsewhere. */
const REFERENCE_KEYWORDS = ["$ref", "$dynamicRef", "$id", "$dynamicAnchor", "$anchor", "$recursiveRef", "$recursiveAnchor"];
/** The only messages the library sends: one fixed sentence per code, identical in every language. */
export const ERROR_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  invalid_argument: "Invalid argument",
  unauthenticated: "Unauthenticated",
  permission_denied: "Permission denied",
  not_found: "Not found",
  transfer_not_ready: "Transfer not ready",
  transfer_in_use: "Transfer in use",
  conflict: "Conflict",
  transfer_expired: "Transfer expired",
  too_large: "Too large",
  quota_exceeded: "Quota exceeded",
  unavailable: "Unavailable",
});
export class TransferFailure extends Error {
  readonly code: TransferError["code"];
  readonly status: number;
  readonly retryable: boolean;
  constructor(code: TransferError["code"], message: string) {
    super(message);
    this.name = "TransferFailure";
    this.code = code;
    this.status =
      (
        {
          invalid_argument: 400,
          unauthenticated: 401,
          permission_denied: 403,
          not_found: 404,
          transfer_not_ready: 409,
          transfer_in_use: 409,
          conflict: 409,
          transfer_expired: 410,
          too_large: 413,
          quota_exceeded: 429,
          unavailable: 503,
        } as Record<string, number>
      )[code] ?? 503;
    this.retryable = code === "quota_exceeded" || code === "unavailable";
  }
  /** The wire envelope: only the code survives, with its fixed message. */
  envelope(): { error: TransferError } {
    return {
      error: {
        code: this.code,
        message: ERROR_MESSAGES[this.code] ?? ERROR_MESSAGES.unavailable!,
        retryable: this.retryable,
      },
    };
  }
}
function fail(code: string, message: string): never {
  throw new TransferFailure(code, message);
}
function safeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}
function canonical(value: unknown): string {
  const normalize = (v: unknown): unknown => {
    if (v === null || typeof v === "string" || typeof v === "boolean") return v;
    if (typeof v === "number" && Number.isSafeInteger(v)) return v;
    if (Array.isArray(v)) return v.map(normalize);
    if (
      v &&
      typeof v === "object" &&
      Object.getPrototypeOf(v) === Object.prototype
    ) {
      return Object.fromEntries(
        Object.entries(v)
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([k, x]) => [k, normalize(x)]),
      );
    }
    fail("invalid_argument", "Context and authorization must be JSON values");
  };
  try {
    return JSON.stringify(normalize(value));
  } catch (error) {
    if (error instanceof TransferFailure) throw error;
    return fail("invalid_argument", "Invalid JSON context");
  }
}
function accessValid(access: VerifiedAccess, now: number): void {
  if (
    !access ||
    typeof access.agentId !== "string" ||
    !access.agentId ||
    typeof access.sessionFingerprint !== "string" ||
    !access.sessionFingerprint ||
    (access.grantExpiresAt !== null &&
      (!safeInteger(access.grantExpiresAt) || access.grantExpiresAt <= now))
  )
    fail("permission_denied", "Authorization unavailable or expired");
}
/** A body that must be empty is an invalid request, not an oversized one. */
async function emptyBody<T>(drain: Promise<T>): Promise<T> {
  try {
    return await drain;
  } catch (error) {
    if (error instanceof TransferFailure && error.code === "too_large")
      fail("invalid_argument", "Request body must be empty");
    throw error;
  }
}
/** The grant's deadline in Unix seconds; a standing grant has none. */
function grant(access: VerifiedAccess): number {
  return access.grantExpiresAt === null ? Infinity : access.grantExpiresAt;
}
async function remove(path: string): Promise<void> {
  try {
    await unlink(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}
export interface UploadReader {
  /** Revoked on grant expiry, request cancellation, store close, or callback end. */
  signal: AbortSignal;
  /** Check the authoritative absolute deadline immediately before native effects. */
  admit(): void;
  sizeBytes: number;
  sha256: string;
  open(): AsyncIterable<Uint8Array>;
}
export type ConsumeOutcome =
  | { outcome: "succeeded"; receiptRef?: string }
  | { outcome: "before_effect_failure" }
  | { outcome: "uncertain"; receiptRef?: string };

/** Persistent transport engine. Services supply authentication and domain effects. */
export class TransferStore<Request> {
  readonly options: StoreOptions<Request>;
  readonly limits: Limits;
  private readonly db: DatabaseSync;
  private readonly operations: Map<string, Operation>;
  private readonly controllers = new Map<string, AbortController>();
  private readonly requestControllers = new Set<AbortController>();
  private readonly producers = new Set<Promise<void>>();
  private readonly active = new Set<Promise<unknown>>();
  private timer: ReturnType<typeof setInterval> | undefined;
  private closed = false;
  private closing = false;
  private readonly ownership: DatabaseSync;
  private constructor(
    options: StoreOptions<Request>,
    db: DatabaseSync,
    ownership: DatabaseSync,
  ) {
    this.options = options;
    this.db = db;
    this.limits = { ...DEFAULT_LIMITS, ...options.limits };
    this.ownership = ownership;
    this.operations = new Map(options.operations.map((op) => [op.id, op]));
  }
  static async create<Request>(
    options: StoreOptions<Request>,
  ): Promise<TransferStore<Request>> {
    validateOrigin(options.origin);
    if (
      !options.serviceId ||
      !["read", "read_write"].includes(options.access ?? "read_write")
    )
      fail("invalid_argument", "Invalid service configuration");
    const limits = { ...DEFAULT_LIMITS, ...options.limits };
    for (const value of Object.values(limits))
      if (!safeInteger(value) || value < 1)
        fail("invalid_argument", "Invalid staging limit");
    if (
      limits.sessionReservedBytes > limits.globalReservedBytes ||
      limits.sessionHandles > limits.globalHandles ||
      limits.maxFileBytes > limits.sessionReservedBytes
    )
      fail("invalid_argument", "Invalid staging limit");
    const ids = new Set<string>();
    for (const op of options.operations) {
      if (
        !op.id ||
        ids.has(op.id) ||
        !safeInteger(op.maxFileBytes) ||
        op.maxFileBytes < 1 ||
        typeof op.resolve !== "function"
      )
        fail("invalid_argument", "Invalid operation registry");
      if (
        !op.contextSchema ||
        op.contextSchema.type !== "object" ||
        op.contextSchema.additionalProperties !== false
      )
        fail(
          "invalid_argument",
          "Operation context schema must be a strict object",
        );
      // Self-contained, so the schema embeds in the upload schema unchanged.
      const references = (value: unknown): boolean =>
        Array.isArray(value)
          ? value.some(references)
          : !!value &&
            typeof value === "object" &&
            (REFERENCE_KEYWORDS.some((key) => Object.hasOwn(value, key)) ||
              Object.values(value).some(references));
      if (references(op.contextSchema))
        fail("invalid_argument", "Operation context schema must be self-contained");
      try {
        z.fromJSONSchema(op.contextSchema);
      } catch {
        fail("invalid_argument", "Unsupported operation context schema");
      }
      ids.add(op.id);
    }
    options = { ...options, directory: resolve(options.directory) };
    const directory = options.directory;
    const uid = process.getuid?.();
    if (uid === undefined)
      fail("unavailable", "Staging requires POSIX filesystem ownership");
    let ancestor = dirname(directory);
    while (true) {
      const stat = await lstat(ancestor);
      if (
        !stat.isDirectory() ||
        stat.isSymbolicLink() ||
        (stat.uid !== 0 && stat.uid !== uid) ||
        ((stat.mode & 0o022) !== 0 &&
          !((stat.mode & 0o1000) !== 0 && stat.uid === 0))
      )
        fail("invalid_argument", "Unsafe staging parent directory");
      if (ancestor === parse(ancestor).root) break;
      ancestor = dirname(ancestor);
    }
    try {
      await mkdir(directory, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
    const stat = await lstat(directory);
    if (
      !stat.isDirectory() ||
      stat.isSymbolicLink() ||
      stat.uid !== uid ||
      (stat.mode & 0o077) !== 0
    )
      fail("invalid_argument", "Staging must be a private owned directory");
    const privateFile = async (path: string) => {
      try {
        const stat = await lstat(path);
        if (
          !stat.isFile() ||
          stat.isSymbolicLink() ||
          stat.uid !== uid ||
          (stat.mode & 0o077) !== 0
        )
          fail("invalid_argument", "Unsafe staging database or lock");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    };
    for (const name of await readdir(directory))
      if (/\.sqlite(?:-journal|-wal|-shm)?$/.test(name))
        await privateFile(join(directory, name));
    const lockPath = join(directory, "ownership.sqlite");
    await privateFile(lockPath);
    const lockFile = await open(lockPath, "a", 0o600);
    await lockFile.close();
    let ownership: DatabaseSync | undefined;
    try {
      ownership = new DatabaseSync(lockPath);
      ownership.exec("PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;");
    } catch {
      ownership?.close();
      fail("unavailable", "Staging store is already open");
    }
    let db: DatabaseSync | undefined;
    try {
      const dbPath = join(options.directory, "transfers.sqlite");
      try {
        const stat = await lstat(dbPath);
        if (!stat.isFile() || stat.isSymbolicLink())
          fail("invalid_argument", "Invalid metadata database");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      // Create metadata with private permissions before SQLite opens it.
      const fd = await open(dbPath, "a", 0o600);
      await fd.close();
      await chmod(dbPath, 0o600);
      db = new DatabaseSync(dbPath);
      db.exec(`PRAGMA journal_mode=DELETE; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY, descriptor TEXT NOT NULL, agent TEXT NOT NULL, session TEXT NOT NULL,
        operation TEXT NOT NULL, context TEXT NOT NULL, requirement TEXT NOT NULL,
        reserved INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, receipt TEXT);
      CREATE TABLE IF NOT EXISTS chunks (
        transfer_id TEXT NOT NULL REFERENCES transfers(id) ON DELETE CASCADE,
        idx INTEGER NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL,
        PRIMARY KEY(transfer_id,idx));`);
      const store = new TransferStore(options, db, ownership!);
      try {
        await store.recover();
        await store.cleanup();
        store.timer = setInterval(() => {
          void store.cleanup().catch(() => {
            /* Admission also fails closed on storage errors. */
          });
        }, 60000);
        store.timer.unref();
        return store;
      } catch (error) {
        throw error;
      }
    } catch (error) {
      db?.close();
      ownership!.close();
      throw error;
    }
  }
  private now(): number {
    return Math.floor((this.options.now?.() ?? Date.now()) / 1000);
  }
  private ensureOpen(): void {
    if (this.closed) fail("unavailable", "Transfer store is closed");
  }
  private tx<T>(work: () => T): T {
    this.ensureOpen();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const value = work();
      this.db.exec("COMMIT");
      return value;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }
  private row(id: string): RecordRow | undefined {
    return this.db
      .prepare("SELECT * FROM transfers WHERE id=?")
      .get(id) as unknown as RecordRow | undefined;
  }
  private descriptor(row: RecordRow): TransferDescriptor {
    return validateDescriptor(JSON.parse(row.descriptor), this.options.origin);
  }
  private save(
    row: RecordRow,
    descriptor: TransferDescriptor,
    reservation = row.reserved,
  ): void {
    validateDescriptor(descriptor, this.options.origin);
    this.db
      .prepare(
        "UPDATE transfers SET descriptor=?,reserved=?,receipt=? WHERE id=?",
      )
      .run(JSON.stringify(descriptor), reservation, row.receipt, row.id);
  }
  private file(id: string): string {
    return join(this.options.directory, `${id}.content`);
  }
  private chunk(id: string, index: number): string {
    return join(this.options.directory, `${id}.chunk.${index}`);
  }
  private async syncDirectory(): Promise<void> {
    const handle = await open(this.options.directory, "r");
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  }
  private chunks(id: string): ChunkRow[] {
    return this.db
      .prepare(
        "SELECT idx,size,digest FROM chunks WHERE transfer_id=? ORDER BY idx",
      )
      .all(id) as unknown as ChunkRow[];
  }
  private resolve(
    operation: string,
    context: JsonObject,
    direction: "upload" | "download",
  ): { op: Operation; resolution: OperationResolution; maximum: number } {
    const op = this.operations.get(operation);
    if (!op || !op[direction])
      fail("invalid_argument", "Unknown transfer operation");
    const parsed = z.fromJSONSchema(op.contextSchema).safeParse(context);
    if (!parsed.success) fail("invalid_argument", "Invalid operation context");
    const resolution = op.resolve(parsed.data as JsonObject);
    if (
      !resolution ||
      !resolution.context ||
      Array.isArray(resolution.context) ||
      !resolution.authorization ||
      Array.isArray(resolution.authorization)
    )
      fail(
        "invalid_argument",
        "Operation did not return canonical authorization",
      );
    canonical(resolution.context);
    canonical(resolution.authorization);
    return {
      op,
      resolution,
      maximum: Math.min(this.limits.maxFileBytes, op.maxFileBytes),
    };
  }
  private async callAuthority(
    request: Request,
    requirement: JsonObject | null,
    binding?: RequestBinding,
  ): Promise<VerifiedAccess> {
    try {
      return await this.options.authority.authorize(
        request,
        requirement,
        binding,
      );
    } catch (error) {
      if (error instanceof TransferFailure) throw error;
      return fail("unavailable", "Authorization service unavailable");
    }
  }
  async authenticate(request: Request): Promise<VerifiedAccess> {
    this.ensureOpen();
    const access = await this.callAuthority(request, null);
    accessValid(access, this.now());
    return access;
  }
  private async authorize(
    request: Request,
    row: RecordRow | undefined,
    binding?: RequestBinding,
    write = false,
  ): Promise<VerifiedAccess> {
    const verified = await this.callAuthority(
      request,
      row ? JSON.parse(row.requirement) : null,
      binding,
    );
    accessValid(verified, this.now());
    // A read registration refuses writes after authorization, before any
    // record detail.
    if (write && this.options.access === "read")
      fail("permission_denied", "Uploads disabled");
    if (
      !row ||
      verified.agentId !== row.agent ||
      verified.sessionFingerprint !== row.session
    )
      fail("not_found", "Transfer not found");
    return verified;
  }
  private async get(
    request: Request,
    id: string,
    binding?: RequestBinding,
    write = false,
  ): Promise<{
    row: RecordRow;
    access: VerifiedAccess;
    descriptor: TransferDescriptor;
  }> {
    this.ensureOpen();
    validateLifecycleInput({ transfer_id: id });
    const row = this.row(id);
    const access = await this.authorize(request, row, binding, write);
    // Admission also cleans up: a record an hour past its expiry is gone.
    await this.cleanup();
    // State can change while online authorization is pending; always reload.
    const fresh = this.row(id);
    if (!fresh) fail("not_found", "Transfer not found");
    if (fresh.expires <= this.now()) {
      await this.expire(fresh);
      fail("transfer_expired", "Transfer expired");
    }
    return { row: fresh, access, descriptor: this.descriptor(fresh) };
  }
  private reserve(
    access: VerifiedAccess,
    operation: string,
    resolution: OperationResolution,
    direction: "upload" | "download",
    filename: string,
    mimeType: string,
    size: number | null,
    digest: string | null,
    reservation: number,
  ): TransferDescriptor {
    accessValid(access, this.now());
    return this.tx(() => {
      const totals = this.db
        .prepare(
          "SELECT COALESCE(SUM(reserved),0) bytes, SUM(CASE WHEN reserved>0 OR json_extract(descriptor,'$.status') NOT IN ('consumed','released','expired','failed') THEN 1 ELSE 0 END) handles FROM transfers",
        )
        .get() as { bytes: number; handles: number };
      const own = this.db
        .prepare(
          "SELECT COALESCE(SUM(reserved),0) bytes, SUM(CASE WHEN reserved>0 OR json_extract(descriptor,'$.status') NOT IN ('consumed','released','expired','failed') THEN 1 ELSE 0 END) handles FROM transfers WHERE agent=? AND session=?",
        )
        .get(access.agentId, access.sessionFingerprint) as {
        bytes: number;
        handles: number;
      };
      if (
        reservation > this.limits.globalReservedBytes - totals.bytes ||
        reservation > this.limits.sessionReservedBytes - own.bytes ||
        totals.handles >= this.limits.globalHandles ||
        own.handles >= this.limits.sessionHandles
      )
        fail("quota_exceeded", "Staging capacity exhausted");
      const id = randomUUID();
      const created = this.now();
      const descriptor: TransferDescriptor = {
        transfer_id: id,
        service_id: this.options.serviceId,
        direction,
        status: direction === "upload" ? "reserved" : "preparing",
        filename,
        mime_type: mimeType,
        size_bytes: size,
        sha256: digest,
        expires_at: created + TRANSFER_TTL_SECONDS,
        url: `${this.options.origin}/mcp/transfers/${id}/content`,
        chunk_size_bytes: CHUNK_SIZE_BYTES,
      };
      validateDescriptor(descriptor, this.options.origin);
      this.db
        .prepare("INSERT INTO transfers VALUES (?,?,?,?,?,?,?,?,?,?,?)")
        .run(
          id,
          JSON.stringify(descriptor),
          access.agentId,
          access.sessionFingerprint,
          operation,
          canonical(resolution.context),
          canonical(resolution.authorization),
          reservation,
          created,
          descriptor.expires_at,
          null,
        );
      return descriptor;
    });
  }
  async prepareUpload(
    request: Request,
    input: PrepareUploadInput,
  ): Promise<TransferDescriptor> {
    this.ensureOpen();
    validatePrepareUpload(input);
    if ((this.options.access ?? "read_write") !== "read_write")
      fail("permission_denied", "Uploads disabled");
    const { resolution, maximum } = this.resolve(
      input.operation,
      input.context,
      "upload",
    );
    const access = await this.callAuthority(request, resolution.authorization);
    accessValid(access, this.now());
    if (input.size_bytes > maximum)
      fail("too_large", "File exceeds operation limit");
    await this.cleanup();
    return this.reserve(
      access,
      input.operation,
      resolution,
      "upload",
      input.filename,
      input.mime_type,
      input.size_bytes,
      input.sha256,
      input.size_bytes,
    );
  }
  async status(request: Request, id: string): Promise<TransferDescriptor> {
    const descriptor = (await this.get(request, id)).descriptor;
    if (this.options.access === "read" && descriptor.direction === "upload")
      fail("permission_denied", "Upload access disabled");
    return descriptor;
  }
  private async deleteBytes(id: string): Promise<void> {
    await remove(this.file(id));
    for (const chunk of this.chunks(id))
      await remove(this.chunk(id, chunk.idx));
    this.db.prepare("DELETE FROM chunks WHERE transfer_id=?").run(id);
  }
  async release(request: Request, id: string): Promise<{ released: true }> {
    const { row, descriptor } = await this.get(request, id);
    if (descriptor.status === "claimed")
      fail("transfer_in_use", "Transfer is claimed by a provider operation");
    if (this.options.access === "read" && descriptor.direction === "upload")
      fail("permission_denied", "Upload access disabled");
    if (["consumed", "released", "expired", "failed"].includes(descriptor.status))
      return { released: true };
    this.tx(() => {
      const fresh = this.row(id)!;
      const current = this.descriptor(fresh);
      if (current.status === "claimed")
        fail("transfer_in_use", "Transfer is claimed");
      const { error: ignored, ...rest } = current;
      this.save(
        fresh,
        { ...rest, status: "released" },
        this.controllers.has(id) ? fresh.reserved : 0,
      );
    });
    this.controllers.get(id)?.abort();
    await this.deleteBytes(row.id);
    return { released: true };
  }
  private controller(
    id: string,
    access: VerifiedAccess,
    expires: number,
  ): { signal: AbortSignal; abort: () => void; stop: () => void } {
    const controller = new AbortController();
    this.controllers.set(id, controller);
    if (this.closing) controller.abort();
    const now = this.options.now?.() ?? Date.now();
    const duration = Math.max(
      0,
      Math.min(
        300_000,
        grant(access) * 1000 - now,
        expires * 1000 - now,
      ),
    );
    if (duration <= 0) controller.abort();
    const timer = setTimeout(() => controller.abort(), duration);
    timer.unref();
    return {
      signal: controller.signal,
      abort: () => controller.abort(),
      stop: () => {
        clearTimeout(timer);
        if (this.controllers.get(id) === controller)
          this.controllers.delete(id);
      },
    };
  }
  private async streamToFile(
    source: AsyncIterable<Uint8Array>,
    path: string,
    maximum: number,
    signal: AbortSignal,
  ): Promise<{ size: number; digest: string }> {
    const handle = await open(path, "wx", 0o600);
    const hash = createHash("sha256");
    let size = 0;
    const iterator = source[Symbol.asyncIterator]();
    let interrupted: (() => void) | undefined;
    const aborted = new Promise<never>((_, reject) => {
      interrupted = () =>
        reject(
          new TransferFailure(
            "unavailable",
            "Transfer interrupted or deadline exceeded",
          ),
        );
      signal.addEventListener("abort", interrupted, { once: true });
      if (signal.aborted) interrupted();
    });
    try {
      while (true) {
        const next = await Promise.race([iterator.next(), aborted]);
        if (next.done) break;
        if (!(next.value instanceof Uint8Array))
          fail("invalid_argument", "Producer must yield binary bytes");
        if (next.value.length > maximum - size)
          fail("too_large", "Stream exceeds reserved size");
        size += next.value.length;
        hash.update(next.value);
        let written = 0;
        while (written < next.value.length) {
          const result = await handle.write(
            next.value,
            written,
            next.value.length - written,
          );
          if (!result.bytesWritten) fail("unavailable", "Staging write failed");
          written += result.bytesWritten;
        }
      }
      if (signal.aborted) fail("unavailable", "Transfer interrupted");
      await handle.sync();
      return { size, digest: hash.digest("base64url") };
    } finally {
      if (interrupted) signal.removeEventListener("abort", interrupted);
      await handle.close();
      // Do not block cleanup on an uncooperative upstream iterator.
      try {
        void Promise.resolve(iterator.return?.()).catch(() => {});
      } catch {
        /* Preserve the original stream error. */
      }
    }
  }
  private async verifyReadyRetry(
    row: RecordRow,
    access: VerifiedAccess,
    body: AsyncIterable<Uint8Array>,
    size: number,
    digest: string,
  ): Promise<TransferDescriptor> {
    if (this.controllers.has(row.id))
      fail("conflict", "Transfer already receiving bytes");
    const control = this.controller(row.id, access, row.expires);
    const partial = join(
      this.options.directory,
      `${row.id}.${randomUUID()}.partial`,
    );
    try {
      const result = await this.streamToFile(
        body,
        partial,
        size,
        control.signal,
      );
      if (result.size !== size || result.digest !== digest)
        fail(
          "invalid_argument",
          "Retry bytes do not match approved size and digest",
        );
      const fresh = this.row(row.id)!;
      if (control.signal.aborted || this.descriptor(fresh).status !== "ready")
        fail("conflict", "Transfer is no longer ready");
      return this.descriptor(fresh);
    } finally {
      control.stop();
      await remove(partial);
      const fresh = this.row(row.id);
      if (
        fresh &&
        ["released", "expired", "failed"].includes(
          this.descriptor(fresh).status,
        )
      ) {
        await this.deleteBytes(row.id);
        this.tx(() => this.save(fresh, this.descriptor(fresh), 0));
      }
    }
  }
  private track<T>(promise: Promise<T>): Promise<T> {
    this.active.add(promise);
    void promise.finally(() => this.active.delete(promise)).catch(() => {});
    return promise;
  }
  /**
   * Adapter-internal lookup of the SHA-256 reserved by prepareUpload. This is
   * service state, never a value read from a request; it binds a whole-file
   * PUT before authorization. Never expose it to a caller.
   */
  reservedUploadDigest(transferId: string): string | null {
    this.ensureOpen();
    validateLifecycleInput({ transfer_id: transferId });
    const row = this.row(transferId);
    if (!row) return null;
    const descriptor = this.descriptor(row);
    return descriptor.direction === "upload" ? descriptor.sha256 : null;
  }
  receive(
    request: Request,
    binding: RequestBinding,
    body: AsyncIterable<Uint8Array>,
  ): Promise<TransferDescriptor> {
    return this.track(this.receiveInternal(request, binding, body));
  }
  private async receiveInternal(
    request: Request,
    binding: RequestBinding,
    body: AsyncIterable<Uint8Array>,
  ): Promise<TransferDescriptor> {
    validateDigest(binding.body_sha256);
    const route = parseTransferRoute(binding.method, binding.path_query);
    if (binding.method !== "PUT")
      fail("invalid_argument", "Upload requires PUT");
    const { row, access, descriptor } = await this.get(
      request,
      route.transferId,
      binding,
      true,
    );
    if (descriptor.direction !== "upload")
      fail("invalid_argument", "Not an upload");
    const index = route.kind === "chunk" ? route.chunkIndex : undefined;
    const size = descriptor.size_bytes!;
    let expectedSize: number;
    if (index === undefined) {
      if (size > CHUNK_SIZE_BYTES)
        fail("too_large", "Whole uploads are limited to one chunk");
      expectedSize = size;
      if (binding.body_sha256 !== descriptor.sha256)
        fail("invalid_argument", "Body digest differs from reservation");
    } else {
      if (index >= Math.ceil(size / CHUNK_SIZE_BYTES))
        fail("invalid_argument", "Chunk index outside reservation");
      expectedSize = Math.min(
        CHUNK_SIZE_BYTES,
        size - index * CHUNK_SIZE_BYTES,
      );
    }
    const previous =
      index === undefined
        ? undefined
        : this.chunks(row.id).find((chunk) => chunk.idx === index);
    if (previous && previous.digest !== binding.body_sha256)
      fail("conflict", "Chunk already contains different bytes");
    if (descriptor.status === "ready") {
      if (index !== undefined && !previous)
        fail("conflict", "Completed upload is immutable");
      return this.verifyReadyRetry(
        row,
        access,
        body,
        expectedSize,
        binding.body_sha256,
      );
    }
    if (this.controllers.has(row.id))
      fail("conflict", "Transfer already receiving bytes");
    this.tx(() => {
      const fresh = this.row(row.id)!;
      const current = this.descriptor(fresh);
      if (!["reserved", "ready"].includes(current.status))
        fail(
          current.status === "claimed" ? "transfer_in_use" : "conflict",
          "Transfer cannot receive bytes",
        );
      if (current.status === "ready" && !previous && index !== undefined)
        fail("conflict", "Completed upload is immutable");
      this.save(fresh, { ...current, status: "receiving" });
    });
    const control = this.controller(row.id, access, row.expires);
    const partial = join(
      this.options.directory,
      `${row.id}.${randomUUID()}.partial`,
    );
    try {
      const received = await this.streamToFile(
        body,
        partial,
        expectedSize,
        control.signal,
      );
      if (
        received.size !== expectedSize ||
        received.digest !== binding.body_sha256
      )
        fail(
          "invalid_argument",
          "Uploaded bytes do not match approved size and digest",
        );
      if (
        control.signal.aborted ||
        this.descriptor(this.row(row.id)!).status !== "receiving"
      )
        fail("conflict", "Transfer no longer receiving");
      if (index === undefined) await rename(partial, this.file(row.id));
      else if (previous) await remove(partial);
      else await rename(partial, this.chunk(row.id, index));
      await this.syncDirectory();
      return this.tx(() => {
        const fresh = this.row(row.id)!;
        const current = this.descriptor(fresh);
        if (current.status !== "receiving")
          fail("conflict", "Transfer state changed during receipt");
        if (index !== undefined && !previous)
          this.db
            .prepare("INSERT INTO chunks VALUES (?,?,?,?)")
            .run(row.id, index, received.size, received.digest);
        const updated = {
          ...current,
          status: (index === undefined
            ? "ready"
            : descriptor.status === "ready"
              ? "ready"
              : "reserved") as TransferState,
        };
        this.save(fresh, updated);
        return updated;
      });
    } catch (error) {
      const fresh = this.row(row.id);
      if (fresh && this.descriptor(fresh).status === "receiving")
        this.tx(() =>
          this.save(fresh, {
            ...this.descriptor(fresh),
            status: descriptor.status,
          }),
        );
      throw error;
    } finally {
      control.stop();
      await remove(partial);
      const fresh = this.row(row.id);
      if (
        fresh &&
        ["released", "expired", "failed"].includes(
          this.descriptor(fresh).status,
        )
      ) {
        await this.deleteBytes(row.id);
        this.tx(() => this.save(fresh, this.descriptor(fresh), 0));
      }
    }
  }
  complete(
    request: Request,
    binding: RequestBinding,
    body?: AsyncIterable<Uint8Array>,
  ): Promise<TransferDescriptor> {
    return this.track(this.completeInternal(request, binding, body));
  }
  private async completeInternal(
    request: Request,
    binding: RequestBinding,
    body?: AsyncIterable<Uint8Array>,
  ): Promise<TransferDescriptor> {
    const route = parseTransferRoute(binding.method, binding.path_query);
    if (
      route.kind !== "complete" ||
      binding.method !== "POST" ||
      binding.body_sha256 !== EMPTY_SHA256
    )
      fail("invalid_argument", "Invalid completion request");
    const { row, access, descriptor } = await this.get(
      request,
      route.transferId,
      binding,
      true,
    );
    if (descriptor.direction !== "upload")
      fail("invalid_argument", "Not an upload");
    if (descriptor.status === "ready")
      return this.verifyReadyRetry(
        row,
        access,
        body ?? (async function* () {})(),
        0,
        EMPTY_SHA256,
      );
    if (this.controllers.has(row.id))
      fail("conflict", "Transfer already receiving bytes");
    this.tx(() => {
      const fresh = this.row(row.id)!;
      const current = this.descriptor(fresh);
      if (!["reserved", "ready"].includes(current.status))
        fail("conflict", "Transfer cannot complete");
      this.save(fresh, { ...current, status: "receiving" });
    });
    const control = this.controller(row.id, access, row.expires);
    const partial = join(
      this.options.directory,
      `${row.id}.${randomUUID()}.partial`,
    );
    const self = this;
    try {
      if (body) {
        await emptyBody(this.streamToFile(body, partial, 0, control.signal));
        await remove(partial);
      }
      {
        const chunks = this.chunks(row.id);
        const count = Math.ceil(descriptor.size_bytes! / CHUNK_SIZE_BYTES);
        if (
          chunks.length !== count ||
          chunks.some((chunk, index) => chunk.idx !== index)
        )
          fail("transfer_not_ready", "Not all chunks are present");
        async function* source() {
          for (const chunk of chunks)
            yield* createReadStream(self.chunk(row.id, chunk.idx));
        }
        const result = await this.streamToFile(
          source(),
          partial,
          descriptor.size_bytes!,
          control.signal,
        );
        if (
          result.size !== descriptor.size_bytes ||
          result.digest !== descriptor.sha256
        )
          fail(
            "invalid_argument",
            "Completed file does not match reserved size and digest",
          );
        if (
          control.signal.aborted ||
          this.descriptor(this.row(row.id)!).status !== "receiving"
        )
          fail("conflict", "Transfer no longer receiving");
        await rename(partial, this.file(row.id));
        await this.syncDirectory();
      }
      const ready = this.tx(() => {
        const fresh = this.row(row.id)!;
        const current = this.descriptor(fresh);
        if (control.signal.aborted || current.status !== "receiving")
          fail("conflict", "Transfer state changed during completion");
        const ready = { ...current, status: "ready" as const };
        this.save(fresh, ready);
        return ready;
      });
      // Retain digest receipts for retries, but release duplicate chunk bytes.
      for (const chunk of this.chunks(row.id))
        await remove(this.chunk(row.id, chunk.idx));
      await this.syncDirectory();
      return ready;
    } catch (error) {
      const fresh = this.row(row.id);
      if (fresh && this.descriptor(fresh).status === "receiving")
        this.tx(() =>
          this.save(fresh, {
            ...this.descriptor(fresh),
            status: descriptor.status,
          }),
        );
      throw error;
    } finally {
      control.stop();
      await remove(partial);
      const fresh = this.row(row.id);
      if (
        fresh &&
        ["released", "expired"].includes(this.descriptor(fresh).status)
      ) {
        await this.deleteBytes(row.id);
        this.tx(() => this.save(fresh, this.descriptor(fresh), 0));
      }
    }
  }
  async prepareDownload(
    request: Request,
    input: {
      operation: string;
      context: JsonObject;
      filename: string;
      mimeType: string;
    },
    producer: (signal: AbortSignal) => AsyncIterable<Uint8Array>,
  ): Promise<TransferDescriptor> {
    this.ensureOpen();
    validateFilename(input.filename);
    validateMimeType(input.mimeType);
    const { resolution, maximum } = this.resolve(
      input.operation,
      input.context,
      "download",
    );
    const access = await this.callAuthority(request, resolution.authorization);
    accessValid(access, this.now());
    await this.cleanup();
    // Preparations start at once and run concurrently, bounded only by the
    // handle and byte reservations; nothing is queued.
    const descriptor = this.reserve(
      access,
      input.operation,
      resolution,
      "download",
      input.filename,
      input.mimeType,
      null,
      null,
      maximum,
    );
    const id = descriptor.transfer_id;
    const control = this.controller(id, access, descriptor.expires_at);
    const partial = join(
      this.options.directory,
      `${id}.${randomUUID()}.partial`,
    );
    const task = (async () => {
      try {
        const result = await this.streamToFile(
          producer(control.signal),
          partial,
          maximum,
          control.signal,
        );
        const row = this.row(id)!;
        const current = this.descriptor(row);
        if (current.status !== "preparing" || control.signal.aborted) return;
        await rename(partial, this.file(id));
        await this.syncDirectory();
        this.tx(() => {
          const fresh = this.row(id)!;
          const current = this.descriptor(fresh);
          if (current.status !== "preparing")
            fail("conflict", "Preparation state changed");
          this.save(
            fresh,
            {
              ...current,
              status: "ready",
              size_bytes: result.size,
              sha256: result.digest,
            },
            result.size,
          );
        });
      } catch (error) {
        const failure =
          error instanceof TransferFailure
            ? error
            : new TransferFailure("unavailable", "Download preparation failed");
        const row = this.row(id);
        if (row && this.descriptor(row).status === "preparing")
          this.tx(() =>
            this.save(
              row,
              {
                ...this.descriptor(row),
                status: "failed",
                error: failure.envelope().error,
              },
              0,
            ),
          );
      } finally {
        control.stop();
        await remove(partial);
        const row = this.row(id);
        if (
          row &&
          ["released", "expired", "failed"].includes(
            this.descriptor(row).status,
          )
        ) {
          await this.deleteBytes(id);
          this.tx(() => this.save(row, this.descriptor(row), 0));
        }
      }
    })();
    this.producers.add(task);
    void task.finally(() => this.producers.delete(task)).catch(() => {});
    return descriptor;
  }
  download(
    request: Request,
    binding: RequestBinding,
    requestBody?: AsyncIterable<Uint8Array>,
  ) {
    return this.track(this.downloadInternal(request, binding, requestBody));
  }
  private async downloadInternal(
    request: Request,
    binding: RequestBinding,
    requestBody?: AsyncIterable<Uint8Array>,
  ): Promise<{
    descriptor: TransferDescriptor;
    sizeBytes: number;
    body: AsyncIterable<Uint8Array>;
  }> {
    const route = parseTransferRoute(binding.method, binding.path_query);
    if (
      binding.method !== "GET" ||
      binding.body_sha256 !== EMPTY_SHA256
    )
      fail("invalid_argument", "Invalid download request");
    const { row, access, descriptor } = await this.get(
      request,
      route.transferId,
      binding,
    );
    if (requestBody) {
      const partial = join(
        this.options.directory,
        `${row.id}.${randomUUID()}.partial`,
      );
      const deadline = Math.min(
        this.now() + 300,
        grant(access),
        row.expires,
      );
      const control = new AbortController();
      this.requestControllers.add(control);
      try {
        await emptyBody(this.streamToFile(
          requestBody,
          partial,
          0,
          AbortSignal.any([
            control.signal,
            AbortSignal.timeout(Math.max(0, (deadline - this.now()) * 1000)),
          ]),
        ));
      } finally {
        this.requestControllers.delete(control);
        await remove(partial);
      }
    }
    if (descriptor.direction !== "download")
      fail("invalid_argument", "Not a download");
    if (
      requestBody &&
      this.descriptor(this.row(row.id)!).status !== descriptor.status
    )
      fail("conflict", "Transfer state changed during request validation");
    if (descriptor.status === "preparing")
      fail("transfer_not_ready", "Download is preparing");
    if (descriptor.status !== "ready")
      fail("transfer_not_ready", "Download not available");
    const offset = route.offset ?? 0;
    const length = route.length ?? descriptor.size_bytes!;
    if (
      route.offset !== undefined &&
      (offset >= descriptor.size_bytes! ||
        length > descriptor.size_bytes! - offset)
    )
      fail("invalid_argument", "Invalid download interval");
    const maximumDeadline = Math.min(
      this.now() + 300,
      grant(access),
      row.expires,
    );
    const path = this.file(row.id);
    const self = this;
    async function* body() {
      // Request-level deadlines and release/expiry are rechecked while yielding.
      const signal = AbortSignal.timeout(
        Math.max(0, (maximumDeadline - self.now()) * 1000),
      );
      const source =
        length === 0
          ? null
          : createReadStream(path, {
              start: offset,
              end: offset + length - 1,
              signal,
            });
      if (!source) return;
      try {
        for await (const bytes of source) {
          if (
            self.now() >= maximumDeadline ||
            self.descriptor(self.row(row.id)!).status !== "ready"
          )
            fail("transfer_expired", "Download no longer available");
          yield bytes;
        }
      } finally {
        source.destroy();
      }
    }
    return { descriptor, sizeBytes: length, body: body() };
  }
  async consumeUpload(
    request: Request,
    id: string,
    operation: string,
    context: JsonObject,
    consumer: (reader: UploadReader) => Promise<ConsumeOutcome>,
  ): Promise<ConsumeOutcome> {
    if (this.closing) fail("unavailable", "Transfer store is closing");
    const pending = this.consumeUploadInner(
      request,
      id,
      operation,
      context,
      consumer,
    );
    this.active.add(pending);
    try {
      return await pending;
    } finally {
      this.active.delete(pending);
    }
  }
  private async consumeUploadInner(
    request: Request,
    id: string,
    operation: string,
    context: JsonObject,
    consumer: (reader: UploadReader) => Promise<ConsumeOutcome>,
  ): Promise<ConsumeOutcome> {
    if (this.options.access === "read")
      fail("permission_denied", "Upload consumption disabled");
    const { resolution } = this.resolve(operation, context, "upload");
    const { row, descriptor, access } = await this.get(request, id);
    if (
      row.operation !== operation ||
      row.context !== canonical(resolution.context) ||
      row.requirement !== canonical(resolution.authorization) ||
      descriptor.direction !== "upload"
    )
      fail("not_found", "Transfer does not match this operation");
    const requestSignal = this.options.requestSignal?.(request);
    this.tx(() => {
      const fresh = this.row(id)!;
      const current = this.descriptor(fresh);
      if (current.status === "claimed" || this.controllers.has(id))
        fail("transfer_in_use", "Provider outcome or byte receipt is pending");
      if (current.status !== "ready")
        fail("transfer_not_ready", "Upload is not ready");
      this.save(fresh, { ...current, status: "claimed" });
    });
    const control = this.controller(id, access, descriptor.expires_at);
    const signal = requestSignal
      ? AbortSignal.any([control.signal, requestSignal])
      : control.signal;
    const readers = new Set<ReturnType<typeof createReadStream>>();
    let live = true;
    const deadline = Math.min(
      (this.options.now?.() ?? Date.now()) + 300_000,
      grant(access) * 1000,
      descriptor.expires_at * 1000,
    );
    const admit = () => {
      if (
        !live ||
        signal.aborted ||
        (this.options.now?.() ?? Date.now()) >= deadline
      ) {
        control.abort();
        fail("transfer_in_use", "Upload callback lease expired");
      }
    };
    try {
      let outcome: ConsumeOutcome;
      try {
        const content = await lstat(this.file(id));
        if (
          !content.isFile() ||
          content.isSymbolicLink() ||
          content.size !== descriptor.size_bytes
        )
          return { outcome: "uncertain" };
        if (
          signal.aborted ||
          (this.options.now?.() ?? Date.now()) >= deadline
        ) {
          control.abort();
          outcome = { outcome: "before_effect_failure" };
        } else
          outcome = await consumer({
            signal,
            admit,
            sizeBytes: descriptor.size_bytes!,
            sha256: descriptor.sha256!,
            open: () => {
              admit();
              const reader = createReadStream(this.file(id), { signal });
              // A caller may retain an unopened iterator; revocation must still
              // close its descriptor without an unhandled stream error.
              reader.on("error", () => {});
              readers.add(reader);
              reader.once("close", () => readers.delete(reader));
              return reader;
            },
          });
      } catch {
        return { outcome: "uncertain" };
      } finally {
        live = false;
        control.abort();
        for (const reader of readers) reader.destroy();
      }
      if (
        !outcome ||
        !["succeeded", "before_effect_failure", "uncertain"].includes(
          outcome.outcome,
        )
      )
        return { outcome: "uncertain" };
      if (outcome.outcome === "uncertain") {
        if (outcome.receiptRef)
          this.db
            .prepare("UPDATE transfers SET receipt=? WHERE id=?")
            .run(outcome.receiptRef, id);
        return outcome;
      }
      let hasBytes = true;
      if (outcome.outcome === "before_effect_failure") {
        try {
          const content = await lstat(this.file(id));
          hasBytes =
            content.isFile() &&
            !content.isSymbolicLink() &&
            content.size === descriptor.size_bytes;
        } catch {
          hasBytes = false;
        }
      }
      this.tx(() => {
        const fresh = this.row(id)!;
        const current = this.descriptor(fresh);
        if (current.status !== "claimed")
          fail("transfer_in_use", "Claim no longer active");
        if (outcome.outcome === "succeeded") {
          fresh.receipt = outcome.receiptRef ?? null;
          this.save(fresh, { ...current, status: "consumed" }, 0);
        } else if (hasBytes) this.save(fresh, { ...current, status: "ready" });
        else
          this.save(
            fresh,
            {
              ...current,
              status: "failed",
              error: {
                code: "unavailable",
                message: "Staging bytes are unavailable",
                retryable: true,
              },
            },
            0,
          );
      });
      if (outcome.outcome === "succeeded" || !hasBytes)
        await this.deleteBytes(id);
      return outcome;
    } finally {
      control.stop();
    }
  }
  /** Service-only provider reconciliation; never exposed as a generic MCP tool. */
  async reconcileUpload(
    request: Request,
    id: string,
    operation: string,
    context: JsonObject,
    outcome: Exclude<ConsumeOutcome, { outcome: "uncertain" }>,
  ): Promise<TransferDescriptor> {
    if (this.options.access === "read")
      fail("permission_denied", "Upload reconciliation disabled");
    if (!["succeeded", "before_effect_failure"].includes(outcome.outcome))
      fail(
        "invalid_argument",
        "Reconciliation requires a proven provider outcome",
      );
    const { resolution } = this.resolve(operation, context, "upload");
    const { row, descriptor } = await this.get(request, id);
    if (
      row.operation !== operation ||
      row.context !== canonical(resolution.context) ||
      row.requirement !== canonical(resolution.authorization) ||
      descriptor.direction !== "upload"
    )
      fail("not_found", "Transfer does not match this operation");
    if (descriptor.status !== "claimed" || this.controllers.has(id))
      fail("conflict", "Only a pending provider claim can be reconciled");
    let hasBytes = false;
    if (outcome.outcome === "before_effect_failure") {
      try {
        const content = await lstat(this.file(id));
        hasBytes =
          content.isFile() &&
          !content.isSymbolicLink() &&
          content.size === descriptor.size_bytes;
      } catch {
        /* Missing staging bytes cannot be restored to ready. */
      }
    }
    const updated = this.tx(() => {
      const fresh = this.row(id)!;
      const current = this.descriptor(fresh);
      if (current.status !== "claimed")
        fail("conflict", "Claim is no longer pending");
      const next: TransferDescriptor =
        outcome.outcome === "succeeded"
          ? { ...current, status: "consumed" }
          : hasBytes
            ? { ...current, status: "ready" }
            : {
                ...current,
                status: "failed",
                error: {
                  code: "unavailable",
                  message: "Staging bytes are unavailable",
                  retryable: true,
                },
              };
      if (outcome.outcome === "succeeded")
        fresh.receipt = outcome.receiptRef ?? fresh.receipt;
      this.save(fresh, next, next.status === "ready" ? fresh.reserved : 0);
      return next;
    });
    if (updated.status !== "ready") await this.deleteBytes(id);
    return updated;
  }
  private async expire(row: RecordRow): Promise<void> {
    let changed = false;
    this.tx(() => {
      const fresh = this.row(row.id);
      if (!fresh) return;
      const descriptor = this.descriptor(fresh);
      if (
        ["consumed", "released", "expired", "failed"].includes(
          descriptor.status,
        )
      )
        return;
      this.save(
        fresh,
        { ...descriptor, status: "expired" },
        this.controllers.has(row.id) ? fresh.reserved : 0,
      );
      changed = true;
    });
    if (changed) {
      this.controllers.get(row.id)?.abort();
      await this.deleteBytes(row.id);
    }
  }
  async cleanup(): Promise<void> {
    this.ensureOpen();
    const now = this.now();
    const rows = this.db
      .prepare("SELECT * FROM transfers WHERE expires<=?")
      .all(now) as unknown as RecordRow[];
    for (const row of rows) {
      await this.expire(row);
      if (row.expires + 3600 <= now && !this.controllers.has(row.id))
        this.db.prepare("DELETE FROM transfers WHERE id=?").run(row.id);
    }
  }
  private async recover(): Promise<void> {
    const rows = this.db
      .prepare("SELECT * FROM transfers")
      .all() as unknown as RecordRow[];
    for (const row of rows) {
      const descriptor = this.descriptor(row);
      if (descriptor.status === "receiving") {
        await remove(this.file(row.id));
        this.tx(() => this.save(row, { ...descriptor, status: "reserved" }));
      } else if (descriptor.status === "preparing") {
        await remove(this.file(row.id));
        this.tx(() =>
          this.save(
            row,
            {
              ...descriptor,
              status: "failed",
              error: {
                code: "unavailable",
                message: "Download interrupted by service restart",
                retryable: true,
              },
            },
            0,
          ),
        );
      } else if (
        descriptor.direction === "upload" &&
        ["ready", "claimed"].includes(descriptor.status)
      ) {
        // A crash may occur after ready commits and before duplicate bytes are removed.
        for (const chunk of this.chunks(row.id))
          await remove(this.chunk(row.id, chunk.idx));
      } else if (
        ["consumed", "released", "expired", "failed"].includes(
          descriptor.status,
        )
      )
        await this.deleteBytes(row.id);
    }
    const known = new Set<string>(["transfers.sqlite"]);
    for (const row of this.db
      .prepare("SELECT * FROM transfers")
      .all() as unknown as RecordRow[]) {
      const descriptor = this.descriptor(row);
      if (["ready", "claimed"].includes(descriptor.status))
        known.add(`${row.id}.content`);
      for (const chunk of this.chunks(row.id))
        known.add(`${row.id}.chunk.${chunk.idx}`);
    }
    for (const filename of await readdir(this.options.directory)) {
      if (
        !known.has(filename) &&
        (/^[0-9a-f-]+\.[0-9a-f-]+\.partial$/.test(filename) ||
          /^[0-9a-f-]+\.(?:content|chunk\.\d+)$/.test(filename))
      )
        await remove(join(this.options.directory, filename));
    }
  }
  async close(): Promise<void> {
    if (this.closed) return;
    this.closing = true;
    clearInterval(this.timer);
    for (const control of this.controllers.values()) control.abort();
    for (const control of this.requestControllers) control.abort();
    await Promise.allSettled([...this.producers, ...this.active]);
    this.closed = true;
    this.db.close();
    this.ownership.close();
  }
}
