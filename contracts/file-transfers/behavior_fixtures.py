"""Behavior scenarios for fixtures/behavior.json; generate_fixtures.py writes them.

Every package runs these against its real MCP adapter, HTTP routes, and
service hooks with a fake authority and a frozen clock. Synthetic validation
only, never production captures or system-test evidence.
"""

import base64
import hashlib

NOW = 1900000000
ORIGIN = "https://files.example.test"
CHUNK = 8388608
TTL = 1800

def data(n, offset=0):
    return bytes((i + offset) % 256 for i in range(n))

def h(b):
    return base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()

def gen(n, offset=0):
    return {"generate": n, "offset": offset} if offset else {"generate": n}

EMPTY = h(b"")
CTX = {"account": "fixture"}
REQ_IMPORT = {"account": "fixture", "type": "fixture.import"}
REQ_EXPORT = {"account": "fixture", "type": "fixture.export"}
MESSAGES = {c: c.replace("_", " ").capitalize() for c in [
    "invalid_argument", "unauthenticated", "permission_denied", "not_found", "transfer_not_ready",
    "transfer_in_use", "conflict", "transfer_expired", "too_large", "quota_exceeded", "unavailable"]}
STATUS = {"invalid_argument": 400, "unauthenticated": 401, "permission_denied": 403, "not_found": 404,
          "transfer_not_ready": 409, "transfer_in_use": 409, "conflict": 409, "transfer_expired": 410,
          "too_large": 413, "quota_exceeded": 429, "unavailable": 503}

def env(code):
    return {"error": {"code": code, "message": MESSAGES[code], "retryable": code in ("quota_exceeded", "unavailable")}}

def desc(name, direction, status, filename="x.bin", mime="application/octet-stream", size=None, sha=None, created=NOW, error=None):
    d = {"transfer_id": "{%s}" % name, "service_id": "fixture-files", "direction": direction, "status": status,
         "filename": filename, "mime_type": mime, "size_bytes": size, "sha256": sha, "expires_at": created + TTL,
         "url": ORIGIN + "/mcp/transfers/{%s}/content" % name, "chunk_size_bytes": CHUNK}
    if error:
        d["error"] = env(error)["error"]
    return d

def prep_args(size, payload=None, **over):
    a = {"operation": "fixture.import", "context": dict(CTX), "filename": "x.bin",
         "mime_type": "application/octet-stream", "size_bytes": size, "sha256": h(payload if payload is not None else data(size))}
    a.update(over)
    return a

def prepare(name, size, payload=None, created=NOW, **over):
    p = payload if payload is not None else data(size)
    return {"tool": "files_prepare_upload", "arguments": prep_args(size, p, **over), "save": name,
            "expect": {"result": desc(name, "upload", "reserved", size=size, sha=h(p), created=created)}}

def tool(name, transfer, expect):
    return {"tool": name, "arguments": {"transfer_id": "{%s}" % transfer}, "expect": expect}

def status(transfer, expect):
    return tool("files_transfer_status", transfer, expect)

def ok_desc(d):
    return {"result": d}

def err(code):
    return {"error": env(code)}

def http(method, path, body=None, expect_status=200, json_body=None, headers=None, add=None, remove=None, expect_body=None, expect_headers=None):
    step = {"http": {"method": method, "path": path}}
    if body is not None:
        step["http"]["body"] = body
    if headers is not None:
        step["http"]["headers"] = headers
    if add:
        step["http"]["add_headers"] = add
    if remove:
        step["http"]["remove_headers"] = remove
    e = {"status": expect_status}
    if json_body is not None:
        e["json"] = json_body
    if expect_body is not None:
        e["body"] = expect_body
    if expect_headers is not None:
        e["headers"] = expect_headers
    step["expect"] = e
    return step

def herr(method, path, code, body=None, **kw):
    hd = {"cache-control": "no-store", "content-type": "application/json"}
    if code == "transfer_not_ready":
        hd["retry-after"] = "2"
    return http(method, path, body, STATUS[code], env(code), expect_headers=hd, **kw)

def content(t):
    return "/mcp/transfers/{%s}/content" % t

def chunk(t, i):
    return "/mcp/transfers/{%s}/chunks/%d" % (t, i)

def complete(t):
    return "/mcp/transfers/{%s}/complete" % t

UNKNOWN = "aaaaaaaa-0000-4000-8000-00000000000b"
A_DEFAULT = {"result": "allow", "agent": "agent-a", "session": "session-a", "grant_expires_in": 3600}

def authority(**kw):
    a = dict(A_DEFAULT)
    a.update(kw)
    return {"authority": a}

def calls(*items):
    return {"authority_calls": list(items)}

def binding(method, path, digest=EMPTY, content_type="application/octet-stream", idem=None):
    b = {"method": method, "path_query": path, "content_type": content_type, "body_sha256": digest}
    if idem is not None:
        b["idempotency_key"] = idem
    return b

DL_HEADERS = {"cache-control": "no-store", "content-type": "application/octet-stream", "x-content-type-options": "nosniff"}
JSON_HEADERS = {"cache-control": "no-store", "content-type": "application/json"}

cases = []
def case(name, steps, description=None, service=None):
    c = {"name": name, "steps": steps}
    if description:
        c["description"] = description
    if service:
        c["service"] = service
    cases.append(c)

three = data(3)
# --- metadata ---
case("capability-read-write", [{"capability": True, "expect": {"role": "resource", "upload": True, "download": True,
     "auth": "nebartva-request", "chunkSizeBytes": CHUNK, "maxFileBytes": 2147483648,
     "tools": {"prepareUpload": "files_prepare_upload", "status": "files_transfer_status", "release": "files_release_transfer"}}}])
case("capability-read", [{"capability": True, "expect": {"role": "resource", "upload": False, "download": True,
     "auth": "nebartva-request", "chunkSizeBytes": CHUNK, "maxFileBytes": 2147483648,
     "tools": {"status": "files_transfer_status", "release": "files_release_transfer"}}}], service={"access": "read"})
case("capability-configured-limit", [{"capability": True, "expect": {"role": "resource", "upload": True, "download": True,
     "auth": "nebartva-request", "chunkSizeBytes": CHUNK, "maxFileBytes": 1048576,
     "tools": {"prepareUpload": "files_prepare_upload", "status": "files_transfer_status", "release": "files_release_transfer"}}}],
     service={"limits": {"max_file_bytes": 1048576}})

# --- tool definitions ---
UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
LIFECYCLE = {"type": "object", "properties": {"transfer_id": {"type": "string", "pattern": UUID_PATTERN}},
             "required": ["transfer_id"], "additionalProperties": False}
CONTEXT_SCHEMA = {"type": "object", "properties": {"account": {"type": "string"}}, "required": ["account"], "additionalProperties": False}
def prepare_schema(maximum, operations):
    return {"type": "object",
            "properties": {"operation": {"type": "string", "enum": operations}, "context": {"type": "object"},
                           "filename": {"type": "string", "minLength": 1, "maxLength": 255}, "mime_type": {"type": "string"},
                           "size_bytes": {"type": "integer", "minimum": 0, "maximum": maximum},
                           "sha256": {"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}},
            "required": ["operation", "context", "filename", "mime_type", "size_bytes", "sha256"],
            "additionalProperties": False,
            "allOf": [{"if": {"properties": {"operation": {"const": op}}, "required": ["operation"]},
                       "then": {"properties": {"context": CONTEXT_SCHEMA}}} for op in operations]}
def tool_def(name, kind, description, schema, read_only, idempotent):
    return {"name": name, "description": description, "inputSchema": schema,
            "annotations": {"readOnlyHint": read_only, "destructiveHint": False, "idempotentHint": idempotent, "openWorldHint": False},
            "_meta": {"pw.oripoto/file-transfers": {"kind": kind}}}
PREPARE_TOOL = lambda maximum: tool_def("files_prepare_upload", "prepare-upload",
    "Reserve an authorized file upload for one domain operation. Hash the source with canonical unpadded base64url SHA-256, then run nebartva-http upload --metadata transfer.json --file source. The provider effect needs a separate consuming tool; file bytes never travel in MCP.",
    prepare_schema(maximum, ["fixture.import"]), False, False)
STATUS_TOOL = tool_def("files_transfer_status", "status",
    "Read the current state of a transfer owned by this verified agent session. Returns metadata only; bytes move with nebartva-http.",
    LIFECYCLE, True, True)
RELEASE_TOOL = tool_def("files_release_transfer", "release",
    "Release owned file staging. Never deletes provider content, and works for owned downloads through read-only access.",
    LIFECYCLE, False, True)
case("tools-read-write", [{"list_tools": True, "expect": {"tools": [PREPARE_TOOL(2147483648), STATUS_TOOL, RELEASE_TOOL]}}],
     description="Tool definitions, compared by name; a harness ignores a top-level $schema an SDK adds.")
case("tools-read", [{"list_tools": True, "expect": {"tools": [STATUS_TOOL, RELEASE_TOOL]}}], service={"access": "read"})
case("tools-configured-limit", [{"list_tools": True, "expect": {"tools": [PREPARE_TOOL(1048576), STATUS_TOOL, RELEASE_TOOL]}}],
     service={"limits": {"max_file_bytes": 1048576}})

# --- usage skill ---
USAGE = '# Nebartva file transfers\n\nMCP carries metadata and domain operations. Full-file bytes move over attested\nHTTPS directly between your machine and the resource service.\n\nFor uploads, call files_prepare_upload with the exact operation/context,\nfilename, media type, byte count and canonical unpadded base64url SHA-256.\nSave the descriptor as transfer.json and run:\n\n    nebartva-http upload --metadata transfer.json --file source\n\nThen call the consuming domain tool with transfer_id. Uploading performs no\nprovider effect. Never automatically retry an uncertain provider mutation.\n\nFor downloads, call the domain read/export tool and save result_transfer.\nPoll files_transfer_status while preparing, then run:\n\n    nebartva-http download --metadata transfer.json --file destination\n\nIt verifies the file, then releases the transfer itself. Call\nfiles_release_transfer only after downloading another way or with --keep, and\nfor an upload you abandon. Native previews remain supported; full files never\ntravel inside MCP arguments or results.\nToken clients add --auth ilekun --ilekun-url URL --ilekun-token-file PATH\n--server ALIAS. The private token file is sent only to Ilekun. Never publish\nsignatures or credentials. Local signing remains the default.\n'
case("usage-resource", [{"usage": True, "expect": {"uri": "skill://nebartva/file-transfers", "name": "file_transfers_usage",
     "mime_type": "text/markdown", "text": USAGE}}, calls()],
     description="The companion usage text, identical in every language; resources/read is protected by the host's MCP authentication, not the library.")

# --- construction ---
for label, limits, ok in [("defaults", {}, True), ("session-over-global-bytes", {"max_session_bytes": 5000, "max_reserved_bytes": 4000, "max_file_bytes": 1000}, False),
                          ("session-over-global-handles", {"max_session_handles": 9, "max_handles": 8}, False),
                          ("file-over-session-bytes", {"max_file_bytes": 5000, "max_session_bytes": 4000, "max_reserved_bytes": 8000}, False),
                          ("zero-handles", {"max_handles": 0}, False), ("zero-file-bytes", {"max_file_bytes": 0}, False)]:
    case("construct-limits-" + label, [{"construct": {"limits": limits}, "expect": {"ok": ok}}])
for label, schema, ok in [("strict", CONTEXT_SCHEMA, True),
                          ("not-strict", {"type": "object", "properties": {"account": {"type": "string"}}}, False),
                          ("not-object", {"type": "array", "additionalProperties": False}, False),
                          ("reference", {"type": "object", "additionalProperties": False, "$defs": {"a": {"type": "string"}}, "properties": {"account": {"$ref": "#/$defs/a"}}}, False),
                          ("nested-id", {"type": "object", "additionalProperties": False, "properties": {"account": {"type": "string", "$id": "x"}}}, False)]:
    case("construct-context-schema-" + label, [{"construct": {"context_schema": schema}, "expect": {"ok": ok}}])
case("construct-operation-limit-zero", [{"construct": {"operation_max_file_bytes": 0}, "expect": {"ok": False}}])

# --- canonical numbers ---
for label, value, ok in [("negative", -1, True), ("fraction", 1.5, False), ("unsafe", 9007199254740992, False)]:
    auth = {"fixture.import": dict(REQ_IMPORT, n=value), "fixture.export": REQ_EXPORT}
    if ok:
        steps = [{"tool": "files_prepare_upload", "arguments": prep_args(3), "save": "u"}, calls({"requirement": dict(REQ_IMPORT, n=value)})]
    else:
        steps = [{"tool": "files_prepare_upload", "arguments": prep_args(3), "expect": err("invalid_argument")}, calls()]
    case("canonical-number-" + label, steps, service={"authorization": auth},
         description="Resolved context and authorization numbers are integers within the JSON safe range.")

# --- prepare upload ---
case("prepare-upload", [prepare("u", 3), calls({"requirement": REQ_IMPORT})])
case("prepare-upload-standing-grant", [authority(grant_expires_in=None), prepare("u", 3)])
case("prepare-upload-zero-bytes", [prepare("u", 0, b"")])
case("prepare-upload-expired-grant", [authority(grant_expires_in=0), {"tool": "files_prepare_upload", "arguments": prep_args(3), "expect": err("permission_denied")}])
for label, over in [("hex-digest", {"sha256": hashlib.sha256(three).hexdigest()}),
                    ("padded-digest", {"sha256": h(three) + "="}),
                    ("filename-slash", {"filename": "a/b"}),
                    ("filename-dotdot", {"filename": ".."}),
                    ("filename-control", {"filename": "a\u0007b"}),
                    ("mime-parameters", {"mime_type": "text/plain; charset=utf-8"}),
                    ("negative-size", {"size_bytes": -1}),
                    ("unsafe-size", {"size_bytes": 9007199254740992}),
                    ("unknown-operation", {"operation": "fixture.other"}),
                    ("download-only-operation", {"operation": "fixture.export"}),
                    ("context-extra-field", {"context": {"account": "fixture", "extra": True}}),
                    ("context-rejected", {"context": {"account": "someone-else"}})]:
    case("prepare-upload-" + label, [{"tool": "files_prepare_upload", "arguments": prep_args(3, **over), "expect": err("invalid_argument")}, calls()],
         description="Refused before the authority is called.")
case("prepare-upload-extra-argument", [{"tool": "files_prepare_upload", "arguments": dict(prep_args(3), extra=1), "expect": err("invalid_argument")}, calls()])
case("prepare-upload-missing-argument", [{"tool": "files_prepare_upload", "arguments": {k: v for k, v in prep_args(3).items() if k != "filename"}, "expect": err("invalid_argument")}, calls()])
case("prepare-upload-over-operation-limit", [{"tool": "files_prepare_upload", "arguments": prep_args(1025, b"x" * 1025), "expect": err("too_large")}, calls({"requirement": REQ_IMPORT})],
     service={"operation_max_file_bytes": 1024}, description="The size limit is checked after authorization.")
for result, code in [("deny", "permission_denied"), ("unauthenticated", "unauthenticated"), ("fail", "unavailable")]:
    case("prepare-upload-authority-" + result, [authority(result=result), {"tool": "files_prepare_upload", "arguments": prep_args(3), "expect": err(code)}])
case("prepare-upload-session-handles", [prepare("u", 3), {"tool": "files_prepare_upload", "arguments": prep_args(3), "expect": err("quota_exceeded")}],
     service={"limits": {"max_session_handles": 1}})
case("prepare-upload-session-bytes", [prepare("u", 600, b"y" * 600), {"tool": "files_prepare_upload", "arguments": prep_args(600, b"y" * 600), "expect": err("quota_exceeded")}],
     service={"limits": {"max_file_bytes": 1000, "max_session_bytes": 1000, "max_reserved_bytes": 4000}})
case("prepare-upload-other-session-has-own-quota", [prepare("u", 3), authority(session="session-b"), prepare("v", 3)],
     service={"limits": {"max_session_handles": 1}})
case("prepare-upload-global-handles", [prepare("u", 3), authority(session="session-b"), {"tool": "files_prepare_upload", "arguments": prep_args(3), "expect": err("quota_exceeded")}],
     service={"limits": {"max_handles": 1, "max_session_handles": 1}})
case("prepare-upload-released-frees-quota", [prepare("u", 3), tool("files_release_transfer", "u", ok_desc({"released": True})), prepare("v", 3)],
     service={"limits": {"max_session_handles": 1}})
case("prepare-upload-consumed-frees-quota", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three))),
     {"consume": {"transfer": "u", "outcome": "succeeded"}}, prepare("v", 3)],
     service={"limits": {"max_session_handles": 1}}, description="A consumed upload is terminal and holds no handle.")
case("download-released-frees-quota", [{"export": {"size": 3}, "save": "d"}, {"settle": True}, {"export": {"size": 3}, "expect": err("quota_exceeded")},
     tool("files_release_transfer", "d", ok_desc({"released": True})), {"export": {"size": 3}, "save": "e"}],
     service={"limits": {"max_session_handles": 1}},
     description="A ready download holds its handle until it is released (nebartva-http releases after a verified download) or expires.")

# --- default limits ---
# 64 handles and 8 GiB per session, 256 handles and 32 GiB overall, 2 GiB per
# file.
# Uploads reserve their declared size at preparation, so these pin the defaults
# without moving bytes.
DEFAULT_SESSION_HANDLES, DEFAULT_HANDLES = 64, 256
GIB = 1024 ** 3
def session_label(i):
    return "session-a" if i == 0 else "session-%d" % i
def fill_handles(sessions):
    steps = []
    for s in range(sessions):
        steps.append(authority(session=session_label(s)))
        steps += [prepare("s%dh%d" % (s, i), 0, b"") for i in range(DEFAULT_SESSION_HANDLES)]
    return steps
case("default-session-handles", fill_handles(1) + [{"tool": "files_prepare_upload", "arguments": prep_args(0, b""), "expect": err("quota_exceeded")},
     authority(session="session-b"), prepare("other", 0, b"")],
     description="The default allows 64 open transfers per agent session: a multi-page view or several attachments, each held until released or expired.")
case("default-global-handles", fill_handles(DEFAULT_HANDLES // DEFAULT_SESSION_HANDLES)
     + [authority(session="session-last"), {"tool": "files_prepare_upload", "arguments": prep_args(0, b""), "expect": err("quota_exceeded")}],
     description="The default allows 256 open transfers in one service, four full sessions.")
def big(name):
    return prepare(name, 2 * GIB, b"")
case("default-session-bytes", [big("b%d" % i) for i in range(4)]
     + [{"tool": "files_prepare_upload", "arguments": prep_args(1, b"x"), "expect": err("quota_exceeded")}, authority(session="session-b"), prepare("other", 1, b"x")],
     service={"operation_max_file_bytes": 2 * GIB},
     description="The default reserves up to 8 GiB per session: four maximum-size (2 GiB) files.")
case("default-global-bytes", sum(([authority(session=session_label(s))] + [big("s%db%d" % (s, i)) for i in range(4)] for s in range(4)), [])
     + [authority(session="session-last"), {"tool": "files_prepare_upload", "arguments": prep_args(1, b"x"), "expect": err("quota_exceeded")}],
     service={"operation_max_file_bytes": 2 * GIB}, description="The default reserves up to 32 GiB in one service.")
case("default-file-bytes", [{"tool": "files_prepare_upload", "arguments": prep_args(2 * GIB + 1, b""), "expect": err("too_large")}, big("max")],
     service={"operation_max_file_bytes": 4 * GIB}, description="The default maximum file is 2 GiB; it caps a larger operation limit.")

# --- status and release ---
case("status-own", [prepare("u", 3), status("u", ok_desc(desc("u", "upload", "reserved", size=3, sha=h(three)))), calls({"requirement": REQ_IMPORT})])
case("status-other-session", [prepare("u", 3), authority(session="session-b"), status("u", err("not_found")), calls({"requirement": REQ_IMPORT})])
case("status-other-agent", [prepare("u", 3), authority(agent="agent-b"), status("u", err("not_found"))])
case("status-unknown", [{"tool": "files_transfer_status", "arguments": {"transfer_id": UNKNOWN}, "expect": err("not_found")}, calls({"requirement": None})],
     description="An unknown transfer still calls the authority, identity only.")
case("status-unknown-denied", [authority(result="deny"), {"tool": "files_transfer_status", "arguments": {"transfer_id": UNKNOWN}, "expect": err("permission_denied")}])
case("status-denied-before-lifecycle", [prepare("u", 3), {"advance": TTL + 1}, authority(result="deny"), status("u", err("permission_denied"))])
for label, value in [("uppercase", UNKNOWN.upper()), ("not-uuid", "transfer-1"), ("empty", "")]:
    case("status-invalid-id-" + label, [{"tool": "files_transfer_status", "arguments": {"transfer_id": value}, "expect": err("invalid_argument")}, calls()])
case("status-extra-argument", [{"tool": "files_transfer_status", "arguments": {"transfer_id": UNKNOWN, "x": 1}, "expect": err("invalid_argument")}, calls()])
case("status-expired", [prepare("u", 3), {"advance": TTL}, status("u", err("transfer_expired"))])
case("status-before-expiry", [prepare("u", 3), {"advance": TTL - 1}, status("u", ok_desc(desc("u", "upload", "reserved", size=3, sha=h(three))))])
case("status-expired-record-removed", [prepare("u", 3), {"advance": TTL + 3600}, status("u", err("not_found"))],
     description="Terminal records are kept until one hour after expiry.")
case("release", [prepare("u", 3), tool("files_release_transfer", "u", ok_desc({"released": True})),
     status("u", ok_desc(desc("u", "upload", "released", size=3, sha=h(three))))])
case("release-twice", [prepare("u", 3), tool("files_release_transfer", "u", ok_desc({"released": True})), tool("files_release_transfer", "u", ok_desc({"released": True}))])
case("release-other-session", [prepare("u", 3), authority(session="session-b"), tool("files_release_transfer", "u", err("not_found"))])
case("release-expired", [prepare("u", 3), {"advance": TTL}, tool("files_release_transfer", "u", err("transfer_expired"))])
case("release-unknown", [{"tool": "files_release_transfer", "arguments": {"transfer_id": UNKNOWN}, "expect": err("not_found")}])

# --- whole uploads ---
case("upload-whole", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three)), expect_headers=JSON_HEADERS),
     calls({"requirement": REQ_IMPORT, "binding": binding("PUT", content("u"), h(three))})],
     description="A whole-file PUT is bound to the reserved digest.")
case("upload-whole-zero-bytes", [prepare("u", 0, b""), http("PUT", content("u"), None, 200, desc("u", "upload", "ready", size=0, sha=EMPTY))])
case("upload-whole-different-bytes", [prepare("u", 3), herr("PUT", content("u"), "invalid_argument", gen(3, 1)),
     status("u", ok_desc(desc("u", "upload", "reserved", size=3, sha=h(three))))])
case("upload-whole-short-body", [prepare("u", 3), herr("PUT", content("u"), "invalid_argument", gen(2))])
case("upload-whole-long-body", [prepare("u", 3), herr("PUT", content("u"), "too_large", gen(4))])
case("upload-whole-twice", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three))),
     http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three)))],
     description="An identical retry of an accepted upload succeeds without changing it.")
case("upload-content-type-observed", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three)), add={"Content-Type": "text/plain"}),
     calls({"requirement": REQ_IMPORT, "binding": binding("PUT", content("u"), h(three), content_type="text/plain")})],
     description="Content-Type is passed to the authority as observed and not compared with the reserved type.")
case("upload-no-content-type", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three)), remove=["Content-Type"]),
     calls({"requirement": REQ_IMPORT, "binding": binding("PUT", content("u"), h(three), content_type="")})])
case("upload-idempotency-key", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three)), add={"Idempotency-Key": "op 1"}),
     calls({"requirement": REQ_IMPORT, "binding": binding("PUT", content("u"), h(three), idem="op 1")})])
case("upload-read-access", [herr("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, "permission_denied", gen(3))], service={"access": "read"},
     description="A read registration refuses uploads after authorization.")
case("upload-unknown-chunk", [herr("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, "not_found", gen(3)),
     calls({"requirement": None, "binding": binding("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, h(three))})],
     description="Unknown IDs are authenticated with the digest of the buffered body.")
case("upload-unknown-content", [herr("PUT", "/mcp/transfers/%s/content" % UNKNOWN, "not_found", gen(3)),
     calls({"requirement": None, "binding": binding("PUT", "/mcp/transfers/%s/content" % UNKNOWN, h(three))})])
case("upload-other-session", [prepare("u", 3), authority(session="session-b"), herr("PUT", content("u"), "not_found", gen(3))])
case("upload-expired", [prepare("u", 3), {"advance": TTL}, herr("PUT", content("u"), "transfer_expired", gen(3))])
case("upload-to-download", [{"export": {"size": 3}, "save": "d", "expect": {"result": desc("d", "download", "preparing", mime="text/plain", filename="export.txt")}},
     {"settle": True}, herr("PUT", content("d"), "invalid_argument", gen(3))])
for result, code in [("deny", "permission_denied"), ("unauthenticated", "unauthenticated"), ("fail", "unavailable")]:
    case("upload-authority-" + result, [prepare("u", 3), authority(result=result), herr("PUT", content("u"), code, gen(3))])

# --- request checks ---
P = "/mcp/transfers/%s/content" % UNKNOWN
case("http-missing-attestation", [herr("GET", P, "unauthenticated", remove=["Nebartva-Request"]), calls()])
case("http-empty-attestation", [herr("GET", P, "unauthenticated", add={"Nebartva-Request": ""}), calls()])
case("http-comma-attestation", [herr("GET", P, "unauthenticated", add={"Nebartva-Request": "a,b"}), calls()])
case("http-repeated-attestation", [herr("GET", P, "unauthenticated", headers=[["Nebartva-Request", "a"], ["Nebartva-Request", "b"]]), calls()])
for name in ["Authorization", "Proxy-Authorization", "Cookie", "Agent-Session"]:
    case("http-mixed-credential-" + name.lower(), [herr("GET", P, "unauthenticated", add={name: "x"}), calls()])
case("http-range", [herr("GET", P, "invalid_argument", add={"Range": "bytes=0-1"}), calls()])
case("http-credentials-before-route", [herr("GET", "/mcp/transfers/not-a-uuid/content", "unauthenticated", remove=["Nebartva-Request"])],
     description="Credential checks run before route checks.")
for label, method, path in [("unknown-query", "GET", P + "?x=1"), ("reordered-interval", "GET", P + "?length=1&offset=0"),
                            ("noncanonical-offset", "GET", P + "?offset=01&length=1"), ("zero-length", "GET", P + "?offset=0&length=0"),
                            ("put-query", "PUT", P + "?offset=0&length=1"), ("uppercase-id", "GET", P.upper().replace("/MCP/TRANSFERS/", "/mcp/transfers/").replace("/CONTENT", "/content")),
                            ("encoded", "GET", "/mcp/transfers/%s%%2Fcontent" % UNKNOWN), ("delete", "DELETE", P),
                            ("post-content", "POST", P), ("get-complete", "GET", "/mcp/transfers/%s/complete" % UNKNOWN),
                            ("chunk-leading-zero", "PUT", "/mcp/transfers/%s/chunks/01" % UNKNOWN),
                            ("complete-query", "POST", "/mcp/transfers/%s/complete?x" % UNKNOWN), ("extra-segment", "GET", P + "/x")]:
    case("http-route-" + label, [herr(method, path, "invalid_argument"), calls()])
case("http-duplicate-content-type", [herr("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, "invalid_argument", gen(3), headers=[["Nebartva-Request", "synthetic-attestation"], ["Content-Type", "a/b"], ["Content-Type", "c/d"]]), calls()])
case("http-comma-content-type", [herr("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, "invalid_argument", gen(3), add={"Content-Type": "a/b, c/d"}), calls()],
     description="A comma means repeated headers joined by the framework.")
case("http-comma-idempotency-key", [herr("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, "invalid_argument", gen(3), add={"Idempotency-Key": "a,b"}), calls()])
case("http-chunk-over-limit", [herr("PUT", "/mcp/transfers/%s/chunks/0" % UNKNOWN, "too_large", gen(CHUNK + 1)), calls()],
     description="A buffered body over one chunk is refused before authorization.")

# --- chunked uploads ---
big = CHUNK + 5
bigdata = data(big)
case("upload-chunked", [prepare("u", big, bigdata),
     http("PUT", chunk("u", 0), gen(CHUNK), 200, desc("u", "upload", "reserved", size=big, sha=h(bigdata))),
     calls({"requirement": REQ_IMPORT, "binding": binding("PUT", chunk("u", 0), h(data(CHUNK)))}),
     http("PUT", chunk("u", 1), gen(5, CHUNK), 200, desc("u", "upload", "reserved", size=big, sha=h(bigdata))),
     http("POST", complete("u"), None, 200, desc("u", "upload", "ready", size=big, sha=h(bigdata))),
     calls({"requirement": REQ_IMPORT, "binding": binding("POST", complete("u"))})])
case("upload-chunk-retry-identical", [prepare("u", big, bigdata), http("PUT", chunk("u", 1), gen(5, CHUNK), 200, desc("u", "upload", "reserved", size=big, sha=h(bigdata))),
     http("PUT", chunk("u", 1), gen(5, CHUNK), 200, desc("u", "upload", "reserved", size=big, sha=h(bigdata)))])
case("upload-chunk-retry-different", [prepare("u", big, bigdata), http("PUT", chunk("u", 1), gen(5, CHUNK), 200, desc("u", "upload", "reserved", size=big, sha=h(bigdata))),
     herr("PUT", chunk("u", 1), "conflict", gen(5, 7))])
case("upload-chunk-index-outside", [prepare("u", big, bigdata), herr("PUT", chunk("u", 2), "invalid_argument", gen(1))])
case("upload-chunk-wrong-size", [prepare("u", big, bigdata), herr("PUT", chunk("u", 1), "invalid_argument", gen(4, CHUNK))])
case("upload-complete-missing-chunk", [prepare("u", big, bigdata), http("PUT", chunk("u", 1), gen(5, CHUNK), 200, desc("u", "upload", "reserved", size=big, sha=h(bigdata))),
     herr("POST", complete("u"), "transfer_not_ready")])
case("upload-whole-over-one-chunk", [prepare("u", big, bigdata), herr("PUT", content("u"), "too_large", gen(big))],
     description="An upload larger than one chunk must use the chunk routes.")
case("upload-chunk-small-file", [prepare("u", 3), http("PUT", chunk("u", 0), gen(3), 200, desc("u", "upload", "reserved", size=3, sha=h(three))),
     http("POST", complete("u"), None, 200, desc("u", "upload", "ready", size=3, sha=h(three)))],
     description="A small file may also use one chunk and completion.")
case("upload-complete-wrong-digest", [prepare("u", 3, b"abc"), http("PUT", chunk("u", 0), {"utf8": "abd"}, 200, desc("u", "upload", "reserved", size=3, sha=h(b"abc"))),
     herr("POST", complete("u"), "invalid_argument")], description="Completion verifies the whole reserved digest.")
case("complete-ready", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three))),
     http("POST", complete("u"), None, 200, desc("u", "upload", "ready", size=3, sha=h(three)))],
     description="Completing a ready upload again is an idempotent success.")
case("complete-with-body", [prepare("u", 3), http("PUT", chunk("u", 0), gen(3), 200, desc("u", "upload", "reserved", size=3, sha=h(three))),
     herr("POST", complete("u"), "invalid_argument", gen(1))], description="Completion has an empty body; a body is bound to its digest and refused.")
case("release-failed-download", [{"export": {"size": 3, "fail": True}, "save": "d"}, {"settle": True},
     tool("files_release_transfer", "d", ok_desc({"released": True})),
     status("d", ok_desc(desc("d", "download", "failed", mime="text/plain", filename="export.txt", error="unavailable")))],
     description="Releasing a terminal transfer succeeds and leaves it unchanged.")
case("release-consumed", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three))),
     {"consume": {"transfer": "u", "outcome": "succeeded"}}, tool("files_release_transfer", "u", ok_desc({"released": True})),
     status("u", ok_desc(desc("u", "upload", "consumed", size=3, sha=h(three))))])

# --- downloads ---
case("download-prepare", [{"export": {"size": 3}, "save": "d", "expect": {"result": desc("d", "download", "preparing", mime="text/plain", filename="export.txt")}},
     calls({"requirement": REQ_EXPORT}), {"settle": True},
     status("d", ok_desc(desc("d", "download", "ready", mime="text/plain", filename="export.txt", size=3, sha=h(three))))],
     description="Preparation returns preparing and finalizes in the background.")
case("download-whole", [{"export": {"size": 3}, "save": "d"}, {"settle": True},
     http("GET", content("d"), None, 200, expect_body=gen(3), expect_headers=dict(DL_HEADERS, **{"content-length": "3"})),
     calls({"requirement": REQ_EXPORT, "binding": binding("GET", content("d"))})])
case("download-zero-bytes", [{"export": {"size": 0}, "save": "d"}, {"settle": True},
     http("GET", content("d"), None, 200, expect_body=gen(0), expect_headers=dict(DL_HEADERS, **{"content-length": "0"}))])
case("download-interval", [{"export": {"size": 10}, "save": "d"}, {"settle": True},
     http("GET", content("d") + "?offset=2&length=5", None, 200, expect_body=gen(5, 2), expect_headers=dict(DL_HEADERS, **{"content-length": "5"}))])
for label, query in [("offset-at-size", "?offset=10&length=1"), ("past-end", "?offset=5&length=6")]:
    case("download-interval-" + label, [{"export": {"size": 10}, "save": "d"}, {"settle": True}, herr("GET", content("d") + query, "invalid_argument")])
case("download-preparing", [{"export": {"size": 3, "hold": True}, "save": "d"}, herr("GET", content("d"), "transfer_not_ready")],
     description="hold keeps the producer from finishing until the case ends.")
case("download-of-upload", [prepare("u", 3), http("PUT", content("u"), gen(3), 200, desc("u", "upload", "ready", size=3, sha=h(three))),
     herr("GET", content("u"), "invalid_argument")])
case("download-failed-producer", [{"export": {"size": 3, "fail": True}, "save": "d"}, {"settle": True},
     status("d", ok_desc(desc("d", "download", "failed", mime="text/plain", filename="export.txt", error="unavailable"))),
     herr("GET", content("d"), "transfer_not_ready")], description="A failed preparation keeps unknown size and digest null.")
case("download-over-limit", [{"export": {"size": 1025}, "save": "d"}, {"settle": True},
     status("d", ok_desc(desc("d", "download", "failed", mime="text/plain", filename="export.txt", error="too_large")))],
     service={"operation_max_file_bytes": 1024})
case("download-read-access", [{"export": {"size": 3}, "save": "d"}, {"settle": True}, http("GET", content("d"), None, 200, expect_body=gen(3)),
     tool("files_release_transfer", "d", ok_desc({"released": True}))], service={"access": "read"},
     description="A read registration may download and release its own downloads.")
case("download-release-while-preparing", [{"export": {"size": 3, "hold": True}, "save": "d"}, tool("files_release_transfer", "d", ok_desc({"released": True})),
     status("d", ok_desc(desc("d", "download", "released", mime="text/plain", filename="export.txt")))],
     description="Releasing a preparing download stops it; size and digest stay null.")
case("download-released", [{"export": {"size": 3}, "save": "d"}, {"settle": True}, tool("files_release_transfer", "d", ok_desc({"released": True})),
     status("d", ok_desc(desc("d", "download", "released", mime="text/plain", filename="export.txt", size=3, sha=h(three)))),
     herr("GET", content("d"), "transfer_not_ready")])
case("download-expired", [{"export": {"size": 3}, "save": "d"}, {"settle": True}, {"advance": TTL}, herr("GET", content("d"), "transfer_expired")])
case("download-other-session", [{"export": {"size": 3}, "save": "d"}, {"settle": True}, authority(session="session-b"), herr("GET", content("d"), "not_found")])
many = 6
case("download-many-concurrent",
     [{"export": {"size": 3, "barrier": many}, "save": "d%d" % i} for i in range(many)] + [{"settle": True}]
     + [status("d%d" % i, ok_desc(desc("d%d" % i, "download", "ready", mime="text/plain", filename="export.txt", size=3, sha=h(three)))) for i in range(many)],
     description="Preparations start at once and run concurrently: each producer waits until all of them have started (barrier), so a library that queued or serialized them would never finish.")
case("download-concurrent-handle-limit",
     [{"export": {"size": 3, "hold": True}, "save": "d%d" % i} for i in range(3)] + [{"export": {"size": 3}, "expect": err("quota_exceeded")}],
     service={"limits": {"max_session_handles": 3}}, description="Concurrency is bounded only by the handle limit.")
case("download-concurrent-byte-limit",
     [{"export": {"size": 3, "hold": True}, "save": "d%d" % i} for i in range(2)] + [{"export": {"size": 3}, "expect": err("quota_exceeded")}],
     service={"operation_max_file_bytes": 1000, "limits": {"max_file_bytes": 1000, "max_session_bytes": 2500, "max_reserved_bytes": 10000}},
     description="A preparing download reserves the operation maximum; concurrency is bounded only by the byte limits.")
case("download-export-authority-deny", [authority(result="deny"), {"export": {"size": 3}, "expect": err("permission_denied")}])
case("download-export-invalid-context", [{"export": {"size": 3, "context": {"account": "other"}}, "expect": err("invalid_argument")}, calls()])

# --- consumption ---
def ready_upload(name="u"):
    return [prepare(name, 3), http("PUT", content(name), gen(3), 200, desc(name, "upload", "ready", size=3, sha=h(three)))]
case("consume-succeeded", ready_upload() + [{"consume": {"transfer": "u", "outcome": "succeeded"}, "expect": {"read": {"size_bytes": 3, "sha256": h(three)}}},
     calls({"requirement": REQ_IMPORT}), status("u", ok_desc(desc("u", "upload", "consumed", size=3, sha=h(three))))])
case("consume-before-effect-failure", ready_upload() + [{"consume": {"transfer": "u", "outcome": "before_effect_failure"}, "expect": {"read": {"size_bytes": 3, "sha256": h(three)}}},
     status("u", ok_desc(desc("u", "upload", "ready", size=3, sha=h(three))))], description="A proven pre-effect failure returns the upload to ready.")
case("consume-uncertain", ready_upload() + [{"consume": {"transfer": "u", "outcome": "uncertain"}, "expect": {"read": {"size_bytes": 3, "sha256": h(three)}}},
     status("u", ok_desc(desc("u", "upload", "claimed", size=3, sha=h(three)))),
     tool("files_release_transfer", "u", err("transfer_in_use")),
     {"reconcile": {"transfer": "u", "outcome": "succeeded"}, "expect": {"ok": True}},
     status("u", ok_desc(desc("u", "upload", "consumed", size=3, sha=h(three))))])
case("consume-uncertain-reconciled-failure", ready_upload() + [{"consume": {"transfer": "u", "outcome": "uncertain"}},
     {"reconcile": {"transfer": "u", "outcome": "before_effect_failure"}, "expect": {"ok": True}},
     status("u", ok_desc(desc("u", "upload", "ready", size=3, sha=h(three))))])
case("consume-twice", ready_upload() + [{"consume": {"transfer": "u", "outcome": "succeeded"}}, {"consume": {"transfer": "u", "outcome": "succeeded"}, "expect": err("transfer_not_ready")}])
case("consume-not-ready", [prepare("u", 3), {"consume": {"transfer": "u", "outcome": "succeeded"}, "expect": err("transfer_not_ready")}])
case("consume-other-context", ready_upload() + [{"consume": {"transfer": "u", "outcome": "succeeded", "context": {"account": "fixture", "note": "x"}}, "expect": err("invalid_argument")}])
case("consume-other-session", ready_upload() + [authority(session="session-b"), {"consume": {"transfer": "u", "outcome": "succeeded"}, "expect": err("not_found")}])
case("consume-unknown", [{"consume": {"transfer_id": UNKNOWN, "outcome": "succeeded"}, "expect": err("not_found")}])
case("consume-expired", ready_upload() + [{"advance": TTL}, {"consume": {"transfer": "u", "outcome": "succeeded"}, "expect": err("transfer_expired")}])
case("consume-read-access", [{"consume": {"transfer_id": UNKNOWN, "outcome": "succeeded"}, "expect": err("permission_denied")}], service={"access": "read"})
case("reconcile-not-claimed", ready_upload() + [{"reconcile": {"transfer": "u", "outcome": "succeeded"}, "expect": err("conflict")}])

def build():
    """The behavior.json document."""
    return {
        "provenance": "Synthetic file-transfer behavior scenarios; validation only, not production captures or system-test evidence.",
        "now": NOW,
        "service": {"service_id": "fixture-files", "origin": ORIGIN, "access": "read_write",
                    "operations": [{"id": "fixture.import", "upload": True, "download": False},
                                   {"id": "fixture.export", "upload": False, "download": True}],
                    "operation_max_file_bytes": 20000000,
                    "context_schema": {"type": "object", "properties": {"account": {"type": "string"}}, "required": ["account"], "additionalProperties": False},
                    "accepted_context": CTX, "authorization": {"fixture.import": REQ_IMPORT, "fixture.export": REQ_EXPORT},
                    "export": {"filename": "export.txt", "mime_type": "text/plain"}},
        "default_authority": A_DEFAULT,
        "default_headers": [["Nebartva-Request", "synthetic-attestation"], ["Content-Type", "application/octet-stream"]],
        "cases": cases,
    }


names = [c["name"] for c in cases]
assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
