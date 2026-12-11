#!/usr/bin/env python3
"""Unconfigured reference MCP bridge for SG Home USB. No generic shell surface.

Uses the existing SG device registry's fresh identity check for every Windows-host call.
Write request IDs are committed before dispatch. An uncertain request is polled,
never prepared or launched again. Content is not retained in this server's DB.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DEVICE = ""  # Configure privately after review.
HOST = ""  # Configure privately after review.
SID = ""  # Configure privately after review.
SERIAL = ""  # Configure privately after review.
USB_RESOURCE = "usb:" + SERIAL.lower()
BRIDGE = ""  # Configure privately after review.
WORKER = ""  # Configure privately after review.
WORKDIR = ""  # Configure privately after review.
INVOCATIONS = ""  # Configure privately after review.
REGISTRY_URL_RE = re.compile(r"\A(?!)\Z")  # Reject every URL until an exact route is reviewed.
# These are source-review gates, not a remotely supplied permission switch.
TEMPLATE_CONFIGURED = False
CONFIGURED_BIND_ADDRESSES = ("127.0.0.1",)
MAX_CONTENT = 65536
MAX_REQUEST = 512 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
REQUEST_RE = re.compile(r"^[A-Za-z0-9_-]{16,96}$")
SHA_RE = re.compile(r"^[a-fA-F0-9]{64}$")
JOB_RE = re.compile(r"^[a-f0-9]{32}$")
TERMINAL = {"verified", "failed", "indeterminate"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def request_hash(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def operation_id(request_id, suffix):
    return "sgusb_" + hashlib.sha256((request_id + ":" + suffix).encode()).hexdigest()[:40]


def observation_id(request_id, suffix):
    """The registry caches request receipts: observations must bypass that cache."""
    return operation_id(request_id, suffix + ":" + secrets.token_hex(16))


class BridgeError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def require(condition, code, message):
    if not condition:
        raise BridgeError(code, message)


def require_template_configuration():
    require(TEMPLATE_CONFIGURED is True, "unconfigured_template",
            "Reference source is disabled; complete and review the private configuration first")
    pins = (DEVICE, HOST, SID, SERIAL, BRIDGE, WORKER, WORKDIR, INVOCATIONS)
    require(all(isinstance(value, str) and value.strip() for value in pins),
            "unconfigured_template", "All target identity and protected-path pins are required")
    require(re.fullmatch(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+", SID) is not None,
            "invalid_configuration", "Configure one exact Windows user SID")
    require(all(re.match(r"^[A-Za-z]:\\", value) and "'" not in value and
                not any(ord(c) < 32 for c in value)
                for value in (BRIDGE, WORKER, WORKDIR, INVOCATIONS)),
            "invalid_configuration", "Protected Windows paths must be explicit local paths")
    require(REGISTRY_URL_RE.pattern != r"\A(?!)\Z", "unconfigured_template",
            "The exact authenticated registry route has not been configured")


def linux_path(value):
    require(isinstance(value, str), "invalid_path", "path must be a string")
    require(value.startswith("/") and len(value.encode("utf-8")) <= 4096,
            "invalid_path", "path must be an absolute Linux path of at most 4096 UTF-8 bytes")
    require(not any(ord(c) < 32 for c in value) and "\\" not in value and ":" not in value,
            "invalid_path", "control characters, backslashes and Windows path syntax are not allowed")
    require(value == "/" or all(p not in ("", ".", "..") for p in value[1:].split("/")),
            "invalid_path", "use one canonical absolute Linux path without traversal or empty components")
    return value


def bounded_int(value, maximum, label):
    require(type(value) is int and 1 <= value <= maximum, "invalid_argument",
            "%s must be an integer in 1..%s" % (label, maximum))
    return value


def normalize(name, arguments):
    require(isinstance(arguments, dict), "invalid_argument", "arguments must be an object")
    actions = {"sg_home_usb_status": "status", "sg_home_usb_list": "list",
               "sg_home_usb_read": "read", "sg_home_usb_write_text": "write_text"}
    require(name in actions, "unknown_tool", "unknown SG Home USB tool")
    action = actions[name]
    permitted = {"status": {"request_id"}, "list": {"path", "limit"},
                 "read": {"path", "max_bytes"},
                 "write_text": {"path", "content", "expected_sha256", "request_id"}}
    require(not set(arguments) - permitted[action], "invalid_argument", "unexpected argument")
    result = {"schema": 1, "action": action}
    if action == "status":
        if "request_id" in arguments:
            rid = arguments["request_id"]
            require(isinstance(rid, str) and REQUEST_RE.fullmatch(rid), "invalid_request_id",
                    "request_id must be 16..96 letters, digits, underscores or hyphens")
            result["request_id"] = rid
        return result
    require("path" in arguments or action == "list", "invalid_path", "path is required")
    result["path"] = linux_path(arguments.get("path", "/"))
    if action == "list":
        result["limit"] = bounded_int(arguments.get("limit", 100), 200, "limit")
    elif action == "read":
        result["max_bytes"] = bounded_int(arguments.get("max_bytes", MAX_CONTENT), MAX_CONTENT, "max_bytes")
    else:
        require(result["path"] != "/", "invalid_path", "a regular file path is required")
        content = arguments.get("content")
        require(isinstance(content, str), "invalid_content", "content must be UTF-8 text")
        require(len(content.encode("utf-8")) <= MAX_CONTENT, "content_too_large", "UTF-8 content exceeds 65536 bytes")
        digest = arguments.get("expected_sha256")
        require(isinstance(digest, str) and SHA_RE.fullmatch(digest), "invalid_sha256",
                "expected_sha256 of the existing file is required")
        rid = arguments.get("request_id")
        require(isinstance(rid, str) and REQUEST_RE.fullmatch(rid), "invalid_request_id",
                "request_id must be 16..96 letters, digits, underscores or hyphens")
        result.update(content=content, expected_sha256=digest.lower(), request_id=rid)
    return result


def schema(properties, required=()):
    return {"type": "object", "properties": properties,
            "required": list(required), "additionalProperties": False}


PATH_SCHEMA = {"type": "string", "description": "Absolute path inside the pinned USB Linux root; no host paths or traversal."}
REQUEST_SCHEMA = {"type": "string", "pattern": REQUEST_RE.pattern,
                  "description": "Stable write ID. Reuse it only for identical content. A repeated ID polls; it never launches again."}
TOOLS = [
    {"name": "sg_home_usb_status", "description": "Read pinned SG Home USB status, or poll one durable write by request_id. Reports pending and indeterminate states honestly.",
     "inputSchema": schema({"request_id": REQUEST_SCHEMA}),
     "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
    {"name": "sg_home_usb_list", "description": "List at most 200 entries inside the pinned SG Home USB Linux root, using the protected read-only reader.",
     "inputSchema": schema({"path": PATH_SCHEMA, "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 100}}),
     "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
    {"name": "sg_home_usb_read", "description": "Read at most 65536 bytes from a file inside the pinned SG Home USB Linux root. Does not execute file contents.",
     "inputSchema": schema({"path": PATH_SCHEMA, "max_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_CONTENT, "default": MAX_CONTENT}}, ("path",)),
     "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}},
    {"name": "sg_home_usb_write_text", "description": "Replace one existing regular UTF-8 file on the exact SG Home USB with SHA256 compare-and-swap, private recovery backup, durable isolated Linux write worker and verified readback. No create/delete. Returns a request receipt; poll status until verified. Unknown or indeterminate outcomes are never retried automatically.",
     "inputSchema": schema({"path": PATH_SCHEMA, "content": {"type": "string", "maxLength": MAX_CONTENT},
                            "expected_sha256": {"type": "string", "pattern": SHA_RE.pattern}, "request_id": REQUEST_SCHEMA},
                           ("path", "content", "expected_sha256", "request_id")),
     "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False}},
]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BridgeError("registry_redirect", "registry redirects are not allowed")


def decode_mcp(result):
    require(isinstance(result, dict), "invalid_rpc_response", "MCP result is not an object")
    require(not result.get("isError"), "remote_tool_error", "the identity-checked Windows host tool returned an error")
    if "content" not in result:
        return result
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured
    texts = [x.get("text", "") for x in result.get("content", []) if isinstance(x, dict) and x.get("type") == "text"]
    require(len(texts) == 1, "invalid_rpc_response", "expected one bounded JSON tool result")
    try:
        data = json.loads(texts[0])
    except (ValueError, TypeError):
        raise BridgeError("invalid_rpc_response", "tool response was not a JSON object")
    require(isinstance(data, dict), "invalid_rpc_response", "tool response was not an object")
    return data


def decode_admin_output(value):
    """Accept known admin-run JSON/output envelopes, never scan arbitrary prose."""
    current = value
    for unused in range(5):
        if isinstance(current, str):
            try:
                current = json.loads(current.strip())
            except ValueError:
                raise BridgeError("bridge_output_invalid", "bridge did not return exactly one JSON object")
            continue
        require(isinstance(current, dict), "bridge_output_invalid", "bridge output is not an object")
        if current.get("schema") == 1 and "invocation_id" in current and "response" in current:
            return current
        if "ok" in current and ("result" in current or "error" in current):
            return current
        require(current.get("exit_code", current.get("returncode", 0)) in (0, None),
                "bridge_command_failed", "the bridge command returned a nonzero exit code")
        if "stdout" in current:
            current = current["stdout"]
        elif "output" in current:
            current = current["output"]
        elif "content" in current:
            current = decode_mcp(current)
        elif isinstance(current.get("result"), (dict, str)):
            current = current["result"]
        else:
            raise BridgeError("bridge_output_invalid", "unrecognized admin output envelope")
    raise BridgeError("bridge_output_invalid", "too many admin output envelope layers")


class Registry:
    def __init__(self, url=None):
        require_template_configuration()
        if url is None:
            credential = os.environ.get("SG_HOME_USB_REGISTRY_URL_FILE")
            runtime_directory = None
            if not credential:
                directory = os.environ.get("CREDENTIALS_DIRECTORY")
                require(bool(directory), "invalid_configuration", "private registry credential is required")
                runtime_directory = Path(directory)
                credential = str(Path(directory) / "registry_url")
            try:
                source = Path(credential).lstat()
                private_file = stat.S_ISREG(source.st_mode) and stat.S_IMODE(source.st_mode) == 0o600
                trusted_systemd = False
                if runtime_directory is not None:
                    parent = runtime_directory.lstat()
                    trusted_systemd = (
                        Path(credential).parent == runtime_directory and
                        stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and parent.st_gid == 0 and
                        parent.st_mode & 0o027 == 0 and  # No group write or any other access.
                        stat.S_ISREG(source.st_mode) and source.st_uid == 0 and source.st_gid == 0 and
                        stat.S_IMODE(source.st_mode) in (0o400, 0o440))
                require(private_file or trusted_systemd, "invalid_configuration",
                        "registry credential permissions do not match a private file or trusted systemd credential")
                with open(credential, "rb") as file:
                    raw = file.read(2049)
                require(len(raw) <= 2048, "invalid_configuration", "registry credential exceeds its size limit")
                url = raw.decode("utf-8", "strict").strip()
            except (OSError, UnicodeError):
                raise BridgeError("invalid_configuration", "private registry credential could not be loaded")
        require(isinstance(url, str) and REGISTRY_URL_RE.fullmatch(url), "invalid_configuration",
                "registry credential must name the exact reviewed authenticated registry route")
        self.url = url
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, tool, arguments, request_id):
        payload = {"jsonrpc": "2.0", "id": secrets.token_hex(8), "method": "tools/call",
                   "params": {"name": "sg_device_call", "arguments": {
                       "device_id": DEVICE, "service": "admin", "tool": tool,
                       "arguments": arguments, "request_id": request_id}}}
        req = urllib.request.Request(self.url, data=canonical(payload), method="POST",
                                     headers={"Content-Type": "application/json", "Connection": "close"})
        with self.opener.open(req, timeout=190) as response:
            raw = response.read(MAX_RESPONSE + 1)
        require(len(raw) <= MAX_RESPONSE, "response_too_large", "registry response exceeded bounded limit")
        data = json.loads(raw)
        require(isinstance(data, dict) and "error" not in data and "result" in data,
                "registry_error", "registry refused the call or returned an invalid JSON-RPC result")
        return decode_mcp(data["result"])


class Store:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "requests.sqlite3"
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS requests (request_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL, state TEXT NOT NULL, terminal INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL)")
        os.chmod(self.path, 0o600)

    def connect(self):
        db = sqlite3.connect(str(self.path), timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def row(row):
        if row is None:
            return None
        result = dict(row)
        result["data"] = json.loads(result["data"])
        return result

    def get(self, request_id):
        with self.connect() as db:
            return self.row(db.execute("SELECT * FROM requests WHERE request_id=?", (request_id,)).fetchone())

    def reserve(self, payload):
        rid, digest, now = payload["request_id"], request_hash(payload), time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = self.row(db.execute("SELECT * FROM requests WHERE request_id=?", (rid,)).fetchone())
            if existing:
                require(existing["request_sha256"] == digest, "request_id_conflict", "this request_id was used for different content")
                return existing, False
            blocking = db.execute("SELECT request_id,state FROM requests WHERE terminal=0 OR state='indeterminate' LIMIT 1").fetchone()
            require(blocking is None, "usb_write_busy", "another write is outstanding or requires manual reconciliation")
            data = {"path": payload["path"], "expected_sha256": payload["expected_sha256"],
                    "content_sha256": hashlib.sha256(payload["content"].encode("utf-8")).hexdigest(),
                    "content_bytes": len(payload["content"].encode("utf-8")), "leases": {}, "launch_attempted": False}
            db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?)", (rid, digest, "reserved", 0,
                       json.dumps(data), now, now))
        return self.get(rid), True

    def update(self, request_id, state=None, terminal=None, **fields):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = self.row(db.execute("SELECT * FROM requests WHERE request_id=?", (request_id,)).fetchone())
            require(row is not None, "missing_receipt", "request receipt is missing")
            data = row["data"]
            data.update(fields)
            db.execute("UPDATE requests SET state=?,terminal=?,data=?,updated=? WHERE request_id=?",
                       (state if state is not None else row["state"], int(terminal) if terminal is not None else row["terminal"],
                        json.dumps(data), time.time(), request_id))
        return self.get(request_id)

    def outstanding(self):
        with self.connect() as db:
            return [self.row(r) for r in db.execute("SELECT * FROM requests WHERE terminal=0 OR state='indeterminate' ORDER BY created")]

    def blocks_filesystem_access(self):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM requests WHERE terminal=0 OR state='indeterminate' LIMIT 1").fetchone() is not None


class Backend:
    def __init__(self, store, registry, bridge_sha256="", worker_sha256=""):
        self.store, self.registry = store, registry
        self.bridge_hash = bridge_sha256.lower()
        self.worker_hash = worker_sha256.lower()
        self.write_lock = threading.Lock()
        self.refresh_lock = threading.Lock()
        self.stop = threading.Event()

    def lease(self, rid, resource):
        owner = "sg-home-usb:" + rid
        result = self.registry.call("agent_coordination", {"action": "acquire", "owner": owner,
                                    "resource": resource, "task": "Scoped SG Home USB operation", "ttl_seconds": 900},
                                    operation_id(rid, "lease:" + resource))
        require(result.get("conflict") is not True, "lease_conflict", "the exact resource is currently owned by another operation")
        lease = result.get("lease", {})
        require(result.get("ok") is True and not result.get("conflict") and
                lease.get("owner") == owner and lease.get("resource") == resource and
                isinstance(lease.get("token"), str) and lease["token"],
                "lease_unavailable", "the exact laptop resource lease could not be acquired")
        return {"owner": owner, "resource": resource, "token": lease["token"]}

    def lease_action(self, rid, lease, action):
        args = dict(lease, action=action)
        if action == "heartbeat":
            args["ttl_seconds"] = 900
        make_id = observation_id if action == "heartbeat" else operation_id
        result = self.registry.call("agent_coordination", args, make_id(rid, action + ":" + lease["resource"]))
        require(result.get("ok") is True, "lease_operation_failed", "exact resource lease operation failed")
        return result

    @staticmethod
    def staging_command(invocation_id, payload_bytes, payload_sha):
        """Inspectable fixed-path file transfer only; never invokes any script."""
        directory = INVOCATIONS + "\\" + invocation_id
        path = directory + r"\input.json"
        encoded = base64.b64encode(payload_bytes).decode("ascii")
        return ("$ErrorActionPreference='Stop'; "
                "[void][IO.Directory]::CreateDirectory('" + directory + "'); "
                "if(([IO.File]::GetAttributes('" + directory + "') -band [IO.FileAttributes]::ReparsePoint) -ne 0)"
                "{throw 'Invocation directory is a reparse point'}; "
                "if([IO.File]::Exists('" + path + "')){"
                "if(([IO.File]::GetAttributes('" + path + "') -band [IO.FileAttributes]::ReparsePoint) -ne 0)"
                "{throw 'Invocation input is a reparse point'}; "
                "if((Get-FileHash -LiteralPath '" + path + "' -Algorithm SHA256).Hash -ne '" + payload_sha + "')"
                "{throw 'Immutable invocation input hash mismatch'}"
                "}else{[IO.File]::WriteAllBytes('" + path + "',[Convert]::FromBase64String('" + encoded + "'))}; "
                "if((Get-FileHash -LiteralPath '" + path + "' -Algorithm SHA256).Hash -ne '" + payload_sha + "')"
                "{throw 'Staged invocation input hash mismatch'}; "
                "[ordered]@{ok=$true;result=[ordered]@{schema=1;invocation_id='" + invocation_id +
                "';request_sha256='" + payload_sha + "';staged=$true;bytes=" + str(len(payload_bytes)) +
                "}}|ConvertTo-Json -Compress -Depth 4")

    @staticmethod
    def output_command(invocation_id):
        path = INVOCATIONS + "\\" + invocation_id + r"\output.json"
        return ("$ErrorActionPreference='Stop'; "
                "if(-not [IO.File]::Exists('" + path + "')){throw 'Invocation output is missing'}; "
                "if(([IO.File]::GetAttributes('" + path + "') -band [IO.FileAttributes]::ReparsePoint) -ne 0)"
                "{throw 'Invocation output is a reparse point'}; "
                "if((Get-Item -LiteralPath '" + path + "').Length -gt " + str(MAX_RESPONSE) + ")"
                "{throw 'Invocation output exceeds the limit'}; "
                "[IO.File]::ReadAllText('" + path + "')")

    def invoke(self, payload, lease, timeout=60):
        """Launch the pinned bridge with the broker's purpose-built task tool."""
        require(SHA_RE.fullmatch(self.bridge_hash), "bridge_not_configured", "installed bridge SHA256 has not been configured")
        is_prepare = payload["action"] == "write_text"
        rid = payload.get("request_id") or secrets.token_hex(16)
        invocation_id = (hashlib.sha256((rid + ":bridge-prepare").encode()).hexdigest()[:32]
                         if is_prepare else secrets.token_hex(16))
        payload_bytes = canonical(payload)
        payload_sha = hashlib.sha256(payload_bytes).hexdigest()
        launch_id = "sgusb_read_" + invocation_id
        invocation_rid = "invocation_" + invocation_id
        directory = INVOCATIONS + "\\" + invocation_id
        resources = []
        launch_attempted, process_completed = False, False
        try:
            files = self.lease(invocation_rid, "file:" + directory.replace("\\", "/").lower())
            resources.append(files)
            task = self.lease(invocation_rid, "scheduled-task:sg-durable-" + launch_id)
            resources.append(task)
            stage_args = {"command": self.staging_command(invocation_id, payload_bytes, payload_sha),
                          "capture": True, "timeout": 30, "coord_owner": files["owner"],
                          "coord_resource": files["resource"], "coord_token": files["token"]}
            staged = decode_admin_output(self.registry.call("admin_run", stage_args,
                                         operation_id(invocation_rid, "stage-input")))
            staged_result = staged.get("result", {})
            require(staged.get("ok") is True and isinstance(staged_result, dict) and
                    type(staged_result.get("schema")) is int and staged_result.get("schema") == 1 and staged_result.get("staged") is True and
                    staged_result.get("invocation_id") == invocation_id and
                    staged_result.get("request_sha256") == payload_sha and
                    staged_result.get("bytes") == len(payload_bytes),
                    "invocation_stage_invalid", "protected input staging receipt did not match")
            launch = {"request_id": launch_id, "kind": "powershell_script", "path": BRIDGE,
                      "sha256": self.bridge_hash, "working_directory": WORKDIR,
                      "arguments": ["-InvocationId", invocation_id, "-RequestSHA256", payload_sha],
                      "expected_hostname": HOST, "expected_user_sid": SID,
                      "coord_owner": task["owner"], "coord_resource": task["resource"],
                      "coord_token": task["token"], "run_level": "highest", "show_window": False,
                      "max_runtime_seconds": 0}
            if is_prepare:
                self.store.update(rid, bridge_invocation={"invocation_id": invocation_id,
                                  "request_sha256": payload_sha, "launch_request_id": launch_id,
                                  "launch_attempted": True, "process_completed": False,
                                  "leases": resources})
            launch_attempted = True
            launched = self.registry.call("admin_launch_durable", launch,
                                          operation_id(invocation_rid, "bridge-launch"))
            require(launched.get("ok") is True, "bridge_launch_uncertain", "bridge durable launch was not confirmed")
            deadline = time.monotonic() + max(60, min(timeout, 120))
            while time.monotonic() < deadline:
                durable = self.registry.call("admin_durable_status", {
                    "request_id": launch_id, "expected_hostname": HOST, "expected_user_sid": SID},
                    observation_id(invocation_rid, "bridge-status"))
                receipt = durable.get("process_receipt", {})
                if (durable.get("ok") is True and durable.get("process_alive") is False and
                        isinstance(receipt, dict) and type(receipt.get("exit_code")) is int):
                    process_completed = True
                    require(receipt["exit_code"] == 0, "bridge_command_failed",
                            "bridge process exited with failure; its result was not accepted")
                    break
                if self.stop.wait(0.25):
                    raise BridgeError("bridge_wait_interrupted", "bridge wait ended without process completion proof")
            require(process_completed, "bridge_timeout", "bridge process completion was not proven; it was not relaunched")
            output_args = {"command": self.output_command(invocation_id), "capture": True, "timeout": 30,
                           "coord_owner": files["owner"], "coord_resource": files["resource"],
                           "coord_token": files["token"]}
            envelope = decode_admin_output(self.registry.call("admin_run", output_args,
                                           observation_id(invocation_rid, "read-output")))
            require(type(envelope.get("schema")) is int and envelope.get("schema") == 1 and envelope.get("invocation_id") == invocation_id and
                    envelope.get("request_sha256") == payload_sha and
                    envelope.get("operation") == payload["action"],
                    "invocation_identity_mismatch", "bridge output invocation identity did not match")
            response = envelope.get("response")
            require(isinstance(response, dict) and type(response.get("ok")) is bool and
                    ((response["ok"] and isinstance(response.get("result"), dict)) or
                     (not response["ok"] and isinstance(response.get("error"), dict))),
                    "bridge_output_invalid", "bridge output did not contain a well-formed operation response")
            return response
        except Exception as exc:
            # Used by a short read's outer lease; an uncertain reader must not
            # overlap a subsequent write. No exception triggers a relaunch.
            try:
                exc.safe_release = process_completed or not launch_attempted
            except Exception:
                pass
            raise
        finally:
            if process_completed or not launch_attempted:
                for owned in reversed(resources):
                    try:
                        self.lease_action(invocation_rid, owned, "release")
                    except Exception:
                        pass
            if is_prepare and launch_attempted:
                row = self.store.get(rid)
                info = row["data"].get("bridge_invocation", {}) if row else {}
                if info:
                    self.store.update(rid, bridge_invocation=dict(info, process_completed=process_completed))

    def read_call(self, payload):
        # A status request may refer to the same unknown write ID repeatedly.
        # Its short read lease is a new acquisition, not the released old lease.
        rid = secrets.token_hex(16)
        resource = USB_RESOURCE if payload["action"] in ("list", "read") else "file:" + BRIDGE.replace("\\", "/").lower()
        lease = self.lease(rid, resource)
        safe_release = False
        try:
            result = self.invoke(payload, lease)
            safe_release = True
            return result
        except Exception as exc:
            # invoke annotates every error after it can attempt a launch.
            safe_release = getattr(exc, "safe_release", True)
            raise
        finally:
            if safe_release:
                try:
                    self.lease_action(rid, lease, "release")
                except Exception:
                    pass

    def validate_launch(self, prepared, rid):
        result = prepared.get("result", {})
        require(prepared.get("ok") is True and result.get("state") == "prepared", "prepare_failed", "host did not return a prepared write receipt")
        job_id, launch = result.get("job_id"), result.get("launch", {})
        require(isinstance(job_id, str) and JOB_RE.fullmatch(job_id), "invalid_launch", "invalid prepared job identity")
        expected = {"request_id": "sgusb_" + job_id, "kind": "powershell_script", "path": WORKER,
                    "working_directory": WORKDIR, "expected_hostname": HOST, "expected_user_sid": SID,
                    "arguments": ["-JobId", job_id]}
        require(all(launch.get(k) == v for k, v in expected.items()) and
                str(launch.get("sha256", "")).lower() == self.worker_hash,
                "invalid_launch", "host launch receipt does not match the pinned worker, identity and arguments")
        return job_id, dict(expected, sha256=self.worker_hash)

    def finish_without_worker(self, rid, state, host_status, last_error=None):
        """Complete a definite pre-write outcome; no worker was launched."""
        fields = {"host_status": host_status}
        if last_error is not None:
            fields["last_error"] = last_error
        if host_status.get("job_id") is not None:
            fields["job_id"] = host_status["job_id"]
        row = self.store.update(rid, state=state, terminal=True, **fields)
        released = True
        for lease in reversed(list(row["data"].get("leases", {}).values())):
            try:
                self.lease_action(rid, lease, "release")
            except Exception:
                released = False
        self.store.update(rid, leases_released=released)

    def public(self, row):
        data = row["data"]
        result = {"request_id": row["request_id"], "request_sha256": row["request_sha256"],
                  "state": row["state"], "terminal": bool(row["terminal"]), "serial": SERIAL,
                  "path": data.get("path"), "job_id": data.get("job_id"),
                  "launch_attempted": data.get("launch_attempted", False),
                  "needs_review": row["state"] in ("indeterminate", "unknown") or
                      (row["state"] == "prepared" and not data.get("launch_attempted")), "automatic_retry": False}
        for key in ("host_status", "last_error", "durable_status", "leases_released"):
            if key in data:
                result[key] = data[key]
        return {"ok": row["state"] != "indeterminate", "result": result}

    def write(self, payload):
        require(SHA_RE.fullmatch(self.bridge_hash) and SHA_RE.fullmatch(self.worker_hash),
                "write_not_configured", "verified installed bridge and worker hashes are required")
        with self.write_lock:
            row, fresh = self.store.reserve(payload)
            rid = payload["request_id"]
            if not fresh:
                if not row["terminal"]:
                    self.refresh(rid)
                return self.public(self.store.get(rid))
            self.refresh_lock.acquire()
            try:
                usb = self.lease(rid, USB_RESOURCE)
                leases = {"usb": usb}
                self.store.update(rid, state="preparing", leases=leases)
                prepared = self.invoke(payload, usb, timeout=40)
                error = prepared.get("error")
                if (prepared.get("ok") is False and isinstance(error, dict) and
                        isinstance(error.get("code"), str) and error["code"] and
                        isinstance(error.get("message"), str)):
                    # The preparation bridge never writes the USB. A decoded
                    # refusal is definite; a lost/invalid response stays unknown.
                    refusal = {"code": error["code"][:100], "message": error["message"][:400]}
                    self.finish_without_worker(rid, "failed", {
                        "state": "failed", "terminal": True, "phase": "prepare_refused",
                        "request_id": rid, "error": refusal}, last_error=refusal)
                    return self.public(self.store.get(rid))
                result = prepared.get("result")
                if (prepared.get("ok") is True and isinstance(result, dict) and
                        result.get("state") == "verified" and result.get("terminal") is True and
                        result.get("changed") is False):
                    content_hash = hashlib.sha256(payload["content"].encode("utf-8")).hexdigest()
                    require(result.get("request_id") == rid and
                            result.get("old_sha256") == payload["expected_sha256"] and
                            result.get("new_sha256") == payload["expected_sha256"] == content_hash and
                            (result.get("job_id") is None or
                             (isinstance(result["job_id"], str) and JOB_RE.fullmatch(result["job_id"]))),
                            "invalid_unchanged_receipt", "unchanged receipt does not match the requested file hashes and identity")
                    self.finish_without_worker(rid, "verified", result)
                    return self.public(self.store.get(rid))
                job_id, launch = self.validate_launch(prepared, rid)
                self.store.update(rid, state="prepared", job_id=job_id, launch=launch,
                                  host_status={k: v for k, v in prepared["result"].items() if k != "launch"})
                task = self.lease(rid, "scheduled-task:sg-durable-" + launch["request_id"])
                leases["task"] = task
                self.store.update(rid, state="launching", leases=leases, launch_attempted=True)
                args = dict(launch, coord_owner=task["owner"], coord_resource=task["resource"],
                            coord_token=task["token"], run_level="highest", show_window=False, max_runtime_seconds=0)
                launched = self.registry.call("admin_launch_durable", args, operation_id(rid, "durable-launch"))
                require(launched.get("ok") is True, "launch_uncertain", "durable launch did not return a successful preparation receipt")
                self.store.update(rid, state="pending", launch_receipt_received=True)
            except Exception as exc:
                conflict_before_dispatch = (getattr(exc, "code", None) == "lease_conflict" and
                                            not self.store.get(rid)["data"].get("leases"))
                self.store.update(rid, state="failed" if conflict_before_dispatch else "unknown",
                                  terminal=conflict_before_dispatch, last_error={"code": getattr(exc, "code", "transport_uncertain"),
                                  "message": "Write was not retried. Poll its request_id; reconciliation may be required."})
            finally:
                self.refresh_lock.release()
            return self.public(self.store.get(rid))

    def refresh(self, rid):
        if not self.refresh_lock.acquire(blocking=False):
            return
        try:
            row = self.store.get(rid)
            if not row or (row["terminal"] and row["state"] != "indeterminate"):
                return
            data, leases = row["data"], row["data"].get("leases", {})
            for lease in leases.values():
                self.lease_action(rid, lease, "heartbeat")
            if row["terminal"]:
                return  # Indeterminate stays blocked; renew retained leases, never reclassify or relaunch.
            invocation = data.get("bridge_invocation")
            if invocation and not invocation.get("process_completed"):
                for owned in invocation.get("leases", []):
                    self.lease_action(rid, owned, "heartbeat")
                observed = self.registry.call("admin_durable_status", {
                    "request_id": invocation["launch_request_id"],
                    "expected_hostname": HOST, "expected_user_sid": SID},
                    observation_id(rid, "prepare-process-status"))
                process = observed.get("process_receipt", {})
                if not (observed.get("ok") is True and observed.get("process_alive") is False and
                        isinstance(process, dict) and type(process.get("exit_code")) is int):
                    return  # Poll the same invocation; never prepare or launch it again.
                for owned in reversed(invocation.get("leases", [])):
                    try:
                        self.lease_action("invocation_" + invocation["invocation_id"], owned, "release")
                    except Exception:
                        pass
                invocation = dict(invocation, process_completed=True, exit_code=process["exit_code"])
                self.store.update(rid, bridge_invocation=invocation)
            if "usb" not in leases:
                return  # No known lease: never acquire/reapply automatically after uncertain dispatch.
            durable_summary = None
            worker_completed = False
            if data.get("launch_attempted"):
                # Poll the process even if result.json was never produced. Do this
                # before reading host status so an exited process cannot race a
                # pre-exit file observation and look falsely incomplete.
                launch = data["launch"]
                durable = self.registry.call("admin_durable_status", {"request_id": launch["request_id"],
                                             "expected_hostname": HOST, "expected_user_sid": SID},
                                             observation_id(rid, "durable-status"))
                process = durable.get("process_receipt", {})
                process = process if isinstance(process, dict) else {}
                durable_summary = {"phase": durable.get("phase"), "process_alive": durable.get("process_alive"),
                                   "exit_code": process.get("exit_code"), "process_phase": process.get("phase")}
                worker_completed = (durable.get("ok") is True and durable.get("process_alive") is False and
                                    type(process.get("exit_code")) is int)
            try:
                host = self.invoke({"schema": 1, "action": "status", "request_id": rid}, leases["usb"])
                result = host.get("result", {})
                require(host.get("ok") is True and isinstance(result, dict), "invalid_status", "host status must be a successful object")
                observed_job = result.get("job_id")
                require(result.get("request_id") == rid and
                        (observed_job is None or (isinstance(observed_job, str) and JOB_RE.fullmatch(observed_job))) and
                        (data.get("job_id") is None or observed_job == data["job_id"]),
                        "status_identity_mismatch", "host status does not match the persistent request")
            except Exception as exc:
                if worker_completed:
                    self.store.update(rid, state="indeterminate", terminal=True,
                                      durable_status=durable_summary, leases_released=False,
                                      last_error={"code": "worker_exited_without_terminal_receipt",
                                                  "message": "The worker exited but its final file result could not be verified. USB leases are retained; review is required."})
                    return
                raise
            state = result.get("state", "unknown")
            host_terminal = result.get("terminal") is True and state in TERMINAL
            terminal = host_terminal
            fields = {"host_status": result}
            if data.get("launch_attempted"):
                terminal = worker_completed and host_terminal
                if worker_completed and not host_terminal:
                    state, terminal = "indeterminate", True
                    fields["last_error"] = {"code": "worker_exited_without_terminal_receipt",
                        "message": "The worker exited without a verified terminal file result. USB leases are retained; review is required."}
                elif worker_completed and state == "verified" and durable_summary["exit_code"] != 0:
                    state, terminal = "indeterminate", True
                    fields["last_error"] = {"code": "verified_result_exit_mismatch",
                        "message": "The file result claims verification but the worker exited nonzero. USB leases are retained; review is required."}
            if observed_job is not None and data.get("job_id") is None:
                fields["job_id"] = observed_job
            if durable_summary is not None:
                fields["durable_status"] = durable_summary
            if terminal and state == "indeterminate":
                fields["leases_released"] = False
            elif terminal:
                released = True
                for lease in reversed(list(leases.values())):
                    try:
                        self.lease_action(rid, lease, "release")
                    except Exception:
                        released = False
                fields["leases_released"] = released
            self.store.update(rid, state=state if terminal else (state if state in ("prepared", "running") else "pending"),
                              terminal=terminal, **fields)
        except Exception as exc:
            self.store.update(rid, last_error={"code": getattr(exc, "code", "status_unavailable"),
                              "message": "Status or lease renewal could not be confirmed. No write was redispatched."})
        finally:
            self.refresh_lock.release()

    def call(self, name, arguments):
        payload = normalize(name, arguments)
        if payload["action"] == "write_text":
            return self.write(payload)
        if payload["action"] == "status" and "request_id" in payload:
            row = self.store.get(payload["request_id"])
            if row:
                self.refresh(payload["request_id"])
                return self.public(self.store.get(payload["request_id"]))
        if payload["action"] in ("list", "read"):
            with self.write_lock:
                require(not self.store.blocks_filesystem_access(), "usb_write_busy",
                        "USB filesystem reads are paused while a write is outstanding or requires reconciliation; use status")
                return self.read_call(payload)
        return self.read_call(payload)

    def watch(self):
        while not self.stop.wait(30):
            for row in self.store.outstanding():
                self.refresh(row["request_id"])


def mcp_reply(value, error=False):
    return {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}], "isError": error}


def handler_class(backend, allowed_clients):
    allowed = {str(ipaddress.ip_address(x)) for x in allowed_clients}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass  # Never log request bodies, file text, base64 commands or tokens.

        def respond(self, status, value):
            raw = canonical(value)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

        def permitted(self):
            if self.client_address[0] not in allowed:
                self.respond(403, {"error": "private SG peer required"})
                return False
            return True

        def do_GET(self):
            if not self.permitted():
                return
            if self.path == "/health":
                self.respond(200, {"ok": True, "service": "sg-home-usb", "version": "1.0",
                                   "writes_configured": bool(SHA_RE.fullmatch(backend.bridge_hash) and SHA_RE.fullmatch(backend.worker_hash))})
            else:
                self.respond(404, {"error": "not found"})

        def do_POST(self):
            if not self.permitted():
                return
            if self.path != "/mcp":
                self.respond(404, {"error": "not found"})
                return
            msg_id = None
            try:
                self.connection.settimeout(10)
                length = int(self.headers.get("Content-Length", "0"))
                require(0 < length <= MAX_REQUEST and not self.headers.get("Transfer-Encoding"),
                        "request_too_large", "bounded Content-Length is required")
                raw = self.rfile.read(length)
                require(len(raw) == length, "invalid_request", "incomplete request body")
                request = json.loads(raw)
                require(isinstance(request, dict) and request.get("jsonrpc") == "2.0", "invalid_request", "JSON-RPC2 request required")
                msg_id, method = request.get("id"), request.get("method")
                params = request.get("params") or {}
                require(isinstance(params, dict), "invalid_request", "params must be an object")
                if method == "initialize":
                    result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": False}},
                              "serverInfo": {"name": "sg-home-usb", "version": "1.0"}}
                elif method == "notifications/initialized":
                    self.respond(202, {})
                    return
                elif method == "ping":
                    result = {}
                elif method == "tools/list":
                    result = {"tools": TOOLS}
                elif method == "tools/call":
                    value = backend.call(params.get("name"), params.get("arguments", {}))
                    result = mcp_reply(value, value.get("ok") is False)
                else:
                    self.respond(200, {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}})
                    return
                self.respond(200, {"jsonrpc": "2.0", "id": msg_id, "result": result})
            except (BridgeError, ValueError, TypeError, UnicodeError) as exc:
                value = {"ok": False, "error": {"code": getattr(exc, "code", "invalid_request"), "message": str(exc)[:400]}}
                self.respond(200, {"jsonrpc": "2.0", "id": msg_id, "result": mcp_reply(value, True)})
            except Exception:
                self.respond(200, {"jsonrpc": "2.0", "id": msg_id, "result": mcp_reply({"ok": False, "error": {
                    "code": "transport_unavailable", "message": "The pinned Windows host route was unavailable. A write is never automatically retried; query its original request_id."}}, True)})
    return Handler


def main():
    require_template_configuration()
    os.umask(0o077)
    bind = os.environ.get("SG_HOME_USB_BIND", "127.0.0.1")
    require(bind in CONFIGURED_BIND_ADDRESSES and ipaddress.ip_address(bind).is_private and not ipaddress.ip_address(bind).is_unspecified,
            "invalid_configuration", "bind must be one explicitly reviewed private or loopback address")
    clients = os.environ.get("SG_HOME_USB_ALLOWED_CLIENTS", "127.0.0.1").split(",")
    state_dir = os.environ.get("SG_HOME_USB_STATE_DIR", "")
    require(bool(state_dir) and Path(state_dir).is_absolute(), "invalid_configuration", "Configure a protected absolute state directory")
    port = int(os.environ.get("SG_HOME_USB_PORT", "0"))
    require(1 <= port <= 65535, "invalid_configuration", "Configure the reviewed private listener port")
    backend = Backend(Store(state_dir), Registry(),
                      os.environ.get("SG_HOME_USB_BRIDGE_SHA256", ""), os.environ.get("SG_HOME_USB_WORKER_SHA256", ""))
    server = ThreadingHTTPServer((bind, port), handler_class(backend, clients))
    server.daemon_threads = True
    watcher = threading.Thread(target=backend.watch, daemon=True, name="sg-home-usb-receipt-watch")
    watcher.start()
    try:
        server.serve_forever()
    finally:
        backend.stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
