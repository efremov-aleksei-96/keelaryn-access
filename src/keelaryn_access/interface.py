"""Trusted configuration, bounded JSON and a shared synthetic dispatcher."""
import json
import math
import os
import stat

from .read_core import (
    AccessError, Scope, PATH, MAX_DOCUMENT, MAX_FILES, MAX_PAGE, MAX_QUERY,
    _absolute_directory, _absolute_parts, _metadata, _read_regular, _root,
    list_documents, read_document, search_documents,
)

MAX_FRAME = MAX_CONFIG = 16 * 1024
MAX_RESPONSE = 96 * 1024
MAX_WIRE_RESPONSE = 128 * 1024
MAX_MESSAGES = 256
SCHEMA = "keelaryn-access.read.v1"
WRITE_SCHEMA = "keelaryn-access.synthetic-write.v1"
RECOVERY_SCHEMA = "keelaryn-access.synthetic-recovery.v1"
CODES = frozenset({"INVALID", "INVALID_ENCODING", "DENIED", "UNSAFE",
                   "LIMIT", "CHANGED", "UNAVAILABLE", "INTERNAL", "LOCKED", "BUSY",
                   "CONFLICT", "STALE_GENERATION", "UNKNOWN_OUTCOME"})


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AccessError("INVALID")
        result[key] = value
    return result


def _constant(_):
    raise AccessError("INVALID")


def _float(value):
    result = float(value)
    if not math.isfinite(result):
        raise AccessError("INVALID")
    return result


def strict_json(raw, limit=MAX_FRAME):
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        raise AccessError("LIMIT")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                            parse_constant=_constant, parse_float=_float)
        if type(result) is not dict:
            raise AccessError("INVALID")
        stack = [(result, 1)]
        while stack:
            value, depth = stack.pop()
            if depth > 16:
                raise AccessError("LIMIT")
            if type(value) is dict:
                for key, item in value.items():
                    key.encode("utf-8")
                    stack.append((item, depth + 1))
            elif type(value) is list:
                stack.extend((item, depth + 1) for item in value)
            elif type(value) is str:
                value.encode("utf-8")
        return result
    except AccessError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise AccessError("INVALID") from None


def read_frame(stream):
    """Limit raw bytes before decoding; require a complete newline frame."""
    raw = stream.readline(MAX_FRAME + 1)
    if raw == b"":
        return None
    if type(raw) is not bytes or len(raw) > MAX_FRAME:
        raise AccessError("LIMIT")
    if not raw.endswith(b"\n"):
        raise AccessError("INVALID")
    return raw


def load_scope(config_path):
    """Config path is selected by the trusted launcher, never by a request."""
    if os.geteuid() == 0:
        raise AccessError("DENIED")
    _absolute_parts(config_path)
    parent, name = os.path.split(config_path)
    with _absolute_directory(parent, os.geteuid()) as dirfd:
        fd = os.open(name, PATH, dir_fd=dirfd)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid not in (0, os.geteuid())
                    or stat.S_IMODE(before.st_mode) not in (0o600, 0o640, 0o644)):
                raise AccessError("UNSAFE")
            raw = _read_regular(fd, before, MAX_CONFIG)
            named = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            if _metadata(named) != _metadata(before):
                raise AccessError("CHANGED")
        finally:
            os.close(fd)
    config = strict_json(raw, MAX_CONFIG)
    common = {"schema", "root", "allow", "uid", "gid", "dir_mode", "file_mode"}
    recovery = config.get("schema")==RECOVERY_SCHEMA
    write = config.get("schema") in (WRITE_SCHEMA,RECOVERY_SCHEMA)
    extra = {"owner","journal","lock","lock_dev","lock_ino"} if write else set()
    if recovery:
        extra |= {"expected_generation","maintenance"}
        from .write_core import IDENT,matches
        if not matches(IDENT,config.get("expected_generation")) or type(config.get("maintenance")) is not bool:
            raise AccessError("INVALID")
    if (set(config) != common|extra
            or config["schema"] not in (SCHEMA,WRITE_SCHEMA,RECOVERY_SCHEMA) or type(config["allow"]) is not list
            or config["dir_mode"] not in ("0700", "0750", "0755")
            or config["file_mode"] not in ("0600", "0640", "0644")):
        raise AccessError("INVALID")
    scope = Scope(config["root"], tuple(config["allow"]),
                  config["uid"], config["gid"],
                  int(config["dir_mode"], 8), int(config["file_mode"], 8))
    with _root(scope):
        pass
    if not write:
        return scope
    # Write authority cannot be supplied by an invoking-UID-owned config.
    # Re-open through root-trusted ancestors, compare exact inode and bytes.
    with _absolute_directory(parent,0) as directory:
        pin=os.open(name,PATH,dir_fd=directory)
        try:
            st=os.fstat(pin)
            if (st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o644
                    or _metadata(st)!=_metadata(before)
                    or os.listxattr(f"/proc/self/fd/{pin}")
                    or _read_regular(pin,st,MAX_CONFIG)!=raw):
                raise AccessError("DENIED")
            if _metadata(os.stat(name,dir_fd=directory,follow_symlinks=False))!=_metadata(st):
                raise AccessError("CHANGED")
        finally:
            os.close(pin)
    from .write_core import WriteScope
    return WriteScope(scope,config["owner"],config["journal"],config["lock"],
                      config["lock_dev"],config["lock_ino"],
                      config.get("expected_generation"),config.get("maintenance",False))


def _schema(properties, required=()):
    return {"type": "object", "properties": properties,
            "required": list(required), "additionalProperties": False}


TOOLS = {
    "list_documents": ("List exact configured documents.",
                       _schema({}), list_documents),
    "read_document": ("Read a UTF-8 page; continuation requires its SHA-256.",
                      _schema({
                          "path": {"type": "string", "minLength": 1, "maxLength": 320},
                          "offset": {"type": "integer", "minimum": 0, "maximum": MAX_DOCUMENT},
                          "max_bytes": {"type": "integer", "minimum": 4, "maximum": MAX_PAGE},
                          "expected_sha256": {"type": ["string", "null"],
                                              "pattern": "^[0-9a-f]{64}$"},
                      }, ("path",)), read_document),
    "search_documents": ("Search exact configured documents for a literal string.",
                         _schema({
                             "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY},
                             "limit": {"type": "integer", "minimum": 1, "maximum": MAX_FILES},
                         }, ("query",)), search_documents),
}


def response(ok, value):
    if not ok:
        code = value if type(value) is str and value in CODES else "INTERNAL"
        return False, json.dumps({"ok": False, "error": code}, separators=(",", ":"))
    text = json.dumps({"ok": True, "result": value}, ensure_ascii=True,
                      allow_nan=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > MAX_RESPONSE:
        return response(False, "LIMIT")
    return True, text


def tools_for(scope, *, maintenance=False):
    from .write_core import WriteScope, replace_document, transaction_status, recover_transaction
    if type(scope) is not WriteScope:
        return TOOLS
    identifier={"type":"string","pattern":"^[0-9a-f]{32}$"}
    sha={"type":"string","pattern":"^[0-9a-f]{64}$"}
    props={"generation":identifier,"request_id":identifier,
           "owner":{"type":"string","maxLength":64},
           "path":{"type":"string","maxLength":320},
           "expected_sha256":sha,"content":{"type":"string","maxLength":8192}}
    tools=dict(TOOLS)
    if not scope.maintenance:
        tools["replace_document"]=("Replace an existing synthetic document under CAS.",
           _schema(props,tuple(props)),replace_document)
    if maintenance:
        tools["transaction_status"]=("Inspect one transaction.",
            _schema({"request_id":identifier}),transaction_status)
        recover={"generation":identifier,"request_id":identifier,"fingerprint":sha,
                 "action":{"type":"string","enum":["finish","cancel"]}}
        if scope.expected_generation is None or scope.maintenance:
            tools["recover_transaction"]=("Reconcile a pending synthetic transaction.",
                _schema(recover,tuple(recover)),recover_transaction)
        if scope.maintenance:
            from .recovery_core import recovery_inventory,rotate_generation
            tools["recovery_inventory"]=("Inspect reconciled synthetic state.",
                _schema({}),recovery_inventory)
            tools["rotate_generation"]=("Fence restored requests after operator reconciliation.",
                _schema({"expected_state_sha256":sha},("expected_state_sha256",)),rotate_generation)
    return tools


def execute(scope, name, arguments, *, maintenance=False):
    from .write_core import WriteScope
    tools=tools_for(scope,maintenance=maintenance)
    if type(name) is not str or name not in tools:
        return response(False, "DENIED")
    _, schema, operation = tools[name]
    target=scope.read if type(scope) is WriteScope and name in TOOLS else scope
    if (type(arguments) is not dict
            or not set(schema["required"]).issubset(arguments)
            or not set(arguments).issubset(schema["properties"])):
        return response(False, "INVALID")
    try:
        return response(True, operation(target, **arguments))
    except AccessError as exc:
        return response(False, str(exc))
    except Exception:
        return response(False, "INTERNAL")


def startup_path(argv):
    if len(argv) != 2 or argv[0] != "--config":
        raise AccessError("INVALID")
    return argv[1]


def check_mcp_frame(raw, seen_ids=None):
    """Resource and ambiguity guard only; protocol dispatch belongs to SDK."""
    value = strict_json(raw)
    if "method" in value and "id" in value:
        rid = value["id"]
        if type(rid) not in (int, str):
            raise AccessError("INVALID")
        # Same collision domain as the pinned SDK's coerce_request_id.
        if type(rid) is str:
            try:
                rid = int(rid)
            except ValueError:
                pass
        if seen_ids is not None:
            if rid in seen_ids or len(seen_ids) >= MAX_MESSAGES:
                raise AccessError("INVALID")
            seen_ids.add(rid)
    if value.get("method") == "tools/call":
        params = value.get("params")
        if (type(params) is not dict or set(params) - {"name", "arguments", "_meta"}
                or type(params.get("name")) is not str
                or ("arguments" in params and type(params["arguments"]) is not dict)):
            raise AccessError("INVALID")
    if value.get("method") == "tools/list":
        params = value.get("params", {})
        if (type(params) is not dict or set(params) - {"_meta", "cursor"}
                or params.get("cursor") is not None):
            raise AccessError("INVALID")
    return raw.decode("utf-8")
