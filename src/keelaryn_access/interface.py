"""Trusted configuration, bounded JSON and a shared read-only dispatcher."""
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
CODES = frozenset({"INVALID", "INVALID_ENCODING", "DENIED", "UNSAFE",
                   "LIMIT", "CHANGED", "UNAVAILABLE", "INTERNAL"})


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
    if (set(config) != {"schema", "root", "allow", "uid", "gid", "dir_mode", "file_mode"}
            or config["schema"] != SCHEMA or type(config["allow"]) is not list
            or config["dir_mode"] not in ("0700", "0750", "0755")
            or config["file_mode"] not in ("0600", "0640", "0644")):
        raise AccessError("INVALID")
    scope = Scope(config["root"], tuple(config["allow"]),
                  config["uid"], config["gid"],
                  int(config["dir_mode"], 8), int(config["file_mode"], 8))
    with _root(scope):
        pass
    return scope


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


def execute(scope, name, arguments):
    if type(name) is not str or name not in TOOLS:
        return response(False, "DENIED")
    _, schema, operation = TOOLS[name]
    if (type(arguments) is not dict
            or not set(schema["required"]).issubset(arguments)
            or not set(arguments).issubset(schema["properties"])):
        return response(False, "INVALID")
    try:
        return response(True, operation(scope, **arguments))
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
