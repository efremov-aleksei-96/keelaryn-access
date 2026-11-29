"""G1 Linux read-only core. Trusted operator constructs Scope; no remote adapter.

The configured data owner and privileged host are trusted. This is not an OS
sandbox. Operations are bounded and descriptor-relative, not a global snapshot.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
import re
import stat

MAX_FILES = 40
MAX_DOCUMENT = 2 * 1024 * 1024
MAX_PAGE = 12 * 1024
MAX_SEARCH_BYTES = 4 * 1024 * 1024
MAX_QUERY = 256
PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", re.ASCII)
SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
PATH = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
READ = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC


class AccessError(ValueError):
    """Only fixed public error codes; no filesystem exception details."""


def _parts(value):
    if type(value) is not str or len(value) > 320:
        raise AccessError("INVALID")
    parts = value.split("/")
    if not 1 <= len(parts) <= 4 or any(not PART.fullmatch(p) for p in parts):
        raise AccessError("INVALID")
    if not parts[-1].endswith((".md", ".csv", ".json")):
        raise AccessError("INVALID")
    return parts


@dataclass(frozen=True)
class Scope:
    root: str
    allow: tuple[str, ...]
    uid: int
    gid: int
    dir_mode: int = 0o750
    file_mode: int = 0o640

    def __post_init__(self):
        if os.geteuid() == 0:
            raise AccessError("DENIED")
        if (type(self.root) is not str or not 1 < len(self.root) <= 1024
                or not self.root.startswith("/") or self.root.startswith("//")
                or os.path.normpath(self.root) != self.root
                or "\x00" in self.root):
            raise AccessError("INVALID")
        if (type(self.uid) is not int or not 0 <= self.uid < 2**32 - 1
                or type(self.gid) is not int or not 0 <= self.gid < 2**32 - 1
                or type(self.dir_mode) is not int
                or self.dir_mode not in (0o700, 0o750, 0o755)
                or type(self.file_mode) is not int
                or self.file_mode not in (0o600, 0o640, 0o644)
                or type(self.allow) is not tuple
                or not 1 <= len(self.allow) <= MAX_FILES):
            raise AccessError("INVALID")
        for name in self.allow:
            _parts(name)
        if len(set(self.allow)) != len(self.allow):
            raise AccessError("INVALID")


def _metadata(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _directory(fd, scope):
    st = os.fstat(fd)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != scope.uid
            or st.st_gid != scope.gid
            or stat.S_IMODE(st.st_mode) != scope.dir_mode):
        raise AccessError("UNSAFE")


def _ancestor(fd, trusted_uid):
    st = os.fstat(fd)
    sticky = st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, trusted_uid)
            or (st.st_mode & 0o022 and not sticky)):
        raise AccessError("UNSAFE")


def _absolute_parts(path, *, allow_root=False):
    if (type(path) is not str or not 1 <= len(path) <= 1024
            or not path.startswith("/") or path.startswith("//")
            or os.path.normpath(path) != path or "\x00" in path
            or (path == "/" and not allow_root)):
        raise AccessError("INVALID")
    return [] if path == "/" else path[1:].split("/")


@contextmanager
def _absolute_directory(path, trusted_uid):
    parts = _absolute_parts(path, allow_root=True)
    fd = None
    try:
        fd = os.open("/", DIR)
        for part in parts:
            _ancestor(fd, trusted_uid)
            nxt = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
        _ancestor(fd, trusted_uid)
        yield fd
    except OSError:
        raise AccessError("UNAVAILABLE") from None
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def _root(scope):
    if type(scope) is not Scope or os.geteuid() == 0:
        raise AccessError("DENIED")
    with _absolute_directory(scope.root, scope.uid) as fd:
        _directory(fd, scope)
        yield fd


@contextmanager
def _parent(root, scope, path):
    parts = _parts(path)
    if path not in scope.allow:
        raise AccessError("DENIED")
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
            _directory(fd, scope)
        yield fd, parts[-1]
    finally:
        os.close(fd)


def _document(st, scope):
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or st.st_uid != scope.uid or st.st_gid != scope.gid
            or stat.S_IMODE(st.st_mode) != scope.file_mode):
        raise AccessError("UNSAFE")
    if not 0 <= st.st_size <= MAX_DOCUMENT:
        raise AccessError("LIMIT")


@contextmanager
def _pinned(root, scope, path):
    with _parent(root, scope, path) as (parent, name):
        # Inspect the object before opening for data access (even a device
        # or FIFO must not be opened for data). O_PATH never reads content.
        fd = os.open(name, PATH, dir_fd=parent)
        try:
            before = os.fstat(fd)
            _document(before, scope)
            yield fd, before
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if _metadata(named) != _metadata(before):
                raise AccessError("CHANGED")
        finally:
            os.close(fd)


def _read_regular(pinned, before, budget):
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise AccessError("UNSAFE")
    if not 0 <= before.st_size <= budget:
        raise AccessError("LIMIT")
    fd = os.open(f"/proc/self/fd/{pinned}", READ)
    try:
        if _metadata(os.fstat(fd)) != _metadata(before):
            raise AccessError("CHANGED")
        chunks = []
        remaining = before.st_size
        while remaining:
            data = os.read(fd, min(remaining, 65536))
            if not data:
                raise AccessError("CHANGED")
            chunks.append(data)
            remaining -= len(data)
        if os.read(fd, 1) or _metadata(os.fstat(fd)) != _metadata(before):
            raise AccessError("CHANGED")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load(root, scope, path, budget=MAX_DOCUMENT):
    with _pinned(root, scope, path) as (pinned, before):
        raw = _read_regular(pinned, before, budget)
        try:
            raw.decode("utf-8", errors="strict")
        except UnicodeError:
            raise AccessError("INVALID_ENCODING") from None
        return raw, hashlib.sha256(raw).hexdigest()


def list_documents(scope):
    result = []
    with _root(scope) as root:
        for path in sorted(scope.allow):
            with _pinned(root, scope, path) as (_, info):
                result.append({"path": path, "size": info.st_size})
    return {"documents": result}


def read_document(scope, path, *, offset=0, max_bytes=MAX_PAGE,
                  expected_sha256=None):
    if (type(offset) is not int or not 0 <= offset <= MAX_DOCUMENT
            or type(max_bytes) is not int or not 4 <= max_bytes <= MAX_PAGE
            or (expected_sha256 is not None and
                (type(expected_sha256) is not str or not SHA.fullmatch(expected_sha256)))
            or (offset and expected_sha256 is None)):
        raise AccessError("INVALID")
    _parts(path)
    with _root(scope) as root:
        raw, digest = _load(root, scope, path)
    if expected_sha256 is not None and expected_sha256 != digest:
        raise AccessError("CHANGED")
    if offset > len(raw) or (offset < len(raw) and raw[offset] & 0xC0 == 0x80):
        raise AccessError("INVALID")
    end = min(offset + max_bytes, len(raw))
    while end < len(raw) and raw[end] & 0xC0 == 0x80:
        end -= 1
    return {"path": path, "sha256": digest, "size": len(raw),
            "offset": offset, "next_offset": end, "eof": end == len(raw),
            "content": raw[offset:end].decode("utf-8")}


def search_documents(scope, query, *, limit=20):
    if (type(query) is not str or not 1 <= len(query) <= MAX_QUERY
            or type(limit) is not int or not 1 <= limit <= MAX_FILES):
        raise AccessError("INVALID")
    try:
        needle = query.encode("utf-8", errors="strict")
    except UnicodeError:
        raise AccessError("INVALID") from None
    hits = []
    remaining = MAX_SEARCH_BYTES
    with _root(scope) as root:
        for path in sorted(scope.allow):
            raw, digest = _load(root, scope, path, budget=remaining)
            remaining -= len(raw)
            if needle in raw:
                hits.append({"path": path, "sha256": digest})
    # No false "no match": a missing, invalid, or over-budget file fails the
    # whole search. The output limit is separate from the full scan budget.
    return {"matches": hits[:limit], "truncated": len(hits) > limit}
