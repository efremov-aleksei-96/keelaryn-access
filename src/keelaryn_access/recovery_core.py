"""G3 synthetic recovery primitives; no deployment or remote storage code.

The trusted operator must independently fence the former writer, restore and
compare the complete archive, then provision a root-owned maintenance config.
A generation is a request fence, NOT a process fence. Backup calls the common
lock only around its existing make_archive, after taking its own run.lock.
"""
import os
import secrets
from .read_core import AccessError, SHA, MAX_DOCUMENT
from .write_core import (
    WriteScope, GEN_SCHEMA, MAX_RECORD, common_lock, opened, require, matches,
    _file_bytes, _publish, encoded, digest,
)

GEN_TMP=".generation.tmp"


def capture_under_lock(lock,dev,ino,make_archive,archive):
    """Caller holds Backup run.lock; callback is its unchanged local capture.

    No network, retry, journal interpretation or remote storage operation.
    Callback must not reacquire this lock. The caller owns archive cleanup.
    """
    with common_lock(lock,dev,ino):
        return make_archive(archive)


def inventory(journal, *, sync=False):
    """Reject pending (even valid), unknown stages and malformed documents."""
    require(journal.pending is None)
    scope=journal.scope
    docs={}
    for name in scope.read.allow:
        data=_file_bytes(journal.docs,name,scope,MAX_DOCUMENT,sync=sync)
        try:
            data.decode("utf-8",errors="strict")
        except UnicodeError:
            raise AccessError("LOCKED") from None
        docs[name]=digest(data)
    receipts={}
    for rid,tx in journal.records.items():
        raw=_file_bytes(journal.receipts,rid+".json",scope,MAX_RECORD,sync=sync)
        require(raw==encoded(tx))
        receipts[rid]=digest(raw)
    generation=_file_bytes(journal.journal,"generation.json",scope,MAX_RECORD,sync=sync)
    # generation JSON may have been provisioned with whitespace; bind actual bytes.
    if sync:
        for fd in (journal.docs,journal.receipts,journal.journal):
            os.fsync(fd)
    result={"documents":docs,"receipts":receipts,"generation_sha256":digest(generation),
            "generation":journal.generation}
    return {**result,"state_sha256":digest(encoded(result))}


def recovery_inventory(scope):
    require(type(scope) is WriteScope and scope.maintenance,"DENIED")
    with opened(scope) as journal:
        return inventory(journal)


def rotate(journal,expected_state_sha256):
    require(journal.scope.maintenance,"DENIED")
    require(journal.scope.expected_generation==journal.generation,"LOCKED")
    require(matches(SHA,expected_state_sha256),"INVALID")
    before=inventory(journal,sync=True)
    require(before["state_sha256"]==expected_state_sha256,"CHANGED")
    fresh=secrets.token_hex(16)
    # A collision is fail-closed, not an unbounded retry.
    require(fresh!=journal.generation and all(t["generation"]!=fresh for t in journal.records.values()))
    raw=encoded({"schema":GEN_SCHEMA,"generation":fresh})
    _publish(journal.journal,"generation.json",GEN_TMP,raw,journal.scope,replace=True)
    # Scope remains bound to the old generation. It cannot write or rotate again.
    journal.generation=fresh
    after=inventory(journal)
    require(before["documents"]==after["documents"] and before["receipts"]==after["receipts"]
            and after["generation_sha256"]==digest(raw),"UNKNOWN_OUTCOME")
    return {"old_generation":before["generation"],"generation":fresh,
            "state_sha256":after["state_sha256"]}


def rotate_generation(scope,expected_state_sha256):
    require(type(scope) is WriteScope and scope.maintenance,"DENIED")
    try:
        with opened(scope) as journal:
            return rotate(journal,expected_state_sha256)
    except OSError:
        raise AccessError("UNKNOWN_OUTCOME") from None
    except AccessError as exc:
        if str(exc)=="UNAVAILABLE":
            raise AccessError("UNKNOWN_OUTCOME") from None
        raise
