"""G2 candidate: cooperative CAS and a single durable file journal.

Only synthetic fixtures. Trusted operator provisions directories, generation
and the stable external lock. No initialization, restore, or production entry
point. G1 descriptor primitives are reused without changing the read core.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
import re
import stat
import time

from .read_core import (
    AccessError, Scope, DIR, PATH, READ, SHA, MAX_DOCUMENT, _absolute_parts,
    _absolute_directory, _directory, _document, _metadata, _parts,
    _read_regular,
)

IDENT = re.compile(r"[0-9a-f]{32}", re.ASCII)
OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", re.ASCII)
MAX_RECEIPTS = 256
MAX_RECORD = 2048
MAX_CONTENT = 8192
LOCK_TIMEOUT = 2
GEN_SCHEMA = "keelaryn-access.generation.v1"
TX_SCHEMA = "keelaryn-access.transaction.v1"
FIELDS = {"schema", "generation", "request_id", "owner", "path", "action",
          "old_sha256", "new_sha256", "fingerprint"}
RESULTS = {"committed", "unchanged", "cancelled"}
PENDING_TMP = ".pending.tmp"
RECEIPT_TMP = ".receipt.tmp"
DATA_TMP = ".replace.tmp"


def require(condition, code="LOCKED"):
    if not condition:
        raise AccessError(code)


def matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class WriteScope:
    read: Scope
    owner: str
    journal: str
    lock: str
    lock_dev: int
    lock_ino: int
    expected_generation: str | None = None
    maintenance: bool = False

    def __post_init__(self):
        require(type(self.read) is Scope and self.read.uid == os.geteuid()
                and self.read.uid != 0 and self.read.gid == os.getegid()
                and self.read.dir_mode == 0o750 and self.read.file_mode == 0o640,
                "DENIED")
        require(matches(OWNER, self.owner), "INVALID")
        require(type(self.maintenance) is bool and
                (self.expected_generation is None or matches(IDENT,self.expected_generation))
                and (not self.maintenance or self.expected_generation is not None),"INVALID")
        # Initial G2 candidate intentionally supports one dedicated flat scope.
        require(all(len(_parts(p)) == 1 and p.endswith(".md")
                    for p in self.read.allow), "INVALID")
        _absolute_parts(self.journal)
        _absolute_parts(self.lock)
        require(os.path.dirname(self.read.root) == os.path.dirname(self.journal)
                and self.read.root != self.journal
                and os.path.basename(self.journal)=="journal", "INVALID")
        parent = os.path.dirname(self.read.root)
        require(os.path.commonpath([parent, self.lock]) != parent, "INVALID")
        require(type(self.lock_dev) is int and self.lock_dev >= 0
                and type(self.lock_ino) is int and self.lock_ino > 0, "INVALID")


def _no_xattrs(fd):
    require(not os.listxattr(f"/proc/self/fd/{fd}"), "UNSAFE")


@contextmanager
def locked(scope):
    """Use the pre-provisioned inode; no create, no recursive acquisition."""
    require(type(scope) is WriteScope, "DENIED")
    with common_lock(scope.lock,scope.lock_dev,scope.lock_ino):
        yield


@contextmanager
def common_lock(path,dev,ino):
    """Identical lock primitive for writer, maintenance and independent Backup."""
    require(os.geteuid()!=0,"DENIED")
    _absolute_parts(path)
    require(type(dev) is int and dev>=0 and type(ino) is int and ino>0,"INVALID")
    parent, name = os.path.split(path)
    with _absolute_directory(parent, 0) as directory:
        ds = os.fstat(directory)
        require(ds.st_uid == 0 and not ds.st_mode & 0o022)
        pin = os.open(name, PATH, dir_fd=directory)
        try:
            require(not os.get_inheritable(pin),"LOCKED")
            st = os.fstat(pin)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                    and st.st_size == 0 and stat.S_IMODE(st.st_mode) in (0o444,0o644)
                    and (st.st_dev,st.st_ino)==(dev,ino))
            fd = os.open(f"/proc/self/fd/{pin}", READ)
            try:
                require(_metadata(os.fstat(fd)) == _metadata(st))
                require(not os.get_inheritable(fd),"LOCKED")
                deadline=time.monotonic()+LOCK_TIMEOUT
                while True:
                    try:
                        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        require(time.monotonic()<deadline,"BUSY")
                        time.sleep(0.02)
                require(_metadata(os.stat(name,dir_fd=directory,follow_symlinks=False))
                        ==_metadata(st))
                yield
            finally:
                os.close(fd)
        finally:
            os.close(pin)


def _exists(fd,name):
    try:
        os.stat(name,dir_fd=fd,follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _names(fd, limit):
    # scandir is bounded even on a corrupted journal with millions of entries.
    names=set()
    with os.scandir(fd) as entries:
        for entry in entries:
            require(len(names)<limit)
            names.add(entry.name)
    return names


def _file_bytes(fd,name,scope,limit, *, sync=False):
    pin=os.open(name,PATH,dir_fd=fd)
    try:
        before=os.fstat(pin)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                and before.st_uid==scope.read.uid and before.st_gid==scope.read.gid
                and stat.S_IMODE(before.st_mode)==0o640)
        _no_xattrs(pin)
        raw=_read_regular(pin,before,limit)
        if sync:
            opened=os.open(f"/proc/self/fd/{pin}",READ)
            try:
                require(_metadata(os.fstat(opened))==_metadata(before))
                os.fsync(opened)
            finally:
                os.close(opened)
        require(_metadata(os.stat(name,dir_fd=fd,follow_symlinks=False))
                ==_metadata(before))
        return raw
    finally:
        os.close(pin)


def _record(fd,name,scope):
    from .interface import strict_json
    try:
        return strict_json(_file_bytes(fd,name,scope,MAX_RECORD),MAX_RECORD)
    except (AccessError,OSError):
        raise AccessError("LOCKED") from None


def _validate_tx(tx,scope, *, receipt=False):
    require(type(tx) is dict and set(tx)==FIELDS|({"result"} if receipt else set()))
    require(tx["schema"]==TX_SCHEMA and tx["owner"]==scope.owner
            and tx["action"]=="replace" and type(tx["path"]) is str
            and tx["path"] in scope.read.allow
            and matches(IDENT,tx["generation"]) and matches(IDENT,tx["request_id"])
            and all(matches(SHA,tx[k]) for k in ("old_sha256","new_sha256","fingerprint")))
    base={k:v for k,v in tx.items() if k not in ("fingerprint","result")}
    require(digest(encoded(base))==tx["fingerprint"])
    if receipt:
        require(type(tx["result"]) is str and tx["result"] in RESULTS)
        require((tx["old_sha256"]==tx["new_sha256"])==(tx["result"]=="unchanged"))
    return tx


def request(scope,generation,request_id,owner,path,expected_sha256,content):
    require(matches(IDENT,generation) and matches(IDENT,request_id)
            and matches(OWNER,owner) and matches(SHA,expected_sha256)
            and type(content) is str,"INVALID")
    _parts(path)
    require(owner==scope.owner and path in scope.read.allow,"DENIED")
    try:
        raw=content.encode("utf-8",errors="strict")
    except UnicodeError:
        raise AccessError("INVALID") from None
    require(len(raw)<=MAX_CONTENT,"LIMIT")
    base={"schema":TX_SCHEMA,"generation":generation,"request_id":request_id,
          "owner":owner,"path":path,"action":"replace","old_sha256":expected_sha256,
          "new_sha256":digest(raw)}
    return {**base,"fingerprint":digest(encoded(base))},raw


def _checked_stage(fd,name,scope):
    pin=os.open(name,PATH,dir_fd=fd)
    try:
        st=os.fstat(pin)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1
                and st.st_uid==scope.read.uid and st.st_gid==scope.read.gid
                and stat.S_IMODE(st.st_mode) in (0o600,0o640))
        _no_xattrs(pin)
        require(_metadata(os.stat(name,dir_fd=fd,follow_symlinks=False))==_metadata(st))
    finally:
        os.close(pin)


def _remove_stage(fd,name,scope):
    if _exists(fd,name):
        _checked_stage(fd,name,scope)
        os.unlink(name,dir_fd=fd)
        os.fsync(fd)


def _publish(fd,name,temp,raw,scope, *, replace=False):
    require(replace or not _exists(fd,name))
    f=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
              0o600,dir_fd=fd)
    try:
        st=os.fstat(f)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1
                and st.st_uid==scope.read.uid and st.st_gid==scope.read.gid)
        os.fchmod(f,0o640)
        _no_xattrs(f)
        offset=0
        while offset<len(raw):
            written=os.write(f,raw[offset:])
            require(written>0,"UNKNOWN_OUTCOME")
            offset+=written
        os.fsync(f)
        ready=os.fstat(f)
        require(stat.S_ISREG(ready.st_mode) and ready.st_nlink==1
                and ready.st_uid==scope.read.uid and ready.st_gid==scope.read.gid
                and stat.S_IMODE(ready.st_mode)==0o640 and ready.st_size==len(raw))
        _no_xattrs(f)
        require(_metadata(os.stat(temp,dir_fd=fd,follow_symlinks=False))==_metadata(ready))
    finally:
        os.close(f)
    require(replace or not _exists(fd,name))
    os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
    os.fsync(fd)
    require(_file_bytes(fd,name,scope,max(MAX_RECORD,len(raw)))==raw,"UNKNOWN_OUTCOME")


class Journal:
    """Only constructed with the common lock held and all directory FDs pinned."""
    def __init__(self,scope,docs,journal,receipts):
        self.scope,self.docs,self.journal,self.receipts=scope,docs,journal,receipts
        for fd in (docs,journal,receipts):
            _directory(fd,scope.read)
            _no_xattrs(fd)
        identities={(os.fstat(fd).st_dev,os.fstat(fd).st_ino)
                    for fd in (docs,journal,receipts)}
        require(len(identities)==3 and len({dev for dev,_ in identities})==1)
        generation=_record(journal,"generation.json",scope)
        require(set(generation)=={"schema","generation"} and generation["schema"]==GEN_SCHEMA
                and matches(IDENT,generation["generation"]))
        self.generation=generation["generation"]
        require(scope.expected_generation is None or
                scope.expected_generation==self.generation,"LOCKED")
        self.pending=None
        if _exists(journal,"pending.json"):
            self.pending=_validate_tx(_record(journal,"pending.json",scope),scope)
            require(self.pending["generation"]==self.generation)
        self.records={}
        for name in _names(receipts,MAX_RECEIPTS+1):
            if name==RECEIPT_TMP:
                require(self.pending is not None)
                _checked_stage(receipts,name,scope)
                continue
            require(name.endswith(".json") and matches(IDENT,name[:-5]))
            tx=_validate_tx(_record(receipts,name,scope),scope,receipt=True)
            require(tx["request_id"]==name[:-5])
            self.records[name[:-5]]=tx
        require(len(self.records)<=MAX_RECEIPTS)
        journal_names={"generation.json","receipts"}
        docs_names=set(scope.read.allow)
        if self.pending is not None:
            journal_names.add("pending.json")
            docs_names.add(DATA_TMP)
            if _exists(docs,DATA_TMP):
                _checked_stage(docs,DATA_TMP,scope)
            previous=self.records.get(self.pending["request_id"])
            if previous is not None:
                require({k:v for k,v in previous.items() if k!="result"}==self.pending)
            else:
                require(len(self.records)<MAX_RECEIPTS)
        # An orphan pending temp (before durable intent) is deliberately locked.
        require(_names(journal,4)==journal_names)
        actual=_names(docs,len(scope.read.allow)+2)
        require(set(scope.read.allow)<=actual<=docs_names)
        for name in scope.read.allow:
            pin=os.open(name,PATH,dir_fd=docs)
            try:
                _document(os.fstat(pin),scope.read)
                _no_xattrs(pin)
            finally:
                os.close(pin)

    def current(self,tx, *, sync=False):
        raw=_file_bytes(self.docs,tx["path"],self.scope,MAX_DOCUMENT,sync=sync)
        try:
            raw.decode("utf-8")
        except UnicodeError:
            raise AccessError("LOCKED") from None
        return digest(raw)

    def capacity(self,raw):
        require(len(self.records)<MAX_RECEIPTS,"LIMIT")
        # Provisional conservative reserve; not a guarantee against later ENOSPC.
        v=os.fstatvfs(self.journal)
        require(v.f_frsize>0 and v.f_bavail*v.f_frsize>=len(raw)+max(65536,16*v.f_frsize)
                and v.f_favail>=8,"LIMIT")

    def begin(self,tx,raw):
        self.capacity(raw)
        require(self.current(tx)==tx["old_sha256"],"CHANGED")
        _publish(self.journal,"pending.json",PENDING_TMP,encoded(tx),self.scope)
        self.pending=tx

    def finalize(self,tx,result):
        require(self.pending==tx)
        expected=tx["old_sha256"] if result=="cancelled" else tx["new_sha256"]
        require(self.current(tx,sync=True)==expected)
        os.fsync(self.docs)
        receipt={**tx,"result":result}
        _validate_tx(receipt,self.scope,receipt=True)
        prior=self.records.get(tx["request_id"])
        # Only known staging names tied to a validated durable pending.
        _remove_stage(self.docs,DATA_TMP,self.scope)
        _remove_stage(self.receipts,RECEIPT_TMP,self.scope)
        name=tx["request_id"]+".json"
        if prior is None:
            _publish(self.receipts,name,RECEIPT_TMP,encoded(receipt),self.scope)
        else:
            require(prior==receipt)
            require(_file_bytes(self.receipts,name,self.scope,MAX_RECORD,sync=True)
                    ==encoded(receipt))
            os.fsync(self.receipts)
        os.unlink("pending.json",dir_fd=self.journal)
        os.fsync(self.journal)
        return receipt

    def sync_pending(self):
        require(self.pending is not None)
        raw=_file_bytes(self.journal,"pending.json",self.scope,MAX_RECORD,sync=True)
        require(raw==encoded(self.pending))
        os.fsync(self.journal)

    def replace(self,tx,raw):
        require(not self.scope.maintenance,"DENIED")
        _validate_tx(tx,self.scope)
        require(type(raw) is bytes and len(raw)<=MAX_CONTENT
                and digest(raw)==tx["new_sha256"],"INVALID")
        require(tx["generation"]==self.generation,"STALE_GENERATION")
        old=self.records.get(tx["request_id"])
        if old is not None:
            require(old["fingerprint"]==tx["fingerprint"],"CONFLICT")
            if self.pending is not None and self.pending["request_id"]==tx["request_id"]:
                self.sync_pending()
                old=self.finalize(tx,old["result"])
            else:
                name=tx["request_id"]+".json"
                require(_file_bytes(self.receipts,name,self.scope,MAX_RECORD,sync=True)
                        ==encoded(old))
                os.fsync(self.receipts)
                os.fsync(self.journal)
            return {"receipt":old,"current_sha256":self.current(tx)}
        if self.pending is None:
            self.begin(tx,raw)
        else:
            require(self.pending==tx,"BUSY")
        self.sync_pending()
        current=self.current(tx)
        require(current in (tx["old_sha256"],tx["new_sha256"]))
        if tx["old_sha256"]==tx["new_sha256"]:
            receipt=self.finalize(tx,"unchanged")
        else:
            if current==tx["old_sha256"]:
                _remove_stage(self.docs,DATA_TMP,self.scope)
                _publish(self.docs,tx["path"],DATA_TMP,raw,self.scope,replace=True)
            receipt=self.finalize(tx,"committed")
        return {"receipt":receipt,"current_sha256":tx["new_sha256"]}

    def recover(self,generation,request_id,fingerprint,action):
        require(self.scope.expected_generation is None or self.scope.maintenance,"DENIED")
        require(generation==self.generation,"STALE_GENERATION")
        tx=self.pending
        require(tx is not None and tx["request_id"]==request_id
                and tx["fingerprint"]==fingerprint,"CONFLICT")
        self.sync_pending()
        old=self.records.get(request_id)
        current=self.current(tx)
        if old is not None:
            require(action=="finish","CONFLICT")
            result=old["result"]
        elif current==tx["new_sha256"]:
            require(action=="finish","CONFLICT")
            result="unchanged" if tx["old_sha256"]==tx["new_sha256"] else "committed"
        elif current==tx["old_sha256"]:
            require(action=="cancel","CONFLICT")
            result="cancelled"
        else:
            raise AccessError("LOCKED")
        return {"receipt":self.finalize(tx,result),"current_sha256":current}


@contextmanager
def opened(scope):
    with ExitStack() as stack:
        try:
            stack.enter_context(locked(scope))
            parent=stack.enter_context(_absolute_directory(os.path.dirname(scope.read.root),0))
            st=os.fstat(parent)
            require(st.st_uid==0 and not st.st_mode & 0o022)
            # Both mutable roots are children of a protected, pinned parent.
            def directory(name,fd):
                child=os.open(name,DIR,dir_fd=fd)
                stack.callback(os.close,child)
                return child
            docs=directory(os.path.basename(scope.read.root),parent)
            journal=directory(os.path.basename(scope.journal),parent)
            receipts=directory("receipts",journal)
            state=Journal(scope,docs,journal,receipts)
        except (OSError,AccessError) as exc:
            if isinstance(exc,AccessError) and str(exc)=="BUSY":
                raise
            raise AccessError("LOCKED") from None
        # Only errors after this boundary may have an unknown write outcome.
        yield state


def replace_document(scope,generation,request_id,owner,path,expected_sha256,content):
    require(type(scope) is WriteScope and scope.expected_generation is not None
            and not scope.maintenance,"DENIED")
    tx,raw=request(scope,generation,request_id,owner,path,expected_sha256,content)
    try:
        with opened(scope) as journal:
            return journal.replace(tx,raw)
    except OSError:
        # No blind retry: status/recovery must reconcile the durable state.
        raise AccessError("UNKNOWN_OUTCOME") from None
    except AccessError as exc:
        if str(exc)=="UNAVAILABLE":
            raise AccessError("UNKNOWN_OUTCOME") from None
        raise


def transaction_status(scope,request_id=None):
    require(type(scope) is WriteScope and
            (request_id is None or matches(IDENT,request_id)),"INVALID")
    with opened(scope) as journal:
        pending=journal.pending
        if request_id is None and pending is not None:
            request_id=pending["request_id"]
        old=journal.records.get(request_id)
        matched=pending if pending and pending["request_id"]==request_id else None
        tx=old or matched
        return {"generation":journal.generation,"receipt":old,
                "pending":matched,"current_sha256":journal.current(tx) if tx else None}


def recover_transaction(scope,generation,request_id,fingerprint,action):
    require(type(scope) is WriteScope and scope.maintenance and
            scope.expected_generation is not None,"DENIED")
    require(matches(IDENT,generation)
            and matches(IDENT,request_id) and matches(SHA,fingerprint)
            and type(action) is str and action in ("finish","cancel"),"INVALID")
    try:
        with opened(scope) as journal:
            return journal.recover(generation,request_id,fingerprint,action)
    except OSError:
        raise AccessError("UNKNOWN_OUTCOME") from None
    except AccessError as exc:
        if str(exc)=="UNAVAILABLE":
            raise AccessError("UNKNOWN_OUTCOME") from None
        raise
