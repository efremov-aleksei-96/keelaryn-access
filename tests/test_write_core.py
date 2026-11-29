"""G2 initial permanent tests; no operational paths or services."""
import errno
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from keelaryn_access.read_core import AccessError, Scope
from keelaryn_access.write_core import (
    WriteScope, Journal, GEN_SCHEMA, encoded, request, digest, opened,
    DATA_TMP, PENDING_TMP, RECEIPT_TMP, MAX_RECEIPTS, transaction_status,
)


class SyntheticWrite(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="g2-synthetic-")
        self.addCleanup(self.temp.cleanup)
        top=Path(self.temp.name)
        self.docs=top/"docs"
        self.journal=top/"journal"
        self.receipts=self.journal/"receipts"
        for p in (self.docs,self.journal,self.receipts):
            p.mkdir(mode=0o750)
            p.chmod(0o750)
        self.file=self.docs/"sample.md"
        self.file.write_bytes(b"old")
        self.file.chmod(0o640)
        self.gen="1"*32
        self.rid="2"*32
        g=self.journal/"generation.json"
        g.write_bytes(encoded({"schema":GEN_SCHEMA,"generation":self.gen}))
        g.chmod(0o640)
        self.scope=WriteScope(Scope(str(self.docs),("sample.md",),os.geteuid(),
                                    os.getegid()),"synthetic",str(self.journal),
                              "/run/synthetic-g2-test.lock",0,1)
        self.fds=[os.open(p,os.O_RDONLY|os.O_DIRECTORY) for p in
                  (self.docs,self.journal,self.receipts)]
        for fd in self.fds:self.addCleanup(os.close,fd)

    def open_journal(self):
        # Direct state machine diagnostic, NOT proof of common lock or OS isolation.
        return Journal(self.scope,*self.fds)

    def tx(self,content="new",rid=None,old=None):
        return request(self.scope,self.gen,rid or self.rid,"synthetic","sample.md",
                       old or digest(b"old"),content)

    def test_replace_and_repeat(self):
        tx,raw=self.tx()
        out=self.open_journal().replace(tx,raw)
        self.assertEqual(out["receipt"]["result"],"committed")
        self.assertEqual(self.file.read_bytes(),b"new")
        inode=self.file.stat().st_ino
        self.assertEqual(self.open_journal().replace(tx,raw),out)
        self.assertEqual(self.file.stat().st_ino,inode)
        self.assertFalse((self.journal/"pending.json").exists())

    def test_cas_conflict(self):
        tx,raw=self.tx(old="0"*64)
        with self.assertRaisesRegex(AccessError,"^CHANGED$"):
            self.open_journal().replace(tx,raw)
        self.assertEqual(self.file.read_bytes(),b"old")
        self.assertFalse((self.journal/"pending.json").exists())

    def test_no_change_keeps_inode(self):
        tx,raw=self.tx("old")
        inode=self.file.stat().st_ino
        result=self.open_journal().replace(tx,raw)
        self.assertEqual(result["receipt"]["result"],"unchanged")
        self.assertEqual(self.file.stat().st_ino,inode)

    def test_pending_retry_and_cancel(self):
        tx,raw=self.tx()
        self.open_journal().begin(tx,raw)
        result=self.open_journal().recover(self.gen,self.rid,tx["fingerprint"],"cancel")
        self.assertEqual(result["receipt"]["result"],"cancelled")
        self.assertEqual(self.open_journal().replace(tx,raw),result)
        self.assertEqual(self.file.read_bytes(),b"old")
        tx,raw=self.tx(rid="3"*32)
        self.open_journal().begin(tx,raw)
        self.assertEqual(self.open_journal().replace(tx,raw)["receipt"]["result"],"committed")

    def test_unknown_temp_and_corrupt_generation_lock(self):
        f=self.docs/".unknown.tmp"
        f.write_bytes(b"unknown")
        with self.assertRaises(AccessError):self.open_journal()
        self.assertTrue(f.exists())
        f.unlink()
        (self.journal/"generation.json").write_bytes(b"{}")
        with self.assertRaises(AccessError):self.open_journal()

    def test_request_identity_and_stale_generation(self):
        tx,raw=self.tx()
        self.open_journal().replace(tx,raw)
        changed,other=self.tx("other")
        with self.assertRaisesRegex(AccessError,"^CONFLICT$"):
            self.open_journal().replace(changed,other)
        stale,raw=request(self.scope,"0"*32,"4"*32,"synthetic","sample.md",
                          digest(b"new"),"another")
        with self.assertRaisesRegex(AccessError,"^STALE_GENERATION$"):
            self.open_journal().replace(stale,raw)

    def test_capacity_refusal_without_intent(self):
        tx,raw=self.tx()
        with patch("keelaryn_access.write_core.MAX_RECEIPTS",0):
            with self.assertRaises(AccessError):self.open_journal().replace(tx,raw)
        self.assertFalse((self.journal/"pending.json").exists())

    def test_scope_denies_outside_and_unrecognized_metadata(self):
        with self.assertRaises(AccessError):
            request(self.scope,self.gen,self.rid,"synthetic","../sample.md",digest(b"old"),"new")
        os.link(self.file,self.docs/"other.md")
        with self.assertRaises(AccessError):self.open_journal()

    def test_pending_resync_failure_prevents_replace(self):
        tx,raw=self.tx()
        self.open_journal().begin(tx,raw)
        with patch("keelaryn_access.write_core.os.fsync",side_effect=OSError("synthetic")):
            with self.assertRaises(OSError):
                self.open_journal().replace(tx,raw)
        self.assertEqual(self.file.read_bytes(),b"old")
        self.assertTrue((self.journal/"pending.json").exists())

    def test_dispatch_maintenance_is_cli_only(self):
        from keelaryn_access.interface import tools_for, execute
        self.assertIn("replace_document",tools_for(self.scope))
        self.assertNotIn("transaction_status",tools_for(self.scope))
        self.assertIn("transaction_status",tools_for(self.scope,maintenance=True))
        self.assertNotIn("replace_document",tools_for(self.scope.read))
        self.assertFalse(execute(self.scope.read,"replace_document",{})[0])
        self.assertFalse(execute(self.scope,"recover_transaction",{})[0])
        self.assertTrue(execute(self.scope,"read_document",{"path":"sample.md"})[0])

    def test_raw_content_cannot_disagree_with_request(self):
        tx,raw=self.tx()
        with self.assertRaisesRegex(AccessError,"^INVALID$"):
            self.open_journal().replace(tx,b"other")
        self.assertFalse((self.journal/"pending.json").exists())

    def fail_after_rename(self,name):
        original=os.replace
        def cut(src,dst,*args,**kwargs):
            result=original(src,dst,*args,**kwargs)
            if dst==name:raise OSError(errno.EIO,"synthetic cut")
            return result
        return patch("keelaryn_access.write_core.os.replace",side_effect=cut)

    def test_cut_after_pending_publication_retries(self):
        tx,raw=self.tx()
        with self.fail_after_rename("pending.json"),self.assertRaises(OSError):
            self.open_journal().replace(tx,raw)
        self.assertEqual(self.file.read_bytes(),b"old")
        self.assertTrue((self.journal/"pending.json").exists())
        self.assertEqual(self.open_journal().replace(tx,raw)["receipt"]["result"],"committed")

    def test_cut_after_document_publication_finishes_without_rewrite(self):
        tx,raw=self.tx()
        with self.fail_after_rename("sample.md"),self.assertRaises(OSError):
            self.open_journal().replace(tx,raw)
        self.assertEqual(self.file.read_bytes(),b"new")
        inode=self.file.stat().st_ino
        result=self.open_journal().recover(self.gen,self.rid,tx["fingerprint"],"finish")
        self.assertEqual(result["receipt"]["result"],"committed")
        self.assertEqual(self.file.stat().st_ino,inode)

    def test_cut_after_receipt_publication_never_overwrites_receipt(self):
        tx,raw=self.tx()
        name=self.rid+".json"
        with self.fail_after_rename(name),self.assertRaises(OSError):
            self.open_journal().replace(tx,raw)
        p=self.receipts/name
        previous=(p.read_bytes(),p.stat().st_ino)
        self.assertTrue((self.journal/"pending.json").exists())
        self.assertEqual(self.open_journal().replace(tx,raw)["receipt"]["result"],"committed")
        self.assertEqual((p.read_bytes(),p.stat().st_ino),previous)
        self.assertFalse((self.journal/"pending.json").exists())

    def test_cut_after_pending_unlink_returns_existing_receipt(self):
        tx,raw=self.tx()
        original=os.unlink
        def cut(name,*args,**kwargs):
            result=original(name,*args,**kwargs)
            if name=="pending.json":raise OSError(errno.EIO,"synthetic cut")
            return result
        with patch("keelaryn_access.write_core.os.unlink",side_effect=cut),self.assertRaises(OSError):
            self.open_journal().replace(tx,raw)
        self.assertFalse((self.journal/"pending.json").exists())
        inode=self.file.stat().st_ino
        self.assertEqual(self.open_journal().replace(tx,raw)["receipt"]["result"],"committed")
        self.assertEqual(self.file.stat().st_ino,inode)

    def test_enospc_during_data_staging_preserves_old_and_pending(self):
        tx,raw=self.tx()
        self.open_journal().begin(tx,raw)
        with patch("keelaryn_access.write_core.os.write",side_effect=OSError(errno.ENOSPC,"synthetic")),self.assertRaises(OSError):
            self.open_journal().replace(tx,raw)
        self.assertEqual(self.file.read_bytes(),b"old")
        self.assertTrue((self.journal/"pending.json").exists())
        self.assertTrue((self.docs/DATA_TMP).exists())
        self.assertEqual(self.open_journal().replace(tx,raw)["receipt"]["result"],"committed")
        self.assertFalse((self.docs/DATA_TMP).exists())

    def test_orphan_intent_stage_is_locked_and_retained(self):
        tx,raw=self.tx()
        with patch("keelaryn_access.write_core.os.replace",side_effect=OSError(errno.EIO,"synthetic")),self.assertRaises(OSError):
            self.open_journal().replace(tx,raw)
        orphan=self.journal/PENDING_TMP
        self.assertTrue(orphan.exists())
        before=orphan.read_bytes()
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            self.open_journal()
        self.assertEqual(orphan.read_bytes(),before)
        self.assertEqual(self.file.read_bytes(),b"old")

    def test_pending_other_request_and_third_hash_are_locked(self):
        tx,raw=self.tx()
        self.open_journal().begin(tx,raw)
        other,data=self.tx(rid="3"*32)
        with self.assertRaisesRegex(AccessError,"^BUSY$"):
            self.open_journal().replace(other,data)
        self.file.write_bytes(b"third")
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            self.open_journal().replace(tx,raw)
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            self.open_journal().recover(self.gen,self.rid,tx["fingerprint"],"cancel")
        self.assertEqual(self.file.read_bytes(),b"third")

    def test_capacity_full_preserves_receipt_and_read(self):
        tx,raw=self.tx()
        with patch("keelaryn_access.write_core.MAX_RECEIPTS",1):
            self.open_journal().replace(tx,raw)
            self.assertEqual(self.open_journal().replace(tx,raw)["receipt"]["result"],"committed")
            other,data=self.tx("next","3"*32,digest(b"new"))
            with self.assertRaisesRegex(AccessError,"^LIMIT$"):
                self.open_journal().replace(other,data)
        self.assertEqual(self.file.read_bytes(),b"new")

    def test_known_receipt_staging_failure_is_recoverable(self):
        tx,raw=self.tx()
        self.open_journal().begin(tx,raw)
        self.file.write_bytes(raw)
        with patch("keelaryn_access.write_core.os.write",side_effect=OSError(errno.ENOSPC,"synthetic")),self.assertRaises(OSError):
            self.open_journal().recover(self.gen,self.rid,tx["fingerprint"],"finish")
        self.assertTrue((self.receipts/RECEIPT_TMP).exists())
        self.assertTrue((self.journal/"pending.json").exists())
        self.assertEqual(self.open_journal().recover(self.gen,self.rid,tx["fingerprint"],"finish")["receipt"]["result"],"committed")
        self.assertFalse((self.receipts/RECEIPT_TMP).exists())

    def test_missing_lock_and_journal_fail_closed(self):
        from contextlib import contextmanager
        @contextmanager
        def missing(_):
            raise FileNotFoundError("synthetic")
            yield
        with patch("keelaryn_access.write_core.locked",missing):
            with self.assertRaisesRegex(AccessError,"^LOCKED$"):
                with opened(self.scope):
                    self.fail("unexpected opened journal")
        @contextmanager
        def busy(_):
            raise AccessError("BUSY")
            yield
        with patch("keelaryn_access.write_core.locked",busy):
            with self.assertRaisesRegex(AccessError,"^BUSY$"):
                with opened(self.scope):
                    self.fail("unexpected opened journal")

    def test_journal_missing_before_write_never_recreates(self):
        (self.journal/"generation.json").unlink()
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            self.open_journal()
        self.assertFalse((self.journal/"generation.json").exists())
        self.assertEqual(self.file.read_bytes(),b"old")

    def test_lost_request_status_and_explicit_cancel(self):
        from contextlib import contextmanager
        tx,raw=self.tx()
        self.open_journal().begin(tx,raw)
        @contextmanager
        def fixture(_):
            yield self.open_journal()
        with patch("keelaryn_access.write_core.opened",fixture):
            value=transaction_status(self.scope)
        self.assertEqual(value["pending"],tx)
        self.assertIsNone(value["receipt"])
        self.assertEqual(value["current_sha256"],digest(b"old"))
        out=self.open_journal().recover(value["generation"],tx["request_id"],
                                       tx["fingerprint"],"cancel")
        self.assertEqual(out["receipt"]["result"],"cancelled")
        self.assertEqual(self.file.read_bytes(),b"old")

    def test_real_receipt_limit_and_preintent_reserve(self):
        from types import SimpleNamespace
        tx,raw=self.tx()
        for f in (SimpleNamespace(f_frsize=4096,f_bavail=1,f_favail=100),
                  SimpleNamespace(f_frsize=4096,f_bavail=1000,f_favail=1)):
            with patch("keelaryn_access.write_core.os.fstatvfs",return_value=f):
                with self.assertRaisesRegex(AccessError,"^LIMIT$"):
                    self.open_journal().replace(tx,raw)
            self.assertFalse((self.journal/"pending.json").exists())
        # Seed valid metadata only; independent capacity/lookup at the actual cap.
        for n in range(MAX_RECEIPTS):
            row,_=self.tx("old",format(n+100,"032x"))
            p=self.receipts/(row["request_id"]+".json")
            p.write_bytes(encoded({**row,"result":"unchanged"}))
            p.chmod(0o640)
        j=self.open_journal()
        self.assertEqual(len(j.records),MAX_RECEIPTS)
        with self.assertRaisesRegex(AccessError,"^LIMIT$"):
            j.replace(tx,raw)
        row,data=self.tx("old",format(100,"032x"))
        self.assertEqual(self.open_journal().replace(row,data)["receipt"]["result"],"unchanged")
        self.assertFalse((self.journal/"pending.json").exists())

    def test_all_mutating_syscall_boundaries_reconcile(self):
        """Systematically fail before/after each event of a successful replace."""
        from contextlib import ExitStack
        names=("open","write","fchmod","fsync","replace","unlink")
        originals={name:getattr(os,name) for name in names}

        def exercise(cut=None,after=False):
            fixture=type(self)("test_replace_and_repeat")
            try:
                fixture.setUp()
                tx,raw=fixture.tx()
                events=[]
                def wrapper(name):
                    def invoke(*args,**kwargs):
                        mutation=name!="open" or bool(args[1]&os.O_CREAT)
                        if not mutation:
                            return originals[name](*args,**kwargs)
                        index=len(events)
                        events.append(name)
                        if index==cut and not after:
                            raise OSError(errno.EIO,"synthetic before syscall")
                        result=originals[name](*args,**kwargs)
                        if index==cut and after:
                            if name=="open":
                                os.close(result)
                            raise OSError(errno.EIO,"synthetic after syscall")
                        return result
                    return invoke
                with ExitStack() as stack:
                    for name in names:
                        stack.enter_context(patch("keelaryn_access.write_core.os."+name,
                                                  side_effect=wrapper(name)))
                    if cut is None:
                        fixture.open_journal().replace(tx,raw)
                    else:
                        with self.assertRaises(OSError):
                            fixture.open_journal().replace(tx,raw)
                self.assertIn(fixture.file.read_bytes(),(b"old",b"new"))
                pending=fixture.journal/"pending.json"
                orphan=fixture.journal/PENDING_TMP
                receipt=fixture.receipts/(fixture.rid+".json")
                prior_inode=fixture.file.stat().st_ino
                prior_receipt=receipt.read_bytes() if receipt.exists() else None
                if orphan.exists() and not pending.exists():
                    self.assertEqual(fixture.file.read_bytes(),b"old")
                    self.assertFalse(receipt.exists())
                    with self.assertRaisesRegex(AccessError,"^LOCKED$"):
                        fixture.open_journal()
                    self.assertTrue(orphan.exists())
                else:
                    already_new=fixture.file.read_bytes()==b"new"
                    if already_new and prior_receipt is None:
                        self.assertTrue(pending.exists())
                    out=fixture.open_journal().replace(tx,raw)
                    self.assertEqual(out["receipt"]["result"],"committed")
                    self.assertEqual(fixture.file.read_bytes(),b"new")
                    self.assertFalse(pending.exists())
                    self.assertFalse((fixture.docs/DATA_TMP).exists())
                    self.assertFalse((fixture.receipts/RECEIPT_TMP).exists())
                    self.assertEqual(list(fixture.receipts.iterdir()),[receipt])
                    if already_new:
                        self.assertEqual(fixture.file.stat().st_ino,prior_inode)
                    if prior_receipt is not None:
                        self.assertEqual(receipt.read_bytes(),prior_receipt)
                return events
            finally:
                fixture.doCleanups()

        baseline=exercise()
        self.assertTrue(set(names)<=set(baseline))
        for cut,name in enumerate(baseline):
            for after in (False,True):
                with self.subTest(cut=cut,syscall=name,after=after):
                    observed=exercise(cut,after)
                    self.assertEqual(observed,baseline[:cut+1])
        print("G2_MUTATING_SYSCALL_BOUNDARIES",len(baseline),2*len(baseline))

    def test_invoking_uid_cannot_grant_itself_write_authority(self):
        from keelaryn_access.interface import load_scope, WRITE_SCHEMA
        path=Path(self.temp.name)/"client-config.json"
        path.write_bytes(encoded({"schema":WRITE_SCHEMA,"root":self.scope.read.root,
            "allow":["sample.md"],"uid":os.geteuid(),"gid":os.getegid(),
            "dir_mode":"0750","file_mode":"0640","owner":"synthetic",
            "journal":self.scope.journal,"lock":self.scope.lock,
            "lock_dev":self.scope.lock_dev,"lock_ino":self.scope.lock_ino}))
        path.chmod(0o644)
        self.assertNotEqual(path.stat().st_uid,0)
        with self.assertRaises(AccessError):
            load_scope(str(path))
        self.assertEqual(self.file.read_bytes(),b"old")
        self.assertFalse((self.journal/"pending.json").exists())

    def test_corrupt_receipt_and_pending_lock_write_but_not_read(self):
        from keelaryn_access.interface import execute
        tx,raw=self.tx()
        self.open_journal().replace(tx,raw)
        path=self.receipts/(self.rid+".json")
        good=path.read_bytes()
        import json
        altered=json.loads(good)
        altered["fingerprint"]="0"*64
        path.write_bytes(encoded(altered))
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            self.open_journal()
        self.assertEqual(path.read_bytes(),encoded(altered))
        self.assertTrue(execute(self.scope,"read_document",{"path":"sample.md"})[0])
        path.write_bytes(good)
        next_tx,next_raw=self.tx("next","3"*32,digest(b"new"))
        self.open_journal().begin(next_tx,next_raw)
        pending=self.journal/"pending.json"
        raw=pending.read_bytes()
        pending.write_bytes(raw[:-1]+b',"generation":"'+self.gen.encode()+b'"}')
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            self.open_journal()
        self.assertTrue(execute(self.scope,"read_document",{"path":"sample.md"})[0])
        self.assertEqual(self.file.read_bytes(),b"new")
