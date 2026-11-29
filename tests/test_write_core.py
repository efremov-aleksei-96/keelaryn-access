"""G2 initial permanent tests; no operational paths or services."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from keelaryn_access.read_core import AccessError, Scope
from keelaryn_access.write_core import (
    WriteScope, Journal, GEN_SCHEMA, encoded, request, digest,
    MAX_RECEIPTS, DATA_TMP,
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
