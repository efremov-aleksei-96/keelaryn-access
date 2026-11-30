"""Fast synthetic diagnostics, not actual isolation or backup qualification."""
import errno
import os
import unittest
from dataclasses import replace
from unittest.mock import patch
from contextlib import contextmanager

from keelaryn_access.read_core import AccessError
from keelaryn_access.write_core import Journal, digest
from keelaryn_access.recovery_core import inventory, rotate, capture_under_lock
from keelaryn_access.interface import tools_for, execute
# Reuse fixture implementation, not its unittest class in discovery.
import test_write_core as fixtures


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.SyntheticWrite("test_replace_and_repeat")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.old=self.f.scope
        self.active=replace(self.old,expected_generation=self.f.gen)
        self.maint=replace(self.active,maintenance=True)

    def journal(self,scope=None):
        return Journal(scope or self.maint,*self.f.fds)

    def committed(self):
        tx,raw=self.f.tx()
        self.journal(self.active).replace(tx,raw)
        return tx

    def test_rotation_preserves_bytes_and_receipts_and_stales_old_scope(self):
        tx=self.committed()
        before=inventory(self.journal())
        result=rotate(self.journal(),before["state_sha256"])
        self.assertNotEqual(result["generation"],self.f.gen)
        new=replace(self.active,expected_generation=result["generation"])
        after=inventory(self.journal(new))
        self.assertEqual(before["documents"],after["documents"])
        self.assertEqual(before["receipts"],after["receipts"])
        for old in (self.active,self.maint):
            with self.assertRaisesRegex(AccessError,"^LOCKED$"):self.journal(old)
        with self.assertRaisesRegex(AccessError,"^STALE_GENERATION$"):
            self.journal(new).replace(tx,b"new")

    def test_pending_blocks_rotation_until_explicit_cancel(self):
        tx,raw=self.f.tx()
        self.journal(self.active).begin(tx,raw)
        with self.assertRaises(AccessError):inventory(self.journal())
        with self.assertRaises(AccessError):rotate(self.journal(),"0"*64)
        self.journal().recover(self.f.gen,self.f.rid,tx["fingerprint"],"cancel")
        before=inventory(self.journal())
        self.assertEqual(len(before["receipts"]),1)
        rotate(self.journal(),before["state_sha256"])
        self.assertEqual(self.f.file.read_bytes(),b"old")

    def test_maintenance_cannot_replace_and_no_MCP_recovery(self):
        tx,raw=self.f.tx()
        with self.assertRaisesRegex(AccessError,"^DENIED$"):self.journal().replace(tx,raw)
        self.assertNotIn("replace_document",tools_for(self.maint))
        self.assertNotIn("rotate_generation",tools_for(self.maint))
        self.assertIn("rotate_generation",tools_for(self.maint,maintenance=True))
        self.assertNotIn("rotate_generation",tools_for(self.active,maintenance=True))
        self.assertNotIn("recover_transaction",tools_for(self.active,maintenance=True))
        self.assertFalse(execute(self.maint,"replace_document",{},maintenance=True)[0])

    def test_state_mismatch_or_collision_refuses_rotation(self):
        before=inventory(self.journal())
        with self.assertRaisesRegex(AccessError,"^CHANGED$"):rotate(self.journal(),"0"*64)
        with patch("keelaryn_access.recovery_core.secrets.token_hex",return_value=self.f.gen):
            with self.assertRaises(AccessError):rotate(self.journal(),before["state_sha256"])
        self.assertEqual(inventory(self.journal()),before)

    def test_interrupted_rotation_locks_or_stales_config(self):
        before=inventory(self.journal())
        with patch("keelaryn_access.write_core.os.replace",side_effect=OSError(errno.EIO,"cut")):
            with self.assertRaises(OSError):rotate(self.journal(),before["state_sha256"])
        self.assertTrue((self.f.journal/".generation.tmp").exists())
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):self.journal()
        self.assertEqual(self.f.file.read_bytes(),b"old")

    def test_cut_after_generation_publish_old_config_locks(self):
        before=inventory(self.journal())
        original=os.replace
        def cut(*a,**kw):
            original(*a,**kw)
            raise OSError(errno.EIO,"cut")
        with patch("keelaryn_access.write_core.os.replace",side_effect=cut):
            with self.assertRaises(OSError):rotate(self.journal(),before["state_sha256"])
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):self.journal()
        self.assertEqual(self.f.file.read_bytes(),b"old")

    def test_invalid_utf8_or_corrupt_receipt_cannot_admit(self):
        self.committed()
        self.f.file.write_bytes(b"\xff")
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):inventory(self.journal())
        self.f.file.write_bytes(b"new")
        (self.f.receipts/(self.f.rid+".json")).write_bytes(b"{}")
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):self.journal()

    def test_backup_boundary_releases_on_failure_and_refusal(self):
        events=[]
        @contextmanager
        def lock(*args):
            events.append(("enter",args))
            try:yield
            finally:events.append("exit")
        def archive(name):
            events.append(name)
            raise RuntimeError("archive refused")
        with patch("keelaryn_access.recovery_core.common_lock",lock):
            with self.assertRaisesRegex(RuntimeError,"archive refused"):
                capture_under_lock("/synthetic/lock",1,2,archive,"archive")
        self.assertEqual(events,[("enter",("/synthetic/lock",1,2)),"archive","exit"])
        with patch("keelaryn_access.recovery_core.common_lock",side_effect=AccessError("BUSY")):
            with self.assertRaisesRegex(AccessError,"^BUSY$"):
                capture_under_lock("/synthetic/lock",1,2,archive,"archive")
        self.assertEqual(len(events),3)

    def test_same_maintenance_object_cannot_rotate_twice(self):
        j=self.journal()
        result=rotate(j,inventory(j)["state_sha256"])
        with self.assertRaisesRegex(AccessError,"^LOCKED$"):
            rotate(j,result["state_sha256"])

    def test_legacy_unbound_configuration_rejected(self):
        from keelaryn_access.interface import load_scope,WRITE_SCHEMA
        from keelaryn_access.write_core import encoded
        from pathlib import Path
        config=Path(self.f.temp.name)/"legacy.json"
        config.write_bytes(encoded({"schema":WRITE_SCHEMA,"root":str(self.f.docs),
            "allow":["sample.md"],"uid":os.geteuid(),"gid":os.getegid(),
            "dir_mode":"0750","file_mode":"0640","owner":"synthetic",
            "journal":str(self.f.journal),"lock":self.old.lock,
            "lock_dev":self.old.lock_dev,"lock_ino":self.old.lock_ino}))
        config.chmod(0o600)
        with self.assertRaisesRegex(AccessError,"^INVALID$"):
            load_scope(str(config))

    def test_independent_state_digest_detects_missing_old_receipt(self):
        self.committed()
        before=inventory(self.journal())
        path=self.f.receipts/(self.f.rid+".json")
        path.unlink()
        with self.assertRaisesRegex(AccessError,"^CHANGED$"):
            rotate(self.journal(),before["state_sha256"])
        self.assertEqual(self.f.file.read_bytes(),b"new")

    def test_target_pending_finish_then_rotation(self):
        tx,raw=self.f.tx()
        self.journal(self.active).begin(tx,raw)
        self.f.file.write_bytes(raw)
        receipt=self.journal().recover(self.f.gen,self.f.rid,tx["fingerprint"],"finish")["receipt"]
        self.assertEqual(receipt["result"],"committed")
        before=inventory(self.journal())
        result=rotate(self.journal(),before["state_sha256"])
        new=replace(self.active,expected_generation=result["generation"])
        self.assertEqual(inventory(self.journal(new))["receipts"],before["receipts"])
        self.assertEqual(self.f.file.read_bytes(),raw)

    def test_unbound_public_write_and_recovery_functions_denied(self):
        from keelaryn_access.write_core import replace_document,recover_transaction
        with self.assertRaisesRegex(AccessError,"^DENIED$"):
            replace_document(self.old,self.f.gen,self.f.rid,"synthetic","sample.md",digest(b"old"),"new")
        with self.assertRaisesRegex(AccessError,"^DENIED$"):
            recover_transaction(self.old,self.f.gen,self.f.rid,"0"*64,"cancel")

    def test_self_granted_recovery_configuration_denied(self):
        from keelaryn_access.interface import load_scope,RECOVERY_SCHEMA
        from keelaryn_access.write_core import encoded
        from pathlib import Path
        config=Path(self.f.temp.name)/"self-granted.json"
        settings={"schema":RECOVERY_SCHEMA,"root":str(self.f.docs),
            "allow":["sample.md"],"uid":os.geteuid(),"gid":os.getegid(),
            "dir_mode":"0750","file_mode":"0640","owner":"synthetic",
            "journal":str(self.f.journal),"lock":self.old.lock,
            "lock_dev":self.old.lock_dev,"lock_ino":self.old.lock_ino,
            "expected_generation":self.f.gen,"maintenance":True}
        for mode in (False,True):
            config.write_bytes(encoded({**settings,"maintenance":mode}))
            config.chmod(0o644)
            with self.assertRaises(AccessError):load_scope(str(config))
        self.assertEqual(self.f.file.read_bytes(),b"old")
