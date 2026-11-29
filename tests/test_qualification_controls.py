"""Fast synthetic controls; never launch a service."""
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import zipfile

from qualify_disposable import (verify_source, readonly_mounts, no_stage_mounts,
                                wheel_manifest, verify_payload, process_identity,
                                require_full_suite)


class QualificationControls(unittest.TestCase):
    def test_source_identity_and_untracked(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            paths = ("README.md", "LICENSE", "pyproject.toml",
                     "requirements-g1-linux-cp312-x86_64.txt",
                     "src/core.py", "tests/test_core.py")
            rows = []
            for name in paths:
                p = repo/name
                p.parent.mkdir(parents=True, exist_ok=True)
                raw = name.encode()
                p.write_bytes(raw)
                digest = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
                rows.append(f"100644 blob {digest}\t{name}".encode())
            tree = b"\0".join(rows)+b"\0"
            verify_source(repo, tree)
            shadow=repo/"json.py"
            shadow.write_text("unexpected")
            with self.assertRaises(RuntimeError):
                verify_source(repo,tree)
            shadow.unlink()
            extra = repo/"src"/"unexpected.py"
            extra.write_text("unexpected")
            with self.assertRaises(RuntimeError):
                verify_source(repo, tree)
            extra.unlink()
            (repo/"src"/"core.py").write_text("changed")
            with self.assertRaises(RuntimeError):
                verify_source(repo, tree)

    def test_actual_mount_readonly(self):
        row = "1 0 0:1 / /run/ag1/fixture ro - tmpfs tmpfs rw\n"
        readonly_mounts(row, (Path("/run/ag1/fixture"),))
        with self.assertRaises(RuntimeError):
            readonly_mounts(row.replace("fixture ro", "fixture rw"), (Path("/run/ag1/fixture"),))
        with self.assertRaises(RuntimeError):
            readonly_mounts("", (Path("/run/ag1/fixture"),))
        with self.assertRaises(RuntimeError):
            readonly_mounts(row+row, (Path("/run/ag1/fixture"),))

    def test_cleanup_nested_mount_refused(self):
        row = "1 0 0:1 / /run/ag1/fixture ro - tmpfs tmpfs rw\n"
        with self.assertRaises(RuntimeError):
            no_stage_mounts(row, Path("/run/ag1"))
        no_stage_mounts(row, Path("/run/other"))

    def test_locked_payload_identity_and_extras(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wh = root/"wheels"
            wh.mkdir()
            wheel = wh/"synthetic-1-py3-none-any.whl"
            with zipfile.ZipFile(wheel,"w") as z:
                z.writestr("example.py", b"synthetic")
                z.writestr("synthetic-1.dist-info/RECORD", b"")
            pins = {"synthetic":("1",hashlib.sha256(wheel.read_bytes()).hexdigest())}
            expected, generated = wheel_manifest(wh,pins)
            site = root/"site"
            site.mkdir()
            (site/"example.py").write_bytes(b"synthetic")
            verify_payload(site,expected)
            for name in ("extra.py","example.py"):
                p=site/name
                p.write_bytes(b"tampered")
                with self.assertRaises(RuntimeError):
                    verify_payload(site,expected)
                if name=="extra.py":
                    p.unlink()
                else:
                    p.write_bytes(b"synthetic")
            (site/"example.py").unlink()
            with self.assertRaises(RuntimeError):
                verify_payload(site,expected)
            wheel.write_bytes(b"wrong wheel")
            with self.assertRaises(RuntimeError):
                wheel_manifest(wh,pins)

    def test_wheel_rejects_path_escape_and_pth(self):
        with tempfile.TemporaryDirectory() as tmp:
            wh=Path(tmp)
            wheel=wh/"synthetic-1-py3-none-any.whl"
            for name in ("../outside.py","startup.pth","sitecustomize.py"):
                with zipfile.ZipFile(wheel,"w") as z:
                    z.writestr(name,b"synthetic")
                    z.writestr("synthetic-1.dist-info/RECORD",b"")
                pins={"synthetic":("1",hashlib.sha256(wheel.read_bytes()).hexdigest())}
                with self.assertRaises(RuntimeError):
                    wheel_manifest(wh,pins)

    def test_actual_process_identity_rejects_admin_and_env(self):
        status="Uid:\t2000 2000 2000 2000\nNoNewPrivs:\t1\nCapEff:\t0\nCapBnd:\t0\nCapPrm:\t0\n"
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"}
        raw=b"PATH=/usr/bin:/bin\0LANG=C.UTF-8\0"
        self.assertEqual(process_identity(status,raw,env,1000),2000)
        for bad in (status.replace("2000","1000"),status.replace("2000","0",1),
                    status.replace("CapEff:\t0","CapEff:\t1"),
                    status.replace("NoNewPrivs:\t1","NoNewPrivs:\t0")):
            with self.assertRaises(RuntimeError):
                process_identity(bad,raw,env,1000)
        for bad in (raw+b"SECRET=synthetic\0",raw+b"LANG=C.UTF-8\0",
                    raw.replace(b"/usr/bin:/bin",b"/synthetic")):
            with self.assertRaises(RuntimeError):
                process_identity(status,bad,env,1000)

    def test_regression_gate_rejects_skips_and_incomplete_results(self):
        def result(**changes):
            return SimpleNamespace(**({"testsRun":41,"wasSuccessful":lambda:True,
                 "skipped":[],"expectedFailures":[],"unexpectedSuccesses":[]} | changes))
        require_full_suite(result(),41)
        for bad in (result(testsRun=0),result(testsRun=40),result(skipped=[1]),
                    result(expectedFailures=[1]),result(unexpectedSuccesses=[1]),
                    result(wasSuccessful=lambda:False)):
            with self.assertRaises(RuntimeError):
                require_full_suite(bad,41)

    def test_g2_mount_validator_rejects_ro_missing_and_ambiguous(self):
        from qualify_write import writable_mounts
        row="1 0 0:1 / /var/lib/synthetic rw - ext4 disk rw\n"
        writable_mounts(row,("/var/lib/synthetic",))
        for bad in ("",row+row,row.replace("synthetic rw","synthetic ro")):
            with self.assertRaises(RuntimeError):
                writable_mounts(bad,("/var/lib/synthetic",))

    def test_g2_metadata_validator_rejects_wrong_identity(self):
        from qualify_write import document_metadata
        self.assertEqual(document_metadata(b"45000 45001 640 1 42 10\n"),(42,10))
        for bad in (b"0 45001 640 1 42 10",b"45000 0 640 1 42 10",
                    b"45000 45001 644 1 42 10",b"45000 45001 640 2 42 10",
                    b"45000 45001 640 1 0 10",b"malformed"):
            with self.assertRaises(RuntimeError):
                document_metadata(bad)

    def test_g2_account_identity_rejects_existing_role_mismatch(self):
        from qualify_write import account_identity
        user=b"agw0123456789abcdef:x:45000:45001::/nonexistent:/usr/sbin/nologin\n"
        group=b"agg0123456789abcdef:x:45001:\n"
        account_identity(user,"passwd","agw0123456789abcdef",45000,45001)
        account_identity(group,"group","agg0123456789abcdef",45001,45001)
        for bad in (user.replace(b"45000",b"0"),user.replace(b"45001",b"0"),
                    user.replace(b"/usr/sbin/nologin",b"/bin/sh"),user.replace(b"/nonexistent",b"/home/test")):
            with self.assertRaises(RuntimeError):
                account_identity(bad,"passwd","agw0123456789abcdef",45000,45001)
        with self.assertRaises(RuntimeError):
            account_identity(group.rstrip()+b"member","group","agg0123456789abcdef",45001,45001)
