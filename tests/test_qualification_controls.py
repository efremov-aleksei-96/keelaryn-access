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


# v1.1: independent expected evidence fixture; no hosted qualification, sudo or real data.
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
from unittest.mock import patch
import qualification_diagnostics as d


class SafeDiagnostics(unittest.TestCase):
    def fixture(self):
        tests={"test_demo.X.test_a":None,"test_demo.X.test_b":"Description"}
        rows=[("out","G2_MUTATING_SYSCALL_BOUNDARIES 24 48"),
              ("err","test_a (test_demo.X.test_a) ... ok"),
              ("err","test_b (test_demo.X.test_b)"),("err","Description ... ok"),
              ("err","Ran 2 tests in 0.001s"),("err","OK"),
              ("out","G3_FULL_REGRESSION_PASS 2/2"),
              ("out","G1_READ_REGRESSION_ISOLATION_PASS"),
              ("out","G2_DISPOSABLE_QUALIFICATION_PASS"),
              ("out","G3_DISPOSABLE_QUALIFICATION_PASS")]
        def add(v):rows.append(("out",json.dumps(v)))
        add({"revision":"a"*40,"lock_sha256":"b"*64,"python":"3.12.3","libc":["glibc","2.39"]})
        add({"verified_wheel_payload_files":933})
        add({"g3_external_input_sha256":"c"*64,"g3_exact_subset_sha256":"c"*64})
        add({"g3_backup_input_sha256":"c"*64,"g3_capture_subset_sha256":"c"*64})
        add({"cli_mcp_cases":6,"stall":"timeout","unchanged":True})
        add({"isolation_probe":dict.fromkeys("allowed_positive clean_env ipv4_denied ipv6_denied no_capabilities no_new_privs protected_denied read_only_mounts separate_network uid write_denied".split(),True)})
        add(dict.fromkeys("g3_exact_capture g3_damaged_pending_preserved g3_unknown_temp_refused g3_shared_lock_and_no_inheritance g3_old_writer_stopped g3_clean_restore_role_remap g3_pending_reconciled g3_generation_fence g3_old_receipts_preserved g3_independent_reader".split(),True))
        add(dict(g2_cross_adapter=True,g2_lock_contention=True,g2_process_death_cuts=4,g2_cancel_nochange=True,g2_backup_visibility=True,g2_protected_unchanged=True))
        common="uid gid capabilities no_new_privs lock_inode config_code_lock_ro outside_denied config_write_denied lock_write_denied outside_write_denied ipv4_denied ipv6_denied read_allowed mount_policy"
        for lab in ("G2","OLD","NEW"):
            add({"lab":lab,"g2_filesystem":"ext4"})
            add({"lab":lab,"account_cleanup":True})
        add({"lab":"G2","g2_writer_probe":dict.fromkeys((common+" writer_dac").split(),True)})
        for lab in ("G2","NEW"):
            add({"lab":lab,"g2_reader_probe":dict.fromkeys((common+" backup_write_denied backup_journal_write_denied backup_lock_acquired").split(),True)})
        sets=[("G1",[2,3,4,5,6,7,8,9]),("G2",[2,3,4,5,7,8,10,11,12,14,15,16,18,19,21,22,23,24]),
              ("OLD",[1,3,4,5,6,7,8,9]),("NEW",[1,2,3,4,5,6,7,8,9])]
        for i,(lab,ids) in enumerate(sets,1):
            for n in ids:
                add({"lab":lab,"observed_nonroot_unit":f"ag1-{i:016x}-{n}.service","uid":45000+i,
                     "actual_interpreter":True,"exact_environment":True,"mount_policy":True,"separate_network":True})
        return tests,rows
    def validate(self,rows=None,rc=0,problem=None):
        tests,fixture=self.fixture()
        e=d.Evidence(tests,"a"*40,"b"*64,"c"*64)
        for stream,line in fixture if rows is None else rows:e.feed(stream,line.encode())
        return e,e.complete(rc,problem)
    def test_v01_complete_evidence(self):
        e,ok=self.validate()
        self.assertTrue(ok)
        self.assertEqual(len(e.lines),69)
        self.assertEqual(sum(map(len,e.units.values())),43)
        tests=d.inventory(Path(__file__).parent)
        _,rows=self.fixture()
        full=d.Evidence(tests,"a"*40,"b"*64,"c"*64)
        for stream,line in rows:
            if stream=="err":continue
            if line=="G3_FULL_REGRESSION_PASS 2/2":line=f"G3_FULL_REGRESSION_PASS {len(tests)}/{len(tests)}"
            full.feed(stream,line.encode())
        for name,doc in tests.items():
            header=f"{name.rsplit('.',1)[-1]} ({name})"
            if doc:
                full.feed("err",header.encode());full.feed("err",(doc+" ... ok").encode())
            else:full.feed("err",(header+" ... ok").encode())
        full.feed("err",f"Ran {len(tests)} tests in 0.001s".encode());full.feed("err",b"OK")
        self.assertTrue(full.complete(0,None))
        self.assertEqual(len(full.lines),len(tests)+67)
    def test_v02_missing_duplicate_typed_and_role_evidence(self):
        _,rows=self.fixture()
        for i in range(len(rows)):
            self.assertFalse(self.validate(rows[:i]+rows[i+1:])[1],i)
            self.assertFalse(self.validate(rows[:i]+[rows[i]]+rows[i:])[1],i)
        for old,new in [('933','933.0'),('"uid": 45001','"uid": true'),('"lab": "OLD"','"lab": "NEW"'),
                        ('"g2_process_death_cuts": 4','"g2_process_death_cuts": 4.0'),
                        ('"verified_wheel_payload_files": 933','"verified_wheel_payload_files": 0, "verified_wheel_payload_files": 933'),
                        ('"lab": "G2"','"lab": "G1"')]:
            mod=[(k,l.replace(old,new,1)) for k,l in rows]
            self.assertNotEqual(mod,rows)
            self.assertFalse(self.validate(mod)[1],old)
        self.assertFalse(self.validate(rows+[("out",'{"isolation_probe":{"uid":true,"uid":false}}')])[1])
    def test_v03_failure_veto_and_stream_separation(self):
        _,rows=self.fixture()
        line=d.PREFIX+d.canonical(dict(kind="PRIMARY",context="G1",operation="MOUNTINFO_READ",reason="COMMAND_FAILED",pid_relation="SAME_NUMBER",launcher_state="RUNNING"))
        for stream,text in [("out",line),("err",line),("out","G3_DIAG_V2 {}"),("out",line[:-1]),("out",line.replace("COMMAND_FAILED","secret")),("out",line.replace('"kind":"PRIMARY"','"kind":"CLEANUP"'))]:
            self.assertFalse(self.validate(rows+[(stream,text)])[1])
        split=[("out" if l=="Description ... ok" else k,l) for k,l in rows]
        self.assertFalse(self.validate(split)[1])
        self.assertFalse(self.validate(rows,rc=1)[1])
        self.assertFalse(self.validate(rows,problem="TIMEOUT")[1])
    def test_v04_observer_actual_boundaries(self):
        from qualify_disposable import Lab
        lab=object.__new__(Lab)
        lab.fixture=Path("/synthetic/fixture");lab.stage=Path("/synthetic")
        lab._failure_observation=lambda:("SAME_NUMBER","RUNNING")
        for response,exc,op,reason in [
            (None,d.CommandFailure("private"),"MOUNTINFO_READ","COMMAND_FAILED"),
            (b"bad mount line",None,"MOUNTINFO_PARSE","INVALID"),
            (b"1 0 0:1 / /synthetic/fixture rw - ext4 disk rw\n",None,"RO_MOUNT_POLICY","MISMATCH")]:
            out=[];rep=d.Reporter(out.append)
            with patch.object(d,"ACTIVE",rep),patch("qualify_disposable.root",side_effect=exc,return_value=SimpleNamespace(stdout=response)):
                with self.assertRaises(Exception):lab.observe_payload("123",99,"")
            v=d.strict(out[0][len(d.PREFIX):])
            self.assertEqual((v["operation"],v["reason"],v["pid_relation"]),(op,reason,"SAME_NUMBER"))
            self.assertNotIn("private",out[0])
        for context in ("G2","G3_CAPTURE","G3_FENCE","G3_RESTORE"):
            out=[];rep=d.Reporter(out.append)
            with self.assertRaises(d.Fault):
                with rep.guard(context,"PID_STABILITY",lambda:(_ for _ in ()).throw(OSError())):raise d.Fault("MISMATCH")
            self.assertEqual(d.strict(out[0][len(d.PREFIX):])["pid_relation"],"UNKNOWN")
            self.assertEqual(d.strict(out[0][len(d.PREFIX):])["context"],context)
        for op,exc,why in [("LAUNCHER",d.Fault("EXITED"),"EXITED"),("IDENTITY_WAIT",subprocess.TimeoutExpired("private",1),"TIMEOUT"),
                           ("NETNS_READ",OSError("private"),"OS_ERROR"),("LOCK_INODE_POLICY",d.PolicyFailure("private"),"MISMATCH")]:
            out=[];rep=d.Reporter(out.append)
            with self.assertRaises(Exception):
                with rep.guard("G2",op):raise exc
            self.assertEqual(d.strict(out[0][len(d.PREFIX):])["reason"],why)
        # Actual observer paths with mocked systemd/proc only.
        for failure,expected in [
            ("launcher","LAUNCHER"),("pid","PID_QUERY"),("exe","EXE_CMDLINE_READ"),
            ("status","STATUS_ENV_READ"),("identity","IDENTITY_POLICY"),
            ("property_read","UNIT_PROPERTY_READ"),("property_mismatch","UNIT_PROPERTY_POLICY"),
            ("net_read","NETNS_READ"),("net_same","NETNS_POLICY"),("drift","PID_STABILITY")]:
            lab=object.__new__(Lab);lab.python="/usr/bin/python3";lab.payload_env={}
            out=[];rep=d.Reporter(out.append);calls=[]
            def show(unit,prop):
                if prop=="MainPID":
                    calls.append(prop)
                    if failure=="pid":raise d.CommandFailure("private")
                    return "124" if failure=="drift" and len(calls)>1 else "123"
                if failure=="property_read":raise d.CommandFailure("private")
                return "no" if failure=="property_mismatch" else "yes"
            def root(*args,**kw):
                if args[0]=="systemctl":return SimpleNamespace(returncode=0,stdout=b"123")
                path=args[-1]
                if path.endswith("/exe"):
                    if failure=="exe":raise d.CommandFailure("private")
                    return SimpleNamespace(stdout=b"/usr/bin/python3")
                if path.endswith("/cmdline"):return SimpleNamespace(stdout=b"/usr/bin/python3"+bytes([0]))
                if path.endswith("/status") and failure=="status":raise d.CommandFailure("private")
                if path.endswith("/ns/net"):
                    if failure=="net_read":raise d.CommandFailure("private")
                    return SimpleNamespace(stdout=b"net:[1]" if failure=="net_same" else b"net:[2]")
                return SimpleNamespace(stdout=b"")
            with patch.object(d,"ACTIVE",rep),patch.object(lab,"show",side_effect=show),patch.object(lab,"expected_properties",return_value=(("NoNewPrivs","yes"),)),patch.object(lab,"observe_payload"),patch("qualify_disposable.root",side_effect=root),patch("qualify_disposable.os.readlink",return_value="net:[1]"),patch("qualify_disposable.process_identity",side_effect=d.PolicyFailure("private") if failure=="identity" else None,return_value=99):
                with self.assertRaises(Exception):
                    lab.inspect_running("unit",SimpleNamespace(poll=lambda:1 if failure=="launcher" else None),["/usr/bin/python3"])
            self.assertEqual(d.strict(out[0][len(d.PREFIX):])["operation"],expected,failure)
        lab=object.__new__(Lab);lab.python="/usr/bin/python3";out=[];rep=d.Reporter(out.append)
        with patch.object(d,"ACTIVE",rep),patch.object(lab,"show",return_value="0"),patch("qualify_disposable.time.monotonic",side_effect=[0,0,6,6]),patch("qualify_disposable.time.sleep"):
            with self.assertRaises(d.Fault):lab.inspect_running("unit",SimpleNamespace(poll=lambda:None),[lab.python])
        self.assertIn('"operation":"IDENTITY_WAIT"',out[0])
        from qualify_write import WriteLab
        lab=object.__new__(WriteLab);lab.writer_uid=99;lab.group_gid=88;lab.reader=False
        lab.fixture=Path("/fixture");lab.stage=Path("/stage");lab.coord=Path("/coord");lab.config=Path("/config")
        lab.docs=Path("/docs");lab.journal=Path("/journal");lab.lock=Path("/coord/lock");lab.lock_identity=(1,2)
        for failure,op in (("rw","RW_MOUNT_POLICY"),("lockread","LOCK_INODE_READ"),("lockpolicy","LOCK_INODE_POLICY")):
            out=[];rep=d.Reporter(out.append)
            with patch.object(d,"ACTIVE",rep),patch.object(lab,"check_mounts",return_value=""),patch("qualify_write.writable_mounts",side_effect=d.PolicyFailure("private") if failure=="rw" else None),patch("qualify_write.root",side_effect=d.CommandFailure("private") if failure=="lockread" else None,return_value=SimpleNamespace(stdout=b"9 9")):
                with self.assertRaises(Exception):lab.observe_payload("123",99,"Gid: 88 88 88 88"+chr(10)+"Groups: 88")
            self.assertIn('"operation":"'+op+'"',out[0])
    def test_v05_expected_negative_controls(self):
        from qualify_write import WriteLab
        from qualify_disposable import Lab
        lab=object.__new__(WriteLab);lab.config=Path("/synthetic")
        out=[];rep=d.Reporter(out.append)
        with patch.object(d,"ACTIVE",rep),patch.object(lab,"launch",return_value=("unit",[])),patch("qualify_write.command",return_value=SimpleNamespace(returncode=77,stdout=b"")):
            lab.crash("pending.json",{})
        self.assertFalse(rep.failed)
        with patch.object(d,"ACTIVE",rep),patch.object(lab,"launch",return_value=("unit",[])),patch("qualify_write.command",return_value=SimpleNamespace(returncode=76,stdout=b"")):
            with self.assertRaises(RuntimeError):lab.crash("pending.json",{})
        self.assertTrue(rep.failed)
        class Proc:
            returncode=1
            def __enter__(self):return self
            def __exit__(self,*_):return False
            def poll(self):return self.returncode
            def communicate(self,**_):return b'{"ok":false,"error":"DENIED"}',b""
        lab=object.__new__(Lab);lab.config=Path("/synthetic")
        rep=d.Reporter(lambda _:None)
        with patch.object(d,"ACTIVE",rep),patch.object(lab,"launch",return_value=("unit",[])),patch.object(lab,"inspect_running"),patch("qualify_disposable.subprocess.Popen",return_value=Proc()):
            self.assertEqual(lab.cli("read_document",{}),{"ok":False,"error":"DENIED"})
        self.assertFalse(rep.failed)
        from qualify_recovery import CaptureLab
        cap=object.__new__(CaptureLab)
        for attr in ("backup_helper","backup_source","wdata","lock","backup_runlock"):
            setattr(cap,attr,Path("/synthetic")/attr)
        cap.backup_sha="a"*64;cap.lock_identity=(1,2)
        for mode,rc,expected in (("busy",74,True),("temporary",75,True),("busy",75,False),("temporary",74,False)):
            proc=Proc();proc.returncode=rc;proc.communicate=lambda **_: (b"",b"")
            rep=d.Reporter(lambda _:None)
            with patch.object(d,"ACTIVE",rep),patch.object(cap,"launch",return_value=("unit",["--property=BindReadOnlyPaths=/synthetic"])),patch.object(cap,"inspect_running"),patch("qualify_recovery.subprocess.Popen",return_value=proc):
                if expected:self.assertIsNone(cap.capture(mode))
                else:
                    with self.assertRaises(RuntimeError):cap.capture(mode)
            self.assertEqual(rep.failed,not expected)
        for status,expected in (("timeout",True),("exit-code",False)):
            rep=d.Reporter(lambda _:None);proc=Proc();proc.wait=lambda **_:1;proc.stdout=SimpleNamespace(fileno=lambda:7)
            with patch.object(d,"ACTIVE",rep),patch.object(lab,"launch",return_value=("unit",[])),patch.object(lab,"inspect_running"),patch.object(lab,"show",side_effect=lambda u,k:status if k=="Result" else "0"),patch("qualify_disposable.subprocess.Popen",return_value=proc),patch("qualify_disposable.select.select",return_value=([proc.stdout],[],[])),patch("qualify_disposable.os.read",return_value=b""):
                if expected:lab.qualify_stall()
                else:
                    with self.assertRaises(RuntimeError):lab.qualify_stall()
            self.assertEqual(rep.failed,not expected)
    def test_v06_primary_and_nested_cleanup(self):
        out=[];rep=d.Reporter(out.append)
        with self.assertRaises(OSError):
            with rep.guard("G1","VERIFY"):
                try:
                    with rep.guard("G1","WIRE"):raise d.Fault("INVALID")
                finally:
                    try:
                        with rep.guard("G1","CLIENT_CLEANUP"):raise OSError("private")
                    finally:
                        with rep.guard("G1","LAB_CLEANUP"):raise OSError("private2")
        records=[d.strict(l[len(d.PREFIX):]) for l in out]
        self.assertEqual([(x["kind"],x["operation"]) for x in records],[("PRIMARY","WIRE"),("CLEANUP","CLIENT_CLEANUP"),("CLEANUP","LAB_CLEANUP")])
        out=[];rep=d.Reporter(out.append)
        with self.assertRaises(OSError):
            with rep.guard("G1","VERIFY"):
                with rep.guard("G1","LAB_CLEANUP"):raise OSError()
        self.assertEqual(len(out),1);self.assertIn('"kind":"CLEANUP"',out[0])
        with tempfile.TemporaryDirectory() as tmp:
            manager=tempfile.TemporaryDirectory(dir=tmp)
            with contextlib.redirect_stdout(io.StringIO()) as stream:d.private_input_cleanup(manager,Path(manager.name),rep)
            self.assertEqual(stream.getvalue().strip(),"G3_PRIVATE_INPUT_CLEANUP_PASS")
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                with self.assertRaises(d.Fault):d.private_input_cleanup(SimpleNamespace(cleanup=lambda:None),Path(tmp),rep)
            self.assertEqual(stream.getvalue(),"")
    def test_v07_bounded_dual_pipe_collection(self):
        def run(script,timeout=3):
            lines=[]
            rc,problem=d.collect([sys.executable,"-I","-B","-c",script],cwd=Path.cwd(),env={"PATH":"/usr/bin:/bin"},timeout=timeout,consumer=lambda stream,line:lines.append((stream,line)))
            return rc,problem,lines
        rc,why,rows=run("import os; os.write(1,b'x'*4096+b'\\n'); os.write(2,b'y\\n')")
        self.assertEqual((rc,why),(0,None));self.assertEqual(set(rows),{("out",b"x"*4096),("err",b"y")})
        rc,why,rows=run("import os;os.write(1,b'x'*4097+b'\\n');os.write(2,b'y\\n')")
        self.assertEqual(why,"LIMIT");self.assertNotIn(("out",b"x"*4097),rows)
        rc,why,rows=run("import os;[(os.write(1,b'x'*4095+b'\\n'),os.write(2,b'y'*4095+b'\\n')) for _ in range(257)]")
        self.assertEqual(why,"LIMIT")
        rc,why,rows=run("import os;[(os.write(1,b\x27x\x27*4095+bytes([10])),os.write(2,b\x27y\x27*4095+bytes([10]))) for _ in range(256)]")
        self.assertEqual((rc,why),(0,None))
        rc,why,rows=run("import os;os.write(1,b'partial')")
        self.assertEqual(why,"INVALID")
        rc,why,rows=run("import time;time.sleep(2)",timeout=.1)
        self.assertEqual(why,"TIMEOUT")
        # Descendant retaining a pipe must not keep collector blocked. It exits itself.
        rc,why,rows=run("import os,time;pid=os.fork();time.sleep(.5) if pid==0 else None;os._exit(0)",timeout=.1)
        self.assertEqual(why,"TIMEOUT")
        e=d.Evidence({},suite=True)
        with patch.object(d,"MAX_RECORDS",1):
            e.feed("out",d.MUTATION.encode());e.feed("err",b"OK")
        self.assertTrue(e.failed)
    def test_v08_no_raw_or_secret_echo(self):
        e,ok=self.validate()
        secret="private-synthetic-"+("z"*80)
        for l in (secret,base64.b64encode(secret.encode()).decode(),f'{{"secret":"{secret}"}}'):
            e.feed("out",l.encode())
        self.assertFalse(e.complete(0,None))
        self.assertFalse(any(secret in x[1] or base64.b64encode(secret.encode()).decode() in x[1] for x in e.lines))
        raw=b"x"*3141;pin=hashlib.sha256(raw).hexdigest()
        value=base64.b64encode(raw).decode()
        self.assertEqual(d.decode_input(value,pin),raw)
        for bad in (value[:-1],value+"\n","!"*4188,base64.b64encode(b"y"*3141).decode()):
            with self.assertRaises(Exception):d.decode_input(bad,pin)
    def test_v09_preserve_permanent_inventory(self):
        tests=d.inventory(Path(__file__).parent)
        self.assertEqual(len(tests),d.TEST_COUNT)
        self.assertEqual(len([k for k in tests if ".SafeDiagnostics." not in k]),90)
        self.assertEqual(len([k for k in tests if k.startswith("test_mcp_wire.")]),5)
    def test_v10_exact_collector_and_capacity(self):
        tests=d.inventory(Path(__file__).parent)
        self.assertLessEqual(len(tests)+68+d.MAX_DIAG,d.MAX_RECORDS)
        self.assertLessEqual(max(len(k)*2+len(v or "")+32 for k,v in tests.items()),d.MAX_LINE)
        self.assertLessEqual((len(tests)+68+d.MAX_DIAG)*(d.MAX_LINE+1),d.MAX_BYTES)
        # A real two-stream suite parser, used by parent and wrapper, not a test-only clone.
        e=d.Evidence({"test_demo.X.test_a":None},suite=True)
        for stream,line in [("out",d.MUTATION),("err","test_a (test_demo.X.test_a) ... ok"),("err","Ran 1 tests in 0.001s"),("err","OK")]:e.feed(stream,line.encode())
        self.assertTrue(e.complete(0,None))
        e.feed("out",b"G3_DIAG_V1 {}")
        self.assertFalse(e.complete(0,None))
