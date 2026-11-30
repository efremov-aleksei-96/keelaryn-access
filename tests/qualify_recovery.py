"""G3 disposable qualification; exact private input supplied externally."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile

from qualify_disposable import ENV, REPO, command, require, root, verify_payload, readonly_mounts
from qualify_write import WriteLab, GEN
import qualification_diagnostics as diag
from recovery_archive import verify_archive, restore_data, sha, qualified_capture_subset

CAPTURE=r"""
import contextlib,fcntl,hashlib,io,os,stat,subprocess,sys,tempfile
from pathlib import Path
from keelaryn_access.read_core import AccessError
from keelaryn_access.write_core import common_lock
from keelaryn_access.recovery_core import capture_under_lock
helper,source,digest,tree,lock,dev,ino,runlock,mode=sys.argv[1:]
sys.path.insert(0,str(Path(helper).parent))
from recovery_archive import local_capture
if sys.stdin.buffer.read(1)!=b"x":raise SystemExit(70)
capture=local_capture(Path(source).read_bytes(),digest,Path(tree))
dev,ino=int(dev),int(ino)
fd=os.open(runlock,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
try:
    st=os.fstat(fd)
    if not (stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
            and stat.S_IMODE(st.st_mode)==0o600 and not os.get_inheritable(fd)):
        raise SystemExit(71)
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    def checked_capture(archive):
        matched=[]
        for name in os.listdir("/proc/self/fd"):
            try:info=os.fstat(int(name))
            except OSError:continue
            if (info.st_dev,info.st_ino)==(dev,ino):matched.append(int(name))
        if not matched or any(os.get_inheritable(x) for x in matched):raise SystemExit(72)
        child="import os,sys; ids={tuple(map(int,sys.argv[1:3])),tuple(map(int,sys.argv[3:5]))}\nfor n in os.listdir('/proc/self/fd'):\n try: s=os.fstat(int(n))\n except OSError: continue\n if (s.st_dev,s.st_ino) in ids: raise SystemExit(1)"
        result=subprocess.run([sys.executable,"-B","-S","-c",child,str(dev),str(ino),
                               str(st.st_dev),str(st.st_ino)],close_fds=False,
                              capture_output=True,timeout=3)
        if result.returncode!=0:raise SystemExit(78)
        try:
            with common_lock(lock,dev,ino):raise SystemExit(73)
        except AccessError as exc:
            if str(exc)!="BUSY":raise
        return capture(archive)
    with tempfile.TemporaryDirectory(prefix="g3-backup-") as temp:
        archive=Path(temp)/"archive.tar.gz"
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                digest_out=capture_under_lock(lock,dev,ino,checked_capture,archive)
        except AccessError as exc:
            if mode=="busy" and str(exc)=="BUSY" and not archive.exists():raise SystemExit(74)
            raise
        except RuntimeError as exc:
            if mode=="temporary" and str(exc)=="unexpected sensitive or temporary filename" and not archive.exists():raise SystemExit(75)
            raise
        if mode!="normal":raise SystemExit(76)
        with common_lock(lock,dev,ino):pass
        if not 0<archive.stat().st_size<=16*1024*1024:raise SystemExit(79)
        raw=archive.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=digest_out:raise SystemExit(77)
        sys.stdout.buffer.write(digest_out.encode("ascii")+b"\n"+raw)
finally:
    os.close(fd)
"""


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def pending_for(request):
    base={"schema":"keelaryn-access.transaction.v1","generation":request["generation"],
          "request_id":request["request_id"],"owner":request["owner"],"path":request["path"],
          "action":"replace","old_sha256":request["expected_sha256"],
          "new_sha256":sha(request["content"].encode())}
    return {**base,"fingerprint":sha(canonical(base))}


class CaptureLab(WriteLab):
    lab_id="OLD"
    diagnostic_context="G3_CAPTURE"
    data_name="synthetic-data"

    def prepare_capture(self,source,source_sha):
        self.backup_source=self.stage/"backup-input.py"
        self.backup_helper=self.stage/"recovery_archive.py"
        self.backup_runlock=self.coord/"backup.run.lock"
        subset=qualified_capture_subset(source,source_sha)
        self.install(self.backup_source,subset,0,0,"0444")
        self.install(self.backup_helper,(REPO/"tests/recovery_archive.py").read_bytes(),0,0,"0444")
        self.install(self.backup_runlock,b"",self.reader_uid,self.group_gid,"0600")
        self.backup_sha=sha(subset)
        print(json.dumps({"g3_backup_input_sha256":source_sha,"g3_capture_subset_sha256":self.backup_sha}))

    def observe_payload(self,pid,uid,status):
        super().observe_payload(pid,uid,status)
        if self.reader:
            self.check_mounts(pid,(self.backup_source,self.backup_helper))

    def capture(self,mode="normal"):
        with diag.guard("G3_CAPTURE","CAPTURE"):
            self.reader=True
            try:
                unit,argv=self.launch("-c",CAPTURE,str(self.backup_helper),str(self.backup_source),
                    self.backup_sha,str(self.wdata),str(self.lock),*map(str,self.lock_identity),
                    str(self.backup_runlock),mode,lifetime=60)
                bind=next(i for i,a in enumerate(argv) if a.startswith("--property=BindReadOnlyPaths="))
                argv[bind]+=" "+str(self.backup_source)+" "+str(self.backup_helper)
                with diag.managed(subprocess.Popen(argv,env=ENV,cwd=REPO,stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE),"G3_CAPTURE","CAPTURE","CLIENT_CLEANUP") as proc:
                    try:
                        self.inspect_running(unit,proc,argv)
                        out,_=proc.communicate(input=b"x",timeout=40)
                        require(proc.returncode=={"normal":0,"busy":74,"temporary":75}[mode],
                                "actual backup capture result")
                        if mode!="normal":
                            require(not out,"unexpected archive output")
                            return None
                        digest,sep,raw=out.partition(b"\n")
                        require(sep==b"\n" and digest.decode("ascii")==sha(raw),"capture digest")
                        return raw,digest.decode("ascii")
                    except Exception as exc:
                        if diag.ACTIVE:diag.ACTIVE.capture(exc,"G3_CAPTURE","CAPTURE")
                        raise
                    finally:
                        with diag.guard("G3_CAPTURE","CLIENT_CLEANUP"):
                            if proc.poll() is None:proc.kill()
            finally:self.reader=False

    def expected_archive(self,document,receipt,pending):
        expected={}
        for name,uid,gid,mode in (
            ("",0,0,0o755),("docs",self.writer_uid,self.group_gid,0o750),
            ("journal",self.writer_uid,self.group_gid,0o750),
            ("journal/receipts",self.writer_uid,self.group_gid,0o750)):
            expected["synthetic-data"+("/"+name if name else "")]=("dir",mode,uid,gid,0,None)
        files={
            "docs/sample.md":(document,self.writer_uid,self.group_gid,0o640),
            "journal/generation.json":(json.dumps({"schema":"keelaryn-access.generation.v1",
                                                    "generation":GEN}).encode(),
                                       self.writer_uid,self.group_gid,0o640),
            "journal/pending.json":(pending,self.writer_uid,self.group_gid,0o640),
            "journal/receipts/"+receipt["request_id"]+".json":(
                canonical(receipt),self.writer_uid,self.group_gid,0o640),
            "config.json":(self.config_bytes,0,0,0o644),
            "maintenance.json":(self.maintenance_bytes,0,0,0o644),
            "outside.md":(self.outside_bytes,0,0,0o666)}
        for name,(raw,uid,gid,mode) in files.items():
            expected["synthetic-data/"+name]=("file",mode,uid,gid,len(raw),sha(raw))
        return expected

    def stop_old_writer(self):
        prior=self.diagnostic_context
        self.diagnostic_context="G3_FENCE"
        try:
            with diag.guard("G3_FENCE","FENCE"):
                unit,argv=self.launch("-m","keelaryn_access.cli","--config",str(self.config))
                with diag.managed(subprocess.Popen(argv,env=ENV,cwd=REPO,stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE),"G3_FENCE","FENCE","CLIENT_CLEANUP") as proc:
                    try:
                        self.inspect_running(unit,proc,argv)
                        pid=self.show(unit,"MainPID")
                        require(pid.isdecimal() and int(pid)>1,"old writer missing")
                        require(self.show(unit,"KillMode")=="control-group","old unit kill boundary")
                        cgroup=self.show(unit,"ControlGroup")
                        require(cgroup=="/system.slice/"+unit,"unexpected old unit cgroup")
                        root("systemctl","stop",unit)
                        proc.communicate(timeout=10)
                        require(proc.poll() is not None,"old launcher did not exit")
                        events=Path("/sys/fs/cgroup")/cgroup.lstrip("/")/"cgroup.events"
                        present=root("test","-e",events,check=False).returncode
                        require(present in (0,1),"old cgroup observation failed")
                        if present==0:
                            require("populated 0" in root("cat",events).stdout.decode().splitlines(),
                                    "old cgroup populated")
                        state=self.show(unit,"LoadState")
                        require(state=="not-found" or (state=="loaded" and
                                self.show(unit,"MainPID")=="0" and
                                self.show(unit,"ActiveState")=="inactive"),"old writer not fenced")
                    except Exception as exc:
                        if diag.ACTIVE:diag.ACTIVE.capture(exc,"G3_FENCE","FENCE")
                        raise
                    finally:
                        with diag.guard("G3_FENCE","CLIENT_CLEANUP"):
                            if proc.poll() is None:proc.kill()
        finally:self.diagnostic_context=prior


class RestoreLab(WriteLab):
    lab_id="NEW"
    diagnostic_context="G3_RESTORE"
    writer_uid,reader_uid,group_gid=45003,45005,45004


def qualify_recovery(site,expected,source,backup_source,backup_sha):
    with diag.guard("G3_CAPTURE","SETUP"):old=CaptureLab(site,expected,source)
    try:
        with diag.guard("G3_CAPTURE","SETUP"):old.setup()
        with diag.guard("G3_CAPTURE","INPUT"):old.prepare_capture(backup_source,backup_sha)
        old.expected_receipts={}
        initial=old.request(21,"restored synthetic document\n")
        receipt=old.receipt(old.cli("replace_document",initial),initial,"committed")
        document=initial["content"].encode()
        req=old.request(22,"must never be automatically replayed")
        pending=pending_for(req)
        old.crash("pending.json",req)
        require(old.document()[0]==document and old.status(req)["pending"]==pending,
                "independent pending identity")
        with diag.guard("G3_CAPTURE","LOCK"):
            fd=os.open(old.lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                old.capture("busy")
            except Exception as exc:
                if diag.ACTIVE:diag.ACTIVE.capture(exc,"G3_CAPTURE","LOCK")
                raise
            finally:
                with diag.guard("G3_CAPTURE","CLIENT_CLEANUP"):os.close(fd)
        raw,digest=old.capture()
        verified=verify_archive(raw,digest,old.expected_archive(document,receipt,canonical(pending)))
        bad=b"synthetic damaged pending"
        old.install(old.journal/"pending.json",bad,old.writer_uid,old.group_gid,"0640")
        raw,digest=old.capture()
        verify_archive(raw,digest,old.expected_archive(document,receipt,bad))
        require(old.cli("replace_document",req)=={"ok":False,"error":"LOCKED"},
                "damaged journal admitted")
        old.install(old.journal/"pending.json",canonical(pending),old.writer_uid,old.group_gid,"0640")
        tmp=old.docs/".synthetic.tmp"
        old.install(tmp,b"synthetic orphan",old.writer_uid,old.group_gid,"0640")
        old.capture("temporary")
        require(root("cat",tmp).stdout==b"synthetic orphan","Backup deleted unknown temp")
        root("rm","--",tmp)
        require(old.config.read_bytes()==old.config_bytes and old.maintenance_config.read_bytes()==old.maintenance_bytes
                and old.outside.read_bytes()==old.outside_bytes,"protected sibling drift")
        verify_payload(old.stage/"src",old.source);verify_payload(old.stage/"deps",old.expected)
        old.stop_old_writer()
        old_path=old.stage
        old_ids=(old.writer_uid,old.reader_uid,old.group_gid)
    except Exception as exc:
        if diag.ACTIVE:diag.ACTIVE.capture(exc,"G3_CAPTURE","VERIFY")
        raise
    finally:
        with diag.guard("G3_CAPTURE","LAB_CLEANUP"):old.cleanup()
    require(not old_path.exists(),"old fixture still available")
    for kind,identity in (("passwd",old_ids[0]),("passwd",old_ids[1]),("group",old_ids[2])):
        require(command(["getent",kind,str(identity)],check=False).returncode==2,"old identity remains")
    data={k:v for k,v in verified.items() if k.startswith(("synthetic-data/docs/","synthetic-data/journal/"))}
    with diag.managed(tempfile.TemporaryDirectory(prefix="g3-clean-restore-"),"G3_RESTORE","RESTORE","RESTORE_CLEANUP") as d:
        restored=Path(d)/"restored"
        with diag.guard("G3_RESTORE","RESTORE"):restore_data(data,restored)
        with diag.guard("G3_RESTORE","SETUP"):new=RestoreLab(site,expected,source)
        try:
            with diag.guard("G3_RESTORE","SETUP"):new.setup()
            with diag.guard("G3_RESTORE","RESTORE"):
                require(not set((new.writer_uid,new.reader_uid,new.group_gid))&set(old_ids),
                        "roles not remapped")
                active=new.config
                root("rm","--",active)
                new.config=new.maintenance_config
                for name,raw in data.items():
                    rel=name.removeprefix("synthetic-data/")
                    require((restored/rel).read_bytes()==raw,"independent clean restore drift")
                    target=new.wdata/rel
                    new.install(target,raw,new.writer_uid,new.group_gid,"0640")
                    expected_meta=f"{new.writer_uid} {new.group_gid} 640 1 {len(raw)}"
                    require(root("stat","-c","%u %g %a %h %s",target).stdout.decode().strip()==expected_meta,
                            "remapped file metadata")
                for directory in (new.docs,new.journal,new.receipts):
                    require(root("stat","-c","%u %g %a",directory).stdout.decode().strip()==
                            f"{new.writer_uid} {new.group_gid} 750","remapped directory metadata")
            new.cli_operation="RECONCILE"
            with diag.guard("G3_RESTORE","RECONCILE"):
                require(new.cli("replace_document",req)=={"ok":False,"error":"DENIED"},"maintenance write")
                require(new.cli("rotate_generation",{"expected_state_sha256":"0"*64})
                        =={"ok":False,"error":"LOCKED"},"rotation hid pending")
                cancelled=new.cli("recover_transaction",{"generation":GEN,"request_id":req["request_id"],
                    "fingerprint":pending["fingerprint"],"action":"cancel"})
                expected_cancel={**pending,"result":"cancelled"}
                require(cancelled=={"ok":True,"result":{"receipt":expected_cancel,
                    "current_sha256":sha(document)}},"independent cancellation mismatch")
                state={"documents":{"sample.md":sha(document)},
                       "receipts":{receipt["request_id"]:sha(canonical(receipt)),
                                   req["request_id"]:sha(canonical(expected_cancel))},
                       "generation_sha256":sha(data["synthetic-data/journal/generation.json"]),
                       "generation":GEN}
                expected_digest=sha(canonical(state))
                require(new.cli("recovery_inventory",{})=={"ok":True,"result":{
                    **state,"state_sha256":expected_digest}},"restored inventory mismatch")
            new.cli_operation="ROTATE"
            with diag.guard("G3_RESTORE","ROTATE"):
                rotation=new.cli("rotate_generation",{"expected_state_sha256":expected_digest})
                require(rotation["ok"] is True,"generation rotation failed")
                fresh=rotation["result"]["generation"]
                require(isinstance(fresh,str) and len(fresh)==32 and fresh!=GEN,"generation fence")
                require(new.cli("transaction_status",{})=={"ok":False,"error":"LOCKED"},
                        "old maintenance config not fenced")
                require(new.document()[0]==document,"rotation changed document")
            new.cli_operation="ADMIT"
            with diag.guard("G3_RESTORE","ADMIT"):
                settings=json.loads(new.config_bytes)
                settings.update(expected_generation=fresh,maintenance=False)
                new.install(active,json.dumps(settings).encode(),0,0,"0644")
                new.config=active
                for previous in (initial,req):
                    require(new.cli("replace_document",previous)=={"ok":False,"error":"STALE_GENERATION"},
                            "old request replayed")
                final={**new.request(23,"new generation synthetic\n"),"generation":fresh}
                expected_final={**pending_for(final),"result":"committed"}
                require(new.cli("replace_document",final)=={"ok":True,"result":{"receipt":expected_final,
                    "current_sha256":sha(final["content"].encode())}},"new writer result")
            new.cli_operation="CLI"
            backup=new.probe(reader=True)
            require(backup["document"]==final["content"] and backup["pending"] is False and
                    backup["generation"]=={"schema":"keelaryn-access.generation.v1","generation":fresh}
                    and backup["receipts"]=={x["request_id"]+".json":x for x in
                                            (receipt,expected_cancel,expected_final)},"remapped reader evidence")
            verify_payload(new.stage/"src",new.source);verify_payload(new.stage/"deps",new.expected)
        except Exception as exc:
            if diag.ACTIVE:diag.ACTIVE.capture(exc,"G3_RESTORE","VERIFY")
            raise
        finally:
            with diag.guard("G3_RESTORE","LAB_CLEANUP"):new.cleanup()
    print(json.dumps({"g3_exact_capture":True,"g3_damaged_pending_preserved":True,
        "g3_unknown_temp_refused":True,"g3_shared_lock_and_no_inheritance":True,
        "g3_old_writer_stopped":True,"g3_clean_restore_role_remap":True,
        "g3_pending_reconciled":True,"g3_generation_fence":True,
        "g3_old_receipts_preserved":True,"g3_independent_reader":True}))
    print("G3_DISPOSABLE_QUALIFICATION_PASS")
