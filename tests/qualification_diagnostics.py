"""Qualification-only bounded diagnostics. No service operations in this module."""
import ast
import base64
import hashlib
import stat
import tempfile
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time

MAX_BYTES=2*1024*1024
MAX_LINE=4096
MAX_RECORDS=1024
MAX_DIAG=16
TEST_COUNT=100
PREFIX="G3_DIAG_V1 "
OPS={
    "WRAPPER":"INPUT SOURCE COLLECT EVIDENCE INPUT_CLEANUP",
    "SUITE":"COLLECT INVENTORY",
    "G1":"SETUP PROBE LAUNCH WIRE STALL CLI VERIFY CLIENT_CLEANUP LAB_CLEANUP",
    "G2":"SETUP PROBE LAUNCH WIRE CLI LOCK CRASH VERIFY CLIENT_CLEANUP LAB_CLEANUP",
    "G3_CAPTURE":"SETUP INPUT CAPTURE CLI CRASH LOCK VERIFY CLIENT_CLEANUP LAB_CLEANUP",
    "G3_FENCE":"LAUNCH FENCE VERIFY CLIENT_CLEANUP LAB_CLEANUP",
    "G3_RESTORE":"RESTORE SETUP CLI RECONCILE ROTATE ADMIT PROBE VERIFY CLIENT_CLEANUP LAB_CLEANUP RESTORE_CLEANUP",
}
OBS=set("LAUNCHER PID_QUERY EXE_CMDLINE_READ IDENTITY_WAIT STATUS_ENV_READ IDENTITY_POLICY UNIT_PROPERTY_READ UNIT_PROPERTY_POLICY MOUNTINFO_READ MOUNTINFO_PARSE RO_MOUNT_POLICY RW_MOUNT_POLICY LOCK_INODE_READ LOCK_INODE_POLICY NETNS_READ NETNS_POLICY PID_STABILITY".split())
OPS={k:set(v.split())|(OBS if k not in ("WRAPPER","SUITE") else set()) for k,v in OPS.items()}
REASONS=set("UNKNOWN COMMAND_FAILED TIMEOUT OS_ERROR INVALID MISMATCH EXITED NONZERO LIMIT MISSING".split())
CLEANUP={"CLIENT_CLEANUP","LAB_CLEANUP","RESTORE_CLEANUP","INPUT_CLEANUP"}
PID={"NA","UNKNOWN","SAME_NUMBER","CHANGED","ABSENT"}
LAUNCH={"NA","UNKNOWN","RUNNING","EXITED"}
KEYS={"kind","context","operation","reason","pid_relation","launcher_state"}
class Fault(RuntimeError):
    def __init__(self,reason):
        super().__init__(reason)
        self.reason=reason
class CommandFailure(RuntimeError):
    pass
class PolicyFailure(RuntimeError):
    pass
def reason(exc):
    if isinstance(exc,Fault) and exc.reason in REASONS:return exc.reason
    if isinstance(exc,CommandFailure):return "COMMAND_FAILED"
    if isinstance(exc,subprocess.TimeoutExpired):return "TIMEOUT"
    if isinstance(exc,OSError):return "OS_ERROR"
    if isinstance(exc,PolicyFailure):return "MISMATCH"
    if isinstance(exc,(ValueError,UnicodeError,KeyError)):return "INVALID"
    return "UNKNOWN"
def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def strict(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError("duplicate")
            d[k]=v
        return d
    def invalid(_):raise ValueError("nonfinite")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def valid_diag(v):
    if type(v) is not dict or set(v)!=KEYS or any(type(x) is not str for x in v.values()):return False
    c,o=v["context"],v["operation"]
    if c not in OPS or o not in OPS[c] or v["reason"] not in REASONS:return False
    if v["kind"]!=("CLEANUP" if o in CLEANUP else "PRIMARY"):return False
    if v["pid_relation"] not in PID or v["launcher_state"] not in LAUNCH:return False
    return (v["pid_relation"]!="NA" and v["launcher_state"]!="NA") if o in OBS else (v["pid_relation"]==v["launcher_state"]=="NA")
class Reporter:
    def __init__(self,emit=None):
        self.emit=emit or (lambda s:print(s,flush=True))
        self.primary=False;self.count=0;self.failed=False;self.seen=[]
    def record(self,context,operation,why,pid="NA",launcher="NA"):
        kind="CLEANUP" if operation in CLEANUP else "PRIMARY"
        self.failed=True
        if kind=="PRIMARY" and self.primary:return
        self.primary|=kind=="PRIMARY"
        v=dict(kind=kind,context=context,operation=operation,reason=why,pid_relation=pid,launcher_state=launcher)
        if not valid_diag(v):raise Fault("INVALID")
        if self.count>=MAX_DIAG:
            # Reserved malformed overflow is a sticky failure at receiver; bounded sentinel once.
            if self.count==MAX_DIAG:
                try:self.emit("G3_DIAG_OVERFLOW")
                except Exception:pass
            self.count+=1
            return
        self.count+=1
        try:self.emit(PREFIX+canonical(v))
        except Exception:pass
    def capture(self,exc,context,operation,observe=None,override=None):
        if any(x is exc for x in self.seen):return
        if len(self.seen)<MAX_DIAG:self.seen.append(exc)
        pid=launcher="NA"
        if operation in OBS:
            pid=launcher="UNKNOWN"
            if observe:
                try:pid,launcher=observe()
                except Exception:pass
        try:self.record(context,operation,override or reason(exc),pid,launcher)
        except Exception:self.failed=True
    @contextmanager
    def guard(self,context,operation,observe=None,override=None):
        try:yield
        except Exception as exc:
            self.capture(exc,context,operation,observe,override)
            raise

# No reporter active when imported by the ordinary regression suite.
ACTIVE=None
@contextmanager
def guard(context,operation,observe=None,override=None):
    if ACTIVE is None:
        yield
    else:
        with ACTIVE.guard(context,operation,observe,override):yield

@contextmanager
def managed(manager,context,operation,cleanup):
    with guard(context,operation):
        value=manager.__enter__()
    try:
        yield value
    except BaseException as exc:
        if ACTIVE is not None and isinstance(exc,Exception):
            ACTIVE.capture(exc,context,operation)
        with guard(context,cleanup):
            suppressed=manager.__exit__(type(exc),exc,exc.__traceback__)
        if not suppressed:raise
    else:
        with guard(context,cleanup):manager.__exit__(None,None,None)

def inventory(directory):
    found={}
    for p in sorted(Path(directory).glob("test_*.py")):
        for c in ast.parse(p.read_bytes()).body:
            if isinstance(c,ast.ClassDef):
                for n in c.body:
                    if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name.startswith("test_"):
                        k=p.stem+"."+c.name+"."+n.name
                        if k in found:raise Fault("INVALID")
                        doc=ast.get_docstring(n,clean=False)
                        found[k]=doc.splitlines()[0].strip() if doc else None
    return found

# Collector sends individual bounded binary lines to consumer. No raw spool.
def collect(argv,*,cwd,env,timeout,consumer):
    deadline=time.monotonic()+timeout
    total=0;failed=None;buffers={};discard=set()
    def flag(why):
        nonlocal failed
        if failed is None:failed=why
    with selectors.DefaultSelector() as sel:
        proc=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            for name,pipe in (("out",proc.stdout),("err",proc.stderr)):
                os.set_blocking(pipe.fileno(),False);sel.register(pipe,selectors.EVENT_READ,name)
                buffers[name]=bytearray()
            while sel.get_map() or proc.poll() is None:
                remaining=deadline-time.monotonic()
                if remaining<=0:flag("TIMEOUT");break
                if not sel.get_map():
                    try:proc.wait(timeout=remaining)
                    except subprocess.TimeoutExpired:flag("TIMEOUT")
                    break
                for key,_ in sel.select(min(remaining,.25)):
                    name=key.data
                    try:chunk=os.read(key.fd,65536)
                    except BlockingIOError:continue
                    if not chunk:
                        sel.unregister(key.fileobj)
                        if buffers[name] or name in discard:flag("INVALID")
                        continue
                    total+=len(chunk)
                    if total>MAX_BYTES:
                        flag("LIMIT");buffers={k:bytearray() for k in buffers}
                        continue
                    parts=chunk.split(b"\n")
                    for i,part in enumerate(parts):
                        end=i<len(parts)-1
                        if name not in discard:
                            if len(buffers[name])+len(part)>MAX_LINE:
                                flag("LIMIT");buffers[name].clear();discard.add(name)
                            else:buffers[name].extend(part)
                        if end:
                            if name not in discard:
                                try:consumer(name,bytes(buffers[name]))
                                except Exception:flag("INVALID")
                            buffers[name].clear();discard.discard(name)
            if proc.poll() is None:
                proc.kill()
                try:proc.wait(timeout=2)
                except subprocess.TimeoutExpired:flag("TIMEOUT")
            return proc.returncode,failed
        finally:
            for pipe in (proc.stdout,proc.stderr):pipe.close()
            if proc.poll() is None:
                proc.kill()
                try:proc.wait(timeout=2)
                except subprocess.TimeoutExpired:pass

ORDINALS={"G1":set(range(2,10)),"G2":{2,3,4,5,7,8,10,11,12,14,15,16,18,19,21,22,23,24},"OLD":{1,3,4,5,6,7,8,9},"NEW":set(range(1,10))}
LABS={"G2","OLD","NEW"}
G3_KEYS=set("g3_exact_capture g3_damaged_pending_preserved g3_unknown_temp_refused g3_shared_lock_and_no_inheritance g3_old_writer_stopped g3_clean_restore_role_remap g3_pending_reconciled g3_generation_fence g3_old_receipts_preserved g3_independent_reader".split())
G2_KEYS=set("g2_cross_adapter g2_lock_contention g2_process_death_cuts g2_cancel_nochange g2_backup_visibility g2_protected_unchanged".split())
ISO=set("allowed_positive clean_env ipv4_denied ipv6_denied no_capabilities no_new_privs protected_denied read_only_mounts separate_network uid write_denied".split())
COMMON=set("uid gid capabilities no_new_privs lock_inode config_code_lock_ro outside_denied config_write_denied lock_write_denied outside_write_denied ipv4_denied ipv6_denied read_allowed mount_policy".split())
PROBES={"isolation_probe":ISO,"g2_writer_probe":COMMON|{"writer_dac"},"g2_reader_probe":COMMON|{"backup_write_denied","backup_journal_write_denied","backup_lock_acquired"}}
MUTATION="G2_MUTATING_SYSCALL_BOUNDARIES 24 48"
COMPLETIONS={"G1_READ_REGRESSION_ISOLATION_PASS","G2_DISPOSABLE_QUALIFICATION_PASS","G3_DISPOSABLE_QUALIFICATION_PASS"}
def true_keys(v,keys):
    return type(v) is dict and set(v)==keys and all(x is True for x in v.values())

class Evidence:
    def __init__(self,tests,revision="",lock="",pin="",suite=False):
        self.tests=tests;self.n=len(tests);self.rev=revision;self.lock=lock;self.pin=pin;self.suite=suite
        self.descriptions={v+" ... ok" for v in tests.values() if v}
        self.count=Counter();self.lines=[];self.failed=False;self.pending=None;self.diags=0
        self.units={k:set() for k in ORDINALS};self.prefixes={}
    def bad(self):self.failed=True
    def accept(self,key,stream,line):
        if len(self.lines)>=MAX_RECORDS:self.bad();return
        self.count[key]+=1
        if self.count[key]!=1:self.bad();return
        self.lines.append((stream,line))
    def feed(self,stream,raw):
        try:line=raw.decode("utf-8",errors="strict")
        except UnicodeError:self.bad();return
        if line.startswith("G3_DIAG"):
            if stream!="out" or self.suite or not line.startswith(PREFIX):self.bad();return
            try:v=strict(line[len(PREFIX):])
            except (ValueError,RecursionError):self.bad();return
            if not valid_diag(v):self.bad();return
            self.bad();self.diags+=1
            if self.diags<=MAX_DIAG and len(self.lines)<MAX_RECORDS:self.lines.append(("out",PREFIX+canonical(v)))
            return
        if stream=="err":
            if self.pending is not None:
                k,expected=self.pending;self.pending=None
                if line==expected:
                    self.accept(("test",k),"err",k.rsplit(".",1)[-1]+" ("+k+") ... ok");return
                self.bad()
            m=re.fullmatch(r"(test_[A-Za-z0-9_]+) \(([^)]+)\)( \.\.\. ok)?",line)
            if m:
                k=m.group(2)
                if k not in self.tests or m.group(1)!=k.rsplit(".",1)[-1]:self.bad();return
                if m.group(3):
                    self.accept(("test",k),"err",m.group(1)+" ("+k+") ... ok")
                elif self.tests[k]:
                    self.pending=(k,self.tests[k]+" ... ok")
                else:self.bad()
                return
            if re.fullmatch(r"Ran "+str(self.n)+r" tests in [0-9]{1,4}\.[0-9]{1,6}s",line):
                self.accept("summary","err",line);return
            if line=="OK":self.accept("ok","err",line);return
            if line in self.descriptions or line.startswith("{") or line.startswith(("G1_","G2_","G3_","Ran ","test_")):self.bad()
            return
        if line in self.descriptions:self.bad();return
        if line==MUTATION:
            self.accept("mutation","out",line);return
        if self.suite:
            if line.startswith(("{","G1_","G2_","G3_","test_","Ran ")) or line=="OK":self.bad()
            return
        if line in COMPLETIONS or line==f"G3_FULL_REGRESSION_PASS {self.n}/{self.n}":
            self.accept(line,"out",line);return
        if not line.startswith("{"):
            if line.startswith(("G1_","G2_","G3_","test_","Ran ")) or line=="OK":self.bad()
            return
        try:v=strict(line);key=self.positive(v)
        except (ValueError,TypeError,KeyError,RecursionError):self.bad();return
        if key is None:self.bad();return
        self.accept(key,"out",canonical(v))
    def positive(self,v):
        if type(v) is not dict:return
        keys=set(v)
        if keys=={"verified_wheel_payload_files"} and type(v["verified_wheel_payload_files"]) is int and v["verified_wheel_payload_files"]==933:return "wheel"
        if keys=={"revision","lock_sha256","python","libc"}:
            py=v["python"];lib=v["libc"]
            if v["revision"]==self.rev and v["lock_sha256"]==self.lock and type(py) is str and re.fullmatch(r"3\.12\.[0-9]{1,3}",py) and type(lib) is list and len(lib)==2 and lib[0]=="glibc" and type(lib[1]) is str and re.fullmatch(r"2\.[0-9]{1,3}",lib[1]) and int(lib[1].split(".")[1])>=34:return "identity"
        for key,pair in (("external",{"g3_external_input_sha256","g3_exact_subset_sha256"}),("capture",{"g3_backup_input_sha256","g3_capture_subset_sha256"})):
            if keys==pair and all(type(x) is str and x==self.pin for x in v.values()):return key
        if keys=={"cli_mcp_cases","stall","unchanged"} and type(v["cli_mcp_cases"]) is int and v["cli_mcp_cases"]==6 and v["stall"]=="timeout" and v["unchanged"] is True:return "cases"
        if true_keys(v,G3_KEYS):return "g3"
        if keys==G2_KEYS and type(v["g2_process_death_cuts"]) is int and v["g2_process_death_cuts"]==4 and all(x is True for k,x in v.items() if k!="g2_process_death_cuts"):return "g2"
        if keys=={"isolation_probe"} and true_keys(v["isolation_probe"],ISO):return "iso"
        if "lab" not in v or type(v["lab"]) is not str:return
        lab=v["lab"]
        if keys=={"lab","g2_filesystem"} and lab in LABS and v["g2_filesystem"] in ("ext4","xfs"):return ("fs",lab)
        if keys=={"lab","account_cleanup"} and lab in LABS and v["account_cleanup"] is True:return ("cleanup",lab)
        for k,allowed in (("g2_writer_probe",{"G2"}),("g2_reader_probe",{"G2","NEW"})):
            if keys=={"lab",k} and lab in allowed and true_keys(v[k],PROBES[k]):return (k,lab)
        if keys=={"lab","observed_nonroot_unit","uid","actual_interpreter","exact_environment","mount_policy","separate_network"} and lab in ORDINALS:
            u=v["observed_nonroot_unit"]
            if type(u) is not str or type(v["uid"]) is not int or not 0<v["uid"]<2**32:return
            m=re.fullmatch(r"(ag1-[0-9a-f]{16})-([1-9][0-9]{0,2})\.service",u)
            if not m or not all(v[k] is True for k in ("actual_interpreter","exact_environment","mount_policy","separate_network")):return
            prefix,ordinal=m.group(1),int(m.group(2))
            if ordinal not in ORDINALS[lab] or ordinal in self.units[lab]:return
            if lab in self.prefixes and self.prefixes[lab]!=prefix:return
            if any(k!=lab and x==prefix for k,x in self.prefixes.items()):return
            self.prefixes[lab]=prefix;self.units[lab].add(ordinal)
            return ("unit",lab,ordinal)
    def complete(self,rc,problem):
        required={"mutation","summary","ok"}|{("test",k) for k in self.tests}
        if not self.suite:
            required|=COMPLETIONS|{f"G3_FULL_REGRESSION_PASS {self.n}/{self.n}","identity","wheel","external","capture","cases","iso","g2","g3"}
            required|={(k,lab) for lab in LABS for k in ("fs","cleanup")}
            required|={("g2_writer_probe","G2"),("g2_reader_probe","G2"),("g2_reader_probe","NEW")}
            required|={("unit",lab,i) for lab,ids in ORDINALS.items() for i in ids}
        return rc==0 and problem is None and not self.failed and self.pending is None and set(self.count)==required and all(x==1 for x in self.count.values())
    def emit(self):
        for stream,line in self.lines:print(line,file=sys.stdout if stream=="out" else sys.stderr,flush=True)


def decode_input(value,pin):
    if type(value) is not str or len(value)!=4188:raise Fault("INVALID")
    raw=base64.b64decode(value,validate=True)
    if (len(raw)!=3141 or hashlib.sha256(raw).hexdigest()!=pin
            or base64.b64encode(raw).decode("ascii")!=value):raise Fault("MISMATCH")
    return raw

def private_input_cleanup(manager,path,reporter):
    # Even when the child failed, only report the exact wrapper directory's absence.
    with reporter.guard("WRAPPER","INPUT_CLEANUP"):
        manager.cleanup()
        if os.path.lexists(path):raise Fault("MISMATCH")
    print("G3_PRIVATE_INPUT_CLEANUP_PASS",flush=True)

def run_wrapper(revision,tree,lock,pin,root,temp,home):
    reporter=Reporter()
    try:
        with reporter.guard("WRAPPER","INPUT"):
            raw=decode_input(os.environ.pop("G3_CAPTURE_B64",""),pin)
        with reporter.guard("WRAPPER","SOURCE"):
            root=Path(root);temp=Path(temp)
            if root!=root.resolve() or temp!=temp.resolve() or not root.is_relative_to(temp) or root==temp or not root.is_dir():raise Fault("INVALID")
            if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.geteuid()==0:raise Fault("INVALID")
            env={"PATH":"/usr/bin:/bin","HOME":home,"LANG":"C.UTF-8","GITHUB_ACTIONS":"true",
                 "RUNNER_ENVIRONMENT":"github-hosted","PYTHONNOUSERSITE":"1","PYTHONPATH":str(root/"src")}
            for arg,expected in (("HEAD",revision),("HEAD^{tree}",tree)):
                result=subprocess.run(["git","rev-parse",arg],cwd=root,env=env,capture_output=True,timeout=10)
                if result.returncode!=0:raise CommandFailure("git")
                if result.stdout.decode().strip()!=expected:raise Fault("MISMATCH")
            tests=inventory(root/"tests")
            if len(tests)!=TEST_COUNT or TEST_COUNT+68+MAX_DIAG>MAX_RECORDS:raise Fault("INVALID")
        with reporter.guard("WRAPPER","INPUT"):
            manager=tempfile.TemporaryDirectory(prefix="g3-input-",dir=temp)
            directory=Path(manager.name)
        try:
            with reporter.guard("WRAPPER","INPUT"):
                p=directory/"capture.py"
                if stat.S_IMODE(directory.stat().st_mode)!=0o700:raise Fault("MISMATCH")
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
                with os.fdopen(fd,"wb") as f:f.write(raw)
                del raw
                if stat.S_IMODE(p.stat().st_mode)!=0o600 or p.stat().st_nlink!=1:raise Fault("MISMATCH")
            with reporter.guard("WRAPPER","COLLECT"):
                evidence=Evidence(tests,revision,lock,pin)
                rc,problem=collect([str(root/".venv/bin/python"),"-B","tests/qualify_disposable.py","--disposable","--backup-source",str(p),"--backup-sha",pin],
                    cwd=root,env=env,timeout=900,consumer=evidence.feed)
                evidence.emit()
                reporter.count=min(MAX_DIAG,evidence.diags)
                if problem is not None:raise Fault(problem)
                if rc!=0:
                    if evidence.diags==0:raise Fault("NONZERO")
                    # Child diagnostics are already emitted; do not invent a second cause.
                    reporter.failed=True
                    return 1
            with reporter.guard("WRAPPER","EVIDENCE"):
                if not evidence.complete(rc,problem):raise Fault("INVALID" if evidence.failed else "MISSING")
        finally:
            private_input_cleanup(manager,directory,reporter)
        return int(reporter.failed)
    except Exception:
        return 1
