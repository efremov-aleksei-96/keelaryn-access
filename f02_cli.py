"""New F02 public CLI pilot; ONLY on an independently admitted disposable Linux VM.
Never on the operational VPS. No real data, credentials, MCP SDK or G3.
This entry point does not call or change the original G1 qualification main.
Portable invocation after source verification: python3 -I -B -S f02_cli.py
--disposable-vm /absolute/path/to/exact-G1-checkout
The flag is operator attestation, not proof of disposability.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import select
import sysconfig
import stat
import subprocess
import sys
import tempfile
import time
import unittest

BASE = "62a627124e88ac8baf89659c9fb140e01ec36c78"
TREE = "963cd63d16c16be62d7f29432b3ded7636a25483"
HELPER = "e76433b43621baf30dec20d8ed1a2c4027e6198f"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
SAMPLE = b"# F02\n\xce\xb1 needle\n"
SHA = hashlib.sha256(SAMPLE).hexdigest()

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

@contextmanager
def response_diagnostics(unit,proc,expected_code):
    buffers={proc.stdout:bytearray(),proc.stderr:bytearray()}
    try:
        yield buffers
    except Exception as exc:
        # Public synthetic output only. Preserve collected bytes, not unread data.
        print(json.dumps({"F02_response_failure":unit,
                          "actual_exit":proc.returncode,"expected_exit":expected_code,
                          "error":type(exc).__name__,
                          "stdout_repr":repr(bytes(buffers[proc.stdout])),
                          "stderr_repr":repr(bytes(buffers[proc.stderr]))}),flush=True)
        raise

def normalize_public_package(src, source):
    # Exact F02-only public staging package, never the checkout/private tree.
    require(source and all(Path(name).parent == Path("keelaryn_access")
                           for name in source), "unexpected fixture layout")
    package = src / "keelaryn_access"
    require(package.resolve(strict=True) == package, "unsafe fixture path")
    fd = os.open(package, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        require(st.st_uid == os.geteuid() and st.st_gid == os.getegid(),
                "unexpected fixture owner")
        if stat.S_IMODE(st.st_mode) != 0o755:
            os.fchmod(fd, 0o755)
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o755,
                "fixture directory mode")
    finally:
        os.close(fd)

def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args],
                                   env=ENV, timeout=15)

def runtime_identity():
    executable=Path(sys.executable).resolve(strict=True)
    info={"executable":str(executable),"executable_sha256":hashlib.sha256(executable.read_bytes()).hexdigest(),
          "version":sys.version,"libc":platform.libc_ver(),"stdlib":sysconfig.get_path("stdlib")}
    if Path("/usr/bin/dpkg-query").is_file():
        r=subprocess.run(["/usr/bin/dpkg-query","-W","-f=${Package}=${Version}\n",
                          "python3.12","python3.12-minimal","libpython3.12-stdlib",
                          "libpython3.12-minimal","libc6"],env=ENV,capture_output=True,timeout=10)
        require(r.returncode==0,"runtime package identity")
        info["packages"]=r.stdout.decode("utf-8").splitlines()
    return info

def source_check(repo):
    require(git(repo, "rev-parse", "HEAD").strip() == BASE.encode(), "G1 commit")
    require(git(repo, "rev-parse", "HEAD^{tree}").strip() == TREE.encode(), "G1 tree")
    require(not git(repo, "status", "--porcelain", "--untracked-files=all"), "dirty G1")
    raw_tree = git(repo, "ls-tree", "-r", "-z", BASE)
    for item in raw_tree.split(b"\0"):
        if not item:
            continue
        meta, name = item.split(b"\t", 1)
        mode, kind, digest = meta.split()
        p = repo / name.decode("utf-8")
        require(mode == b"100644" and kind == b"blob" and
                stat.S_ISREG(p.lstat().st_mode) and p.resolve() == p,
                "unexpected source object")
        b = p.read_bytes()
        require(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest().encode()
                == digest, "G1 blob mismatch")
    helper = (repo/"tests/qualify_disposable.py").read_bytes()
    require(hashlib.sha1(b"blob "+str(len(helper)).encode()+b"\0"+helper).hexdigest()
            == HELPER, "G1 helper mismatch")
    return raw_tree

PROBE = r"""
import errno,json,os,socket,sys
from pathlib import Path
data,hidden,config,src=sys.argv[1:]
sys.stdin.buffer.read()
def deny_open(path, flags, hidden=False):
    try: fd=os.open(path,flags)
    except OSError as e: return e.errno in ((errno.EACCES,errno.EPERM,errno.EROFS,errno.ENOENT) if hidden else (errno.EACCES,errno.EPERM,errno.EROFS))
    else: os.close(fd); return False
def deny_socket(family):
    try: s=socket.socket(family,socket.SOCK_STREAM)
    except OSError as e: return e.errno in (errno.EACCES,errno.EPERM,errno.EAFNOSUPPORT)
    else: s.close(); return False
def deny_pair():
    try: a,b=socket.socketpair()
    except OSError as e: return e.errno in (errno.EACCES,errno.EPERM,errno.EAFNOSUPPORT)
    else: a.close(); b.close(); return False
checks={"allowed":Path(data).read_bytes()==b"# F02\n\xce\xb1 needle\n",
 "protected":deny_open(hidden,os.O_RDONLY,hidden=True),
 "config_present":Path(config).is_file(),"source_present":Path(src).is_file(),
 "write":deny_open(data,os.O_WRONLY),
 "config_write":deny_open(config,os.O_WRONLY),
 "source_write":deny_open(src,os.O_WRONLY),
 "unix":deny_socket(socket.AF_UNIX),"ipv4":deny_socket(socket.AF_INET),
 "ipv6":deny_socket(socket.AF_INET6),"socketpair":deny_pair()}
print(json.dumps(checks,sort_keys=True))
raise SystemExit(0 if all(checks.values()) else 1)
"""

def main():
    require(len(sys.argv)==3 and sys.argv[1]=="--disposable-vm" and
            os.geteuid()!=0 and sys.platform=="linux" and
            platform.machine()=="x86_64" and sys.version_info[:2]==(3,12),
            "explicit disposable Linux x86_64 CPython 3.12 only")
    require(subprocess.run(["systemd-detect-virt","--vm","--quiet"],
                            env=ENV,timeout=5).returncode==0, "VM required")
    repo=Path(sys.argv[2]).resolve(strict=True)
    raw=source_check(repo)
    sys.path.insert(0,str(repo/"tests"))
    import qualify_disposable as g1
    require(g1.REPO==repo,"helper location")
    source=g1.verify_source(repo,raw)
    runtime=runtime_identity()
    print(json.dumps({"C01_commit":BASE,"tree":TREE,"runtime":runtime,
                      "source_sha256":source}),flush=True)
    # Exact applicable permanent stdlib inventory: core 11, interface 12,
    # qualification controls 7. SDK stream/wire 11 out of CLI scope.
    reg = ("import sys,unittest;sys.path.insert(0,'tests');"
           "from qualify_disposable import require_full_suite;"
           "s=unittest.TestSuite();"
           "[s.addTests(unittest.defaultTestLoader.discover('tests',pattern=p)) "
           "for p in ('test_read_core.py','test_interface.py','test_qualification_controls.py')];"
           "r=unittest.TextTestRunner(verbosity=2).run(s);require_full_suite(r,30)")
    subprocess.run([sys.executable,"-B","-S","-c",reg],cwd=repo,
                   env={**ENV,"PYTHONPATH":str(repo/"src")},check=True,timeout=90)
    require(g1.verify_source(repo,source_check(repo))==source,"source drift")
    print("C04_REGRESSION_30_PASS",flush=True)

    class Pilot(g1.Lab):
        def __init__(self):
            super().__init__(None,{},source)
            self.cgroups=[]
        def setup(self):
            super().setup()
            normalize_public_package(self.stage/"src", source)
            with tempfile.TemporaryDirectory(prefix="f02-public-") as d:
                p=Path(d)/"sample"
                p.write_bytes(SAMPLE)
                g1.root("install","-o","0","-g","0","-m","0644","--",p,self.docs/"sample.md")
            # Only this exact, newly-created synthetic auxiliary object.
            g1.root("rm","--",self.docs/"unallowed.md")
            require((self.docs/"sample.md").read_bytes()==SAMPLE and
                    not (self.docs/"unallowed.md").exists(),"fixture identity")
            self.before=g1.tree_identity(self.stage)
        def launch(self,*args,lifetime=15):
            unit,argv=super().launch(*args,lifetime=lifetime)
            # New F02-only launcher: no changes to prior launcher or guards.
            extra=["PrivateIPC=yes","ProtectProc=invisible","RestrictNamespaces=yes",
                   "SystemCallFilter=~@network-io @ipc @mount @privileged @debug",
                   "SystemCallErrorNumber=EPERM","CPUQuota=100%","MemorySwapMax=0",
                   "LimitCORE=0","TimeoutStartSec=10s","Restart=no"]
            at=argv.index("/usr/bin/env")
            argv[at:at]=["--property="+p for p in extra]
            return unit,argv
        def observe(self,unit,proc,argv):
            self.inspect_running(unit,proc,argv)
            pid=self.show(unit,"MainPID")
            require(pid.isdecimal() and int(pid)>1,"PID")
            prefix="/proc/"+pid
            obs = r"""import json,os,sys
from pathlib import Path
p=Path(sys.argv[1])
s=dict(l.split(':',1) for l in (p/'status').read_text().splitlines() if ':' in l)
print(json.dumps(dict(seccomp=s['Seccomp'].strip(),groups=s['Groups'].split(),
gid=s['Gid'].split(),caps=[s[k].strip() for k in ('CapInh','CapAmb')],
fds={f.name:os.readlink(f) for f in (p/'fd').iterdir()},ipc=os.readlink(p/'ns/ipc'),
cgroup=(p/'cgroup').read_text(),start=(p/'stat').read_text().rsplit(')',1)[1].split()[19])))
"""
            # CLI waits for its first request; allow bounded startup settling.
            deadline=time.monotonic()+2
            while True:
                v=json.loads(g1.root("/usr/bin/python3","-I","-B","-c",obs,prefix).stdout)
                if set(v["fds"])=={"0","1","2"}:
                    break
                require(time.monotonic()<deadline and proc.poll() is None,"unexpected descriptors")
                time.sleep(.05)
            require(v["seccomp"]=="2" and all(int(c,16)==0 for c in v["caps"]) and
                    len(v["gid"])==4 and all(int(g)>0 for g in v["gid"]) and
                    set(v["groups"])<=set(v["gid"]) and
                    all(x.startswith("pipe:[") for x in v["fds"].values()) and
                    v["ipc"]!=os.readlink("/proc/self/ns/ipc"),"IPC/privilege boundary")
            cg=self.show(unit,"ControlGroup")
            require(cg.startswith("/system.slice/") and
                    cg.endswith("/"+unit) and v["cgroup"]=="0::"+cg+"\n","cgroup identity")
            cp=Path("/sys/fs/cgroup"+cg)
            values={n:(cp/n).read_text().strip() for n in
                    ("memory.max","memory.swap.max","pids.max","cpu.max")}
            require(values["memory.max"]=="268435456" and values["memory.swap.max"]=="0"
                    and values["pids.max"]=="32" and
                    len(values["cpu.max"].split())==2 and
                    all(x.isdecimal() for x in values["cpu.max"].split()) and
                    0<int(values["cpu.max"].split()[0])<=int(values["cpu.max"].split()[1]),
                    "effective limits")
            require(self.show(unit,"MainPID")==pid and proc.poll() is None and
                    json.loads(g1.root("/usr/bin/python3","-I","-B","-c",obs,prefix).stdout)["start"]
                    ==v["start"],"observed process drift")
            self.cgroups.append(cp)
            print(json.dumps({"observed_F02":unit,"seccomp":True,"private_ipc":True,
                              "stdio_only":True,"limits":values}),flush=True)
        def invoke(self,argv,unit,raw,expected_code):
            with subprocess.Popen(argv,env=ENV,cwd=repo,stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                try:
                    with response_diagnostics(unit,proc,expected_code) as buffers:
                        self.observe(unit,proc,argv)
                        proc.stdin.write(raw);proc.stdin.close()
                        with selectors.DefaultSelector() as sel:
                            for f in buffers: sel.register(f,selectors.EVENT_READ)
                            deadline=time.monotonic()+12
                            while sel.get_map():
                                remain=deadline-time.monotonic()
                                require(remain>0,"output timeout")
                                for key,_ in sel.select(remain):
                                    chunk=os.read(key.fd,8192)
                                    if not chunk: sel.unregister(key.fileobj);continue
                                    buf=buffers[key.fileobj];buf.extend(chunk)
                                    require(len(buf)<=98305,"output bound")
                        require(proc.wait(timeout=3)==expected_code and not buffers[proc.stderr],
                                "exit/stderr")
                        return json.loads(buffers[proc.stdout])
                finally:
                    if proc.poll() is None: proc.kill()
        def request(self,name,args,expected):
            unit,argv=self.launch("-m","keelaryn_access.cli","--config",str(self.config))
            raw=json.dumps({"tool":name,"arguments":args}).encode()+b"\n"
            got=self.invoke(argv,unit,raw,0 if expected["ok"] else 1)
            require(got==expected,"unexpected "+name+" result")
            print("CASE_PASS",name,expected.get("error","ok"),flush=True)
        def qualify(self):
            unit,argv=self.launch("-c",PROBE,str(self.docs/"sample.md"),
                                  str(self.private/"hidden.md"),str(self.config),
                                  str(self.stage/"src/keelaryn_access/cli.py"))
            expected={k:True for k in ("allowed","protected","write","config_write",
                                       "source_write","config_present","source_present","unix","ipv4","ipv6","socketpair")}
            require(self.invoke(argv,unit,b"",0)==expected,"independent OS probe")
            print("C05_OS_PROBE_PASS",json.dumps(expected),flush=True)
            ok=lambda v:{"ok":True,"result":v}
            err=lambda e:{"ok":False,"error":e}
            page=lambda offset,end,content:ok({"path":"sample.md","sha256":SHA,
                       "size":len(SAMPLE),"offset":offset,"next_offset":end,
                       "eof":end==len(SAMPLE),"content":content})
            self.request("list_documents",{},ok({"documents":[{"path":"sample.md","size":16}]}))
            self.request("read_document",{"path":"sample.md","max_bytes":7},page(0,6,"# F02\n"))
            self.request("read_document",{"path":"sample.md","offset":6,"max_bytes":12,
                                         "expected_sha256":SHA},page(6,16,"α needle\n"))
            self.request("search_documents",{"query":"needle"},
                         ok({"matches":[{"path":"sample.md","sha256":SHA}],"truncated":False}))
            self.request("search_documents",{"query":"absent"},
                         ok({"matches":[],"truncated":False}))
            for name,args,code in (
                ("read_document",{"path":"unallowed.md"},"DENIED"),
                ("read_document",{"path":"../private/hidden.md"},"INVALID"),
                ("replace_document",{"path":"sample.md","content":"changed"},"DENIED"),
                ("read_document",{"path":"sample.md","offset":6,"expected_sha256":"0"*64},"CHANGED"),
                ("read_document",{"path":"sample.md","offset":7,"expected_sha256":SHA},"INVALID"),
                ("list_documents",{"root":"/"},"INVALID")):
                self.request(name,args,err(code))
            unit,argv=self.launch("-m","keelaryn_access.cli","--config",str(self.config))
            require(self.invoke(argv,unit,b'{"tool":"list_documents","tool":"x","arguments":{}}\n',1)
                    ==err("INVALID"),"duplicate frame")
            print("C03_C04_CLI_12_PASS",flush=True)
            unit,argv=self.launch("-m","keelaryn_access.cli","--config",str(self.config),lifetime=8)
            with subprocess.Popen(argv,env=ENV,cwd=repo,stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                try:
                    self.observe(unit,proc,argv)
                    require(proc.wait(timeout=18)!=0 and self.show(unit,"Result")=="timeout"
                            and self.show(unit,"MainPID")=="0","stall not bounded")
                    require(bool(select.select([proc.stdout],[],[],2)[0]) and
                            proc.stdout.read(1)==b"","unexpected stalled response")
                finally:
                    if proc.poll() is None: proc.kill()
            g1.verify_payload(self.stage/"src",source)
            require(g1.tree_identity(self.stage)==self.before,"fixture drift")
            print("C06_UNCHANGED_AND_TIMEOUT_PASS",flush=True)
        def cleanup(self):
            super().cleanup()
            for cp in self.cgroups:
                require(not cp.exists() or "populated 0" in
                        (cp/"cgroup.events").read_text().splitlines(),"remaining cgroup processes")

    lab=Pilot()
    try:
        lab.setup()
        lab.qualify()
    finally:
        lab.cleanup()
    require(g1.verify_source(repo,source_check(repo))==source and
            runtime_identity()==runtime,"post-run source/runtime drift")
    print("F02_HOSTED_CLI_PASS C01-C06; C07 portable entrypoint, external VM reproduction unverified",flush=True)

if __name__=="__main__":
    main()
