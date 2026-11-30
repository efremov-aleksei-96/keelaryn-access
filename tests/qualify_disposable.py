"""Main G1 isolation qualification, ONLY on a disposable GitHub-hosted Linux VM.

Never run on the operational VPS. No permanent unit or real data. Run after
static admission and hash-locked clean venv installation. The explicit
environment guard prevents accidental execution; it is not remote attestation.
"""
import errno
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time
import uuid
import unittest
import zipfile
import qualification_diagnostics as diag

REPO = Path(__file__).resolve().parents[1]
LOCK = REPO / "requirements-g1-linux-cp312-x86_64.txt"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
SAMPLE = b"disposable G1 needle\n"


def require(condition, reason):
    if not condition:
        raise diag.PolicyFailure(reason)


def command(argv, *, check=True, timeout=25, input=None):
    result = subprocess.run(argv, env=ENV, cwd=REPO, input=input,
                            capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise diag.CommandFailure("synthetic command failed")
    return result


def root(*args, **kwargs):
    return command(["sudo", "-n", *map(str, args)], **kwargs)


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def regular_tree(path):
    for p in path.rglob("*"):
        st = p.lstat()
        require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode),
                "symlink/special file in disposable source")
        yield p, st


def tree_identity(path):
    digest = hashlib.sha256()
    for p, st in sorted(regular_tree(path), key=lambda x: str(x[0])):
        relative = str(p.relative_to(path))
        identity = [relative, st.st_uid, st.st_gid, st.st_mode, st.st_nlink]
        if stat.S_ISREG(st.st_mode):
            identity.extend((st.st_size, hashlib.sha256(p.read_bytes()).hexdigest()))
        digest.update(json.dumps(identity, separators=(",", ":")).encode()+b"\n")
    return digest.hexdigest()


def verify_source(repo, raw_tree):
    fixed = {"README.md", "LICENSE", "pyproject.toml",
             "requirements-g1-linux-cp312-x86_64.txt"}
    expected = {}
    for item in raw_tree.split(b"\0"):
        if not item:
            continue
        meta, name = item.split(b"\t", 1)
        mode, kind, digest = meta.decode("ascii").split()
        path = name.decode("utf-8")
        require(kind == "blob" and mode in ("100644", "100755")
                and re.fullmatch(r"[a-f0-9]{40}", digest)
                and (path in fixed or path.startswith(("src/", "tests/")))
                and all(p not in ("", ".", "..") for p in path.split("/"))
                and path not in expected, "invalid Git source tree")
        expected[path] = digest
    require({p.name for p in repo.iterdir()} <=
            fixed | {"src","tests",".git",".venv",".wheelhouse"},
            "unexpected checkout root entry")
    actual = set(fixed)
    for folder in ("src", "tests"):
        require((repo/folder).is_dir() and not (repo/folder).is_symlink(),
                "missing source directory")
        actual.update(str(p.relative_to(repo)) for p, st in regular_tree(repo/folder)
                      if stat.S_ISREG(st.st_mode))
    require(actual == set(expected), "untracked or missing source/test file")
    payload = {}
    for path, digest in expected.items():
        target = repo/path
        require(stat.S_ISREG(target.lstat().st_mode), "unsafe source type")
        raw = target.read_bytes()
        require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
                == digest, "source blob differs from Git")
        if path.startswith("src/"):
            payload[path[4:]] = hashlib.sha256(raw).hexdigest()
    return payload


def process_identity(status, raw_env, expected_env, operator_uid):
    fields = dict(line.split(":",1) for line in status.splitlines() if ":" in line)
    uids = fields["Uid"].split()
    require(len(uids)==4 and all(x.isdecimal() and int(x)>0
                and int(x)!=operator_uid for x in uids), "payload UID separation")
    require(fields["NoNewPrivs"].strip()=="1" and
            all(int(fields[k].strip(),16)==0 for k in ("CapEff","CapBnd","CapPrm")),
            "payload privilege boundary")
    entries = {}
    for item in raw_env.split(b"\0"):
        if not item:
            continue
        key,value=item.decode("utf-8").split("=",1)
        require(key not in entries,"duplicate environment key")
        entries[key]=value
    # Python may normalize LC_CTYPE on startup; no other additions allowed.
    if entries.get("LC_CTYPE") in ("C.UTF-8","C.utf8"):
        entries.pop("LC_CTYPE")
    require(entries==expected_env, "unexpected payload environment")
    return int(uids[1])


def readonly_mounts(raw, paths):
    mounts = {}
    for line in raw.splitlines():
        parts = line.split()
        require(len(parts) > 6 and "-" in parts, "invalid mountinfo")
        mounts.setdefault(parts[4], []).append(parts[5].split(","))
    require(all(len(mounts.get(str(p), [])) == 1 and "ro" in mounts[str(p)][0]
                for p in paths), "missing or writable exact bind mount")


def no_stage_mounts(raw, stage):
    prefix = str(stage)+"/"
    for line in raw.splitlines():
        fields = line.split()
        require(len(fields)>6 and "-" in fields, "invalid mountinfo")
        require(fields[4] != str(stage) and not fields[4].startswith(prefix),
                "mount remains under fixture")


def wheel_manifest(wheelhouse, pins):
    """Expected bytes come from exact locked archives, not installed RECORD."""
    require(wheelhouse.is_dir() and not wheelhouse.is_symlink(), "unsafe wheelhouse")
    expected, seen, generated = {}, set(), set()
    hashes = {digest for _, digest in pins.values()}
    require(len(hashes)==len(pins), "duplicate lock hash")
    for wheel in sorted(wheelhouse.iterdir()):
        require(stat.S_ISREG(wheel.lstat().st_mode) and wheel.suffix==".whl",
                "unexpected wheelhouse entry")
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        require(digest in hashes and digest not in seen, "unexpected or duplicate wheel")
        seen.add(digest)
        with zipfile.ZipFile(wheel) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            records = [m.filename for m in members if m.filename.endswith(".dist-info/RECORD")]
            require(len(records)==1, "wheel RECORD identity")
            prefix = records[0].rsplit("/",1)[0]
            require("/" not in prefix, "wheel metadata path")
            extras = {prefix+"/"+name for name in ("RECORD","INSTALLER","REQUESTED")}
            require(not (extras & (generated | expected.keys())), "metadata overlap")
            generated.update(extras)
            local = set()
            for member in members:
                name = member.filename
                require(name not in local and not name.startswith("/")
                        and "\\" not in name and all(p not in ("",".","..") for p in name.split("/"))
                        and ".data/" not in name and not name.endswith((".pth",".pyc"))
                        and Path(name).name not in ("sitecustomize.py","usercustomize.py")
                        and not stat.S_ISLNK(member.external_attr>>16),
                        "unsafe wheel member")
                local.add(name)
                if name==records[0]:
                    continue
                require(name not in expected and name not in generated,
                        "overlapping or generated wheel member")
                expected[name] = hashlib.sha256(archive.read(member)).hexdigest()
    require(seen==hashes, "incomplete wheelhouse")
    return expected, generated


def verify_payload(path, expected, *, generated=(), bootstrap=False):
    require(path.is_dir() and not path.is_symlink(), "unsafe payload root")
    seen = set()
    for p, st in regular_tree(path):
        if not stat.S_ISREG(st.st_mode):
            continue
        name = p.relative_to(path).as_posix()
        top = name.split("/")[0]
        if bootstrap and (top=="pip" or (top.startswith("pip-") and top.endswith(".dist-info"))):
            continue
        if name in generated:
            continue
        require(name in expected, "unexpected payload file")
        require(hashlib.sha256(p.read_bytes()).hexdigest()==expected[name],
                "payload hash mismatch")
        seen.add(name)
    require(seen==set(expected), "missing payload file")


def locked_site():
    require(sys.prefix != sys.base_prefix, "clean venv required")
    site = Path(sysconfig.get_paths()["purelib"])
    require(site.is_dir() and site.is_relative_to(Path(sys.prefix)), "unexpected venv site")
    pins = {}
    for line in LOCK.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+) --hash=sha256:([a-f0-9]{64})", line.split("#",1)[0].strip())
        require(match is not None, "invalid lock")
        name = normalize(match[1])
        require(name not in pins, "duplicate pin")
        pins[name] = (match[2],match[3])
    require(len(pins) == 28, "unexpected locked package count")
    seen = {}
    for dist in importlib.metadata.distributions(path=[str(site)]):
        name = normalize(dist.metadata["Name"])
        require(name not in seen, "duplicate installed distribution")
        seen[name] = dist.version
    require({k:v for k,v in seen.items() if k != "pip"} ==
            {k:v for k,(v,_) in pins.items()}, "installed set differs from lock")
    expected, generated = wheel_manifest(REPO/".wheelhouse", pins)
    verify_payload(site, expected, generated=generated, bootstrap=True)
    command([sys.executable, "-I", "-B", "-m", "pip", "check"])
    verify_payload(site, expected, generated=generated, bootstrap=True)
    list(regular_tree(site))
    return site, expected


PROBE = r"""
import errno,json,os,socket,stat,sys
from pathlib import Path
data,config,hidden,src,deps,hostnet=sys.argv[1:]
def denied(path,flags,allowed):
    try:
        fd=os.open(path,flags)
    except OSError as e:
        return e.errno in allowed
    else:
        os.close(fd);return False
def socket_denied(family):
    try:
        s=socket.socket(family,socket.SOCK_STREAM)
    except OSError as e:
        return e.errno in (errno.EPERM,errno.EACCES,errno.EAFNOSUPPORT)
    else:
        s.close();return False
st=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
checks={
 "uid":all(int(x)>0 for x in st["Uid"].split()),
 "no_new_privs":st["NoNewPrivs"].strip()=="1",
 "no_capabilities":all(int(st[k].strip(),16)==0 for k in ("CapEff","CapBnd","CapPrm")),
 "read_only_mounts":all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (data,config,src,deps)),
 "allowed_positive":Path(data).read_bytes()==b"disposable G1 needle\n",
 "write_denied":denied(data,os.O_WRONLY,{errno.EACCES,errno.EPERM,errno.EROFS}),
 "protected_denied":denied(hidden,os.O_RDONLY,{errno.EACCES,errno.EPERM,errno.ENOENT}),
 "ipv4_denied":socket_denied(socket.AF_INET),
 "ipv6_denied":socket_denied(socket.AF_INET6),
 "separate_network":os.readlink("/proc/self/ns/net")!=hostnet,
 "clean_env":set(os.environ)<={"PATH","LANG","PYTHONPATH","LC_CTYPE"},
}
print(json.dumps(checks,sort_keys=True))
raise SystemExit(0 if all(checks.values()) else 1)
"""


class Lab:
    lab_id="G1"
    diagnostic_context="G1"
    stage_parent = Path("/run")

    def __init__(self, site, expected, source):
        self.site = site
        self.expected = expected
        self.source = source
        self.stage = self.stage_parent / ("ag1-" + uuid.uuid4().hex[:16])
        self.fixture = self.stage / "fixture"
        self.docs = self.fixture / "docs"
        self.config = self.fixture / "config.json"
        self.private = self.stage / "private"
        self.units = []
        self.owned = False
        self.python = str(Path(sys._base_executable).resolve())
        self.payload_env = {**ENV, "PYTHONPATH":str(self.stage/"src")+":"+str(self.stage/"deps")}
        require(self.python.startswith(("/usr/", "/opt/")), "unexpected base interpreter")

    def setup(self):
        require(not self.stage.exists() and not self.stage.is_symlink(), "stage exists")
        root("install", "-d", "-o", "0", "-g", "0", "-m", "0755", "--", self.stage)
        self.owned = True
        st = self.stage.lstat()
        self.stage_identity = (st.st_dev, st.st_ino)
        root("install", "-d", "-o", "0", "-g", "0", "-m", "0755", "--",
             self.fixture, self.docs, self.private)
        root("install", "-d", "-o", os.geteuid(), "-g", os.getegid(), "-m", "0755",
             "--", self.stage/"src", self.stage/"deps")
        list(regular_tree(REPO/"src"))
        for name in sorted(self.source):
            target = self.stage/"src"/name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(REPO/"src"/name,target)
            target.chmod(0o644)
        verify_payload(self.stage/"src",self.source)
        for name in sorted(self.expected):
            target = self.stage/"deps"/name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.site/name, target)
            target.chmod(0o644)
        verify_payload(self.stage/"deps", self.expected)
        with tempfile.TemporaryDirectory(prefix="ag1-input-") as d:
            tmp = Path(d)
            fixtures = {
                self.config: json.dumps({
                    "schema":"keelaryn-access.read.v1", "root":str(self.docs),
                    "allow":["sample.md"], "uid":0, "gid":0,
                    "dir_mode":"0755", "file_mode":"0644"}).encode(),
                self.docs/"sample.md": SAMPLE,
                self.docs/"unallowed.md": b"not allowlisted\n",
                self.private/"hidden.md": b"protected synthetic\n",
            }
            for i, (dst, raw) in enumerate(fixtures.items()):
                src = tmp / str(i)
                src.write_bytes(raw)
                root("install", "-o", "0", "-g", "0", "-m", "0644", "--", src, dst)
                require(dst.read_bytes() == raw, "fixture setup mismatch")
        self.before = tree_identity(self.stage)

    def show(self, unit, prop):
        result = root("systemctl", "show", "--property="+prop, "--value", unit, check=False)
        value = result.stdout.decode("utf-8", errors="strict").strip()
        if not (result.returncode == 0 or (prop == "LoadState" and value == "not-found")):
            raise diag.CommandFailure("unit observation failed")
        return value

    def launch(self, *args, lifetime=45):
        unit = self.stage.name + "-" + str(len(self.units)+1) + ".service"
        require(self.show(unit, "LoadState") == "not-found", "unit identity not absent")
        self.units.append(unit)
        props = [
            "DynamicUser=yes", "NoNewPrivileges=yes", "ProtectHome=yes",
            "ProtectSystem=strict", "PrivateTmp=yes", "PrivateDevices=yes",
            "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=", "AmbientCapabilities=", "RestrictSUIDSGID=yes",
            "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
            "ProtectControlGroups=yes", "MemoryMax=256M", "TasksMax=32",
            "LimitNOFILE=128", "KillMode=control-group", "TimeoutStopSec=3s",
            "RuntimeMaxSec="+str(lifetime)+"s", "CollectMode=inactive", "UMask=0077",
            "BindReadOnlyPaths="+str(self.fixture)+" "+str(self.stage/"src")+" "+str(self.stage/"deps"),
            "InaccessiblePaths="+str(self.private),
        ]
        argv = ["sudo","-n","systemd-run","--quiet","--wait","--pipe",
                "--service-type=exec","--unit="+unit]
        argv += ["--property="+p for p in props]
        argv += ["/usr/bin/env","-i",*[k+"="+v for k,v in self.payload_env.items()],
                 self.python,"-B","-S",*args]
        return unit, argv

    def expected_properties(self):
        return (("DynamicUser","yes"),("ProtectHome","yes"),
                ("ProtectSystem","strict"),("PrivateNetwork","yes"),
                ("PrivateDevices","yes"),("NoNewPrivileges","yes"),
                ("MemoryMax","268435456"),("TasksMax","32"))

    def observe_payload(self, pid, uid, status):
        self.check_mounts(pid,(self.fixture,self.stage/"src",self.stage/"deps"))

    def check_mounts(self,pid,paths):
        with self.observation("MOUNTINFO_READ"):
            raw=root("cat","/proc/"+pid+"/mountinfo").stdout
        with diag.guard(self.diagnostic_context,"MOUNTINFO_PARSE",getattr(self,"_failure_observation",None),override="INVALID"):
            mounts=raw.decode()
            # Same structural guard as readonly_mounts; never skip its actual policy check.
            for line in mounts.splitlines():
                parts=line.split()
                require(len(parts)>6 and "-" in parts,"invalid mountinfo")
        with self.observation("RO_MOUNT_POLICY"):
            readonly_mounts(mounts,paths)
        return mounts

    def observation(self,operation):
        return diag.guard(self.diagnostic_context,operation,
                          getattr(self,"_failure_observation",None))

    def inspect_running(self, unit, process, argv):
        deadline = time.monotonic()+5
        pid=None
        def failure_observation():
            # No retry of the failed operation, and never claim PID number = identity.
            launcher="RUNNING" if process.poll() is None else "EXITED"
            relation="UNKNOWN"
            remaining=min(1,deadline-time.monotonic())
            if pid and pid.isdigit() and int(pid)>1 and remaining>0:
                try:
                    result=root("systemctl","show","--property=MainPID","--value",unit,
                                check=False,timeout=remaining)
                    if result.returncode==0:
                        current=result.stdout.decode("utf-8",errors="strict").strip()
                        if current=="0":relation="ABSENT"
                        elif current.isdigit() and int(current)>1:
                            relation="SAME_NUMBER" if current==pid else "CHANGED"
                except Exception:pass
            return relation,launcher
        self._failure_observation=failure_observation
        try:
            while time.monotonic() < deadline:
                with self.observation("LAUNCHER"):
                    if process.poll() is not None:raise diag.Fault("EXITED")
                with self.observation("PID_QUERY"):
                    pid=self.show(unit,"MainPID")
                if pid.isdigit() and int(pid)>1:
                    prefix="/proc/"+pid
                    with self.observation("EXE_CMDLINE_READ"):
                        executable=root("readlink",prefix+"/exe").stdout.decode().strip()
                        cmdline=root("cat",prefix+"/cmdline").stdout.split(b"\0")
                    expected=[x.encode() for x in argv[argv.index(self.python):]]+[b""]
                    if executable!=self.python or cmdline!=expected:
                        time.sleep(0.1)
                        continue
                    with self.observation("STATUS_ENV_READ"):
                        status=root("cat",prefix+"/status").stdout.decode()
                        raw_env=root("cat",prefix+"/environ").stdout
                    with self.observation("IDENTITY_POLICY"):
                        uid=process_identity(status,raw_env,self.payload_env,os.geteuid())
                    for prop, expected in self.expected_properties():
                        with self.observation("UNIT_PROPERTY_READ"):
                            actual=self.show(unit,prop)
                        with self.observation("UNIT_PROPERTY_POLICY"):
                            require(actual==expected,"unit property")
                    self.observe_payload(pid,uid,status)
                    with self.observation("NETNS_READ"):
                        net=root("readlink","/proc/"+pid+"/ns/net").stdout.decode().strip()
                        own_net=os.readlink("/proc/self/ns/net")
                    with self.observation("NETNS_POLICY"):
                        require(net and net!=own_net,"payload network namespace")
                    with self.observation("PID_STABILITY"):
                        require(self.show(unit,"MainPID")==pid and process.poll() is None,
                                "payload identity drift")
                    print(json.dumps({"lab":self.lab_id,"observed_nonroot_unit":unit,"uid":uid,
                                      "actual_interpreter":True,"exact_environment":True,
                                      "mount_policy":True,"separate_network":True}))
                    return
                time.sleep(0.1)
            with self.observation("IDENTITY_WAIT"):
                raise diag.Fault("TIMEOUT")
        finally:
            del self._failure_observation

    def cli(self, name, args):
        op=getattr(self,"cli_operation","CLI")
        with diag.guard(self.diagnostic_context,op):
            unit, argv = self.launch("-m","keelaryn_access.cli","--config",str(self.config))
            request = json.dumps({"tool":name,"arguments":args}).encode()+b"\n"
            with diag.managed(subprocess.Popen(argv, env=ENV, cwd=REPO, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE),self.diagnostic_context,op,"CLIENT_CLEANUP") as proc:
                try:
                    self.inspect_running(unit,proc,argv)
                    out,_ = proc.communicate(input=request,timeout=15)
                    result=json.loads(out)
                    require(proc.returncode==(0 if result["ok"] else 1), "CLI result/exit conflict")
                    return result
                except Exception as exc:
                    if diag.ACTIVE:diag.ACTIVE.capture(exc,self.diagnostic_context,op)
                    raise
                finally:
                    with diag.guard(self.diagnostic_context,"CLIENT_CLEANUP"):
                        if proc.poll() is None:
                            proc.kill()

    def qualify(self):
        from test_mcp_wire import WireClient
        with diag.guard("G1","PROBE"):
            _, argv = self.launch("-c",PROBE,str(self.docs/"sample.md"),str(self.config),
                                  str(self.private/"hidden.md"),str(self.stage/"src"),
                                  str(self.stage/"deps"),os.readlink("/proc/self/ns/net"))
            observed = json.loads(command(argv,timeout=25).stdout)
            required = {"uid","no_new_privs","no_capabilities","read_only_mounts","allowed_positive",
                        "write_denied","protected_denied","ipv4_denied","ipv6_denied","separate_network","clean_env"}
            require(set(observed)==required and all(v is True for v in observed.values()), "independent OS probe")
            print(json.dumps({"isolation_probe":observed},sort_keys=True))
        cases = [
            ("list_documents",{},None),
            ("read_document",{"path":"sample.md"},None),
            ("search_documents",{"query":"needle"},None),
            ("read_document",{"path":"unallowed.md"},"DENIED"),
            ("read_document",{"path":"../private/hidden.md"},"INVALID"),
            ("list_documents",{"root":str(self.private)},"INVALID"),
        ]
        with diag.guard("G1","LAUNCH"):
            unit, argv = self.launch("-m","keelaryn_access.mcp_stdio","--config",str(self.config))
            client = WireClient(argv,ENV,REPO)
            client.diagnostic_context="G1"
        try:
            self.inspect_running(unit,client.proc,argv)
            client.initialize()
            tools=client.request("tools/list",{})["result"]["tools"]
            require(len(tools)==3 and {t["name"] for t in tools}==
                    {"list_documents","read_document","search_documents"}, "tool surface")
            for name,args,error in cases:
                expected=error is None
                cli=self.cli(name,args)
                response=client.tool(name,args)["result"]
                require(len(response["content"])==1 and response["content"][0]["type"]=="text",
                        "unexpected MCP content")
                mcp=json.loads(response["content"][0]["text"])
                require(cli==mcp and mcp["ok"] is expected and
                        response.get("isError",False) is (not expected), "CLI/MCP equivalence")
                if not expected:
                    require(mcp=={"ok":False,"error":error}, "independent denial")
                elif name=="read_document":
                    require(mcp["result"]["content"]==SAMPLE.decode() and
                            mcp["result"]["sha256"]==hashlib.sha256(SAMPLE).hexdigest(),
                            "independent document identity")
                elif name=="list_documents" and expected:
                    require(mcp["result"]["documents"]==[{"path":"sample.md","size":len(SAMPLE)}],
                            "independent list")
                elif name=="search_documents" and expected:
                    require(mcp["result"]=={"matches":[{"path":"sample.md","sha256":hashlib.sha256(SAMPLE).hexdigest()}],"truncated":False},
                            "independent search")
            with diag.guard("G1","CLIENT_CLEANUP"):
                client.close(require_success=True)
        except Exception as exc:
            if diag.ACTIVE:diag.ACTIVE.capture(exc,"G1","WIRE")
            raise
        finally:
            with diag.guard("G1","CLIENT_CLEANUP"):client.close()
        # Explicit timeout, not a failed startup, is the negative control.
        self.qualify_stall()
        verify_payload(self.stage/"deps", self.expected)
        verify_payload(self.stage/"src",self.source)
        require(tree_identity(self.stage)==self.before,"disposable source/data changed")
        print(json.dumps({"cli_mcp_cases":len(cases),"stall":"timeout","unchanged":True}))

    def qualify_stall(self):
        with diag.guard("G1","STALL"):
            unit, argv = self.launch("-m","keelaryn_access.cli","--config",str(self.config),lifetime=8)
            with diag.managed(subprocess.Popen(argv,env=ENV,cwd=REPO,stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE),"G1","STALL","CLIENT_CLEANUP") as proc:
                try:
                    self.inspect_running(unit,proc,argv)
                    code=proc.wait(timeout=18)
                    require(code!=0 and self.show(unit,"Result")=="timeout"
                            and self.show(unit,"MainPID")=="0", "stall did not time out")
                    require(bool(select.select([proc.stdout],[],[],2)[0])
                            and os.read(proc.stdout.fileno(),1)==b"", "unexpected stalled request result")
                except Exception as exc:
                    if diag.ACTIVE:diag.ACTIVE.capture(exc,"G1","STALL")
                    raise
                finally:
                    with diag.guard("G1","CLIENT_CLEANUP"):
                        if proc.poll() is None:
                            proc.kill()

    def cleanup(self):
        # Never touch unnamed units or a directory not created by this lab.
        for unit in self.units:
            state=self.show(unit,"LoadState")
            if state=="not-found":
                continue
            require(state=="loaded","unknown unit state")
            root("systemctl","stop",unit)
            root("systemctl","reset-failed",unit,check=False)
            state=self.show(unit,"LoadState")
            if state!="not-found":
                require(state=="loaded" and self.show(unit,"MainPID")=="0"
                        and self.show(unit,"ActiveState")=="inactive","unit cleanup not proven")
        if self.owned:
            st=self.stage.lstat()
            require(self.stage.parent==self.stage_parent and
                    self.stage_parent in (Path("/run"),Path("/var/lib")) and
                    re.fullmatch(r"ag1-[a-f0-9]{16}",self.stage.name) and
                    stat.S_ISDIR(st.st_mode) and st.st_uid==0 and
                    (st.st_dev,st.st_ino)==self.stage_identity and
                    not os.path.ismount(self.stage),"unsafe cleanup target")
            no_stage_mounts(Path("/proc/self/mountinfo").read_text(), self.stage)
            root("rm","-rf","--one-file-system","--",self.stage)
            require(not self.stage.exists(),"fixture cleanup not proven")


def require_full_suite(result, expected):
    require(result.testsRun==expected and result.wasSuccessful()
            and not result.skipped and not result.expectedFailures
            and not result.unexpectedSuccesses, "incomplete or failed regression suite")


def run_full_suite():
    suite=unittest.defaultTestLoader.discover(str(REPO/"tests"))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    # Exact G1/G2 inventory plus the G3 diagnostics; not G3 qualification.
    require_full_suite(result,diag.TEST_COUNT)


def main():
    args=sys.argv[1:]
    recovery=(len(args)==5 and args[:2]==["--disposable","--backup-source"] and args[3]=="--backup-sha")
    require((args==["--disposable"] or recovery) and
            os.environ.get("GITHUB_ACTIONS")=="true" and
            os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
            os.geteuid()!=0 and sys.platform=="linux" and
            platform.machine()=="x86_64" and sys.version_info[:2]==(3,12),
            "disposable hosted Linux qualification only")
    with diag.guard("G3_CAPTURE","INPUT"):
        if recovery:
            path=Path(args[2])
            require(path.is_absolute() and not path.is_symlink() and path.is_file()
                    and not path.resolve().is_relative_to(REPO) and path.stat().st_size<=128*1024,
                    "external Backup input outside checkout required")
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
            try:
                before=os.fstat(fd)
                require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and
                        0<before.st_size<=128*1024,"external input identity")
                with os.fdopen(os.dup(fd),"rb") as stream:
                    backup_source=stream.read(128*1024+1)
                after=os.fstat(fd)
                require((before.st_dev,before.st_ino,before.st_size,before.st_ctime_ns)==
                        (after.st_dev,after.st_ino,after.st_size,after.st_ctime_ns) and
                        len(backup_source)==before.st_size,"external input changed")
            except Exception as exc:
                if diag.ACTIVE:diag.ACTIVE.capture(exc,"G3_CAPTURE","INPUT")
                raise
            finally:
                with diag.guard("G3_CAPTURE","CLIENT_CLEANUP"):os.close(fd)
            backup_sha=args[4]
            require(re.fullmatch(r"[a-f0-9]{64}",backup_sha) and
                    hashlib.sha256(backup_source).hexdigest()==backup_sha,"external Backup identity")
    revision=command(["git","rev-parse","HEAD"]).stdout.decode().strip()
    require(re.fullmatch(r"[0-9a-f]{40}",revision),"source revision unknown")
    command(["git","diff","--quiet","HEAD","--"])
    source=verify_source(REPO, command(["git","ls-tree","-r","-z",revision,"--","src","tests",
                                "README.md","LICENSE","pyproject.toml",LOCK.name]).stdout)
    if recovery:
        from recovery_archive import qualified_capture_subset
        subset=qualified_capture_subset(backup_source,backup_sha)
        print(json.dumps({"g3_external_input_sha256":backup_sha,
                          "g3_exact_subset_sha256":hashlib.sha256(subset).hexdigest()}))
        backup_source=subset
        backup_sha=hashlib.sha256(subset).hexdigest()
    libc,version=platform.libc_ver()
    require(libc=="glibc" and tuple(map(int,version.split("."))) >= (2,34),
            "unsupported lock platform")
    site,expected=locked_site()
    print(json.dumps({"verified_wheel_payload_files":len(expected)}))
    print(json.dumps({"revision":revision,"lock_sha256":hashlib.sha256(LOCK.read_bytes()).hexdigest(),
                      "python":platform.python_version(),"libc":platform.libc_ver()}))
    # The full suite must succeed after verifying the installed bytes.
    env={**ENV,"PYTHONPATH":str(REPO/"src"),"PYTHONNOUSERSITE":"1"}
    with diag.guard("SUITE","INVENTORY"):
        tests=diag.inventory(REPO/"tests")
        require(len(tests)==diag.TEST_COUNT,"test inventory")
    with diag.guard("SUITE","COLLECT"):
        evidence=diag.Evidence(tests,suite=True)
        rc,problem=diag.collect([sys.executable,"-B","-c",
                    "import sys;sys.path.insert(0,'tests');"
                    "from qualify_disposable import run_full_suite;run_full_suite()"],
                    cwd=REPO,env=env,timeout=180,consumer=evidence.feed)
        evidence.emit()
        if not evidence.complete(rc,problem):
            raise diag.Fault(problem or ("NONZERO" if rc!=0 else "MISSING"))
        print(f"G3_FULL_REGRESSION_PASS {len(tests)}/{len(tests)}")
    site_after,expected_after=locked_site()
    require(site_after==site and expected_after==expected,"runtime dependency drift")
    require(verify_source(REPO,command(["git","ls-tree","-r","-z",revision,"--","src","tests",
                    "README.md","LICENSE","pyproject.toml",LOCK.name]).stdout)==source,
                    "source drift after regression")
    with diag.guard("G1","SETUP"):
        lab=Lab(site,expected,source)
    try:
        with diag.guard("G1","SETUP"):lab.setup()
        with diag.guard("G1","VERIFY"):lab.qualify()
    finally:
        with diag.guard("G1","LAB_CLEANUP"):lab.cleanup()
    print("G1_READ_REGRESSION_ISOLATION_PASS")
    from qualify_write import WriteLab
    with diag.guard("G2","SETUP"):
        write_lab=WriteLab(site,expected,source)
    try:
        with diag.guard("G2","SETUP"):write_lab.setup()
        with diag.guard("G2","VERIFY"):write_lab.qualify()
    finally:
        with diag.guard("G2","LAB_CLEANUP"):write_lab.cleanup()
    print("G2_DISPOSABLE_QUALIFICATION_PASS")
    if recovery:
        from qualify_recovery import qualify_recovery
        with diag.guard("G3_CAPTURE","VERIFY"):
            qualify_recovery(site,expected,source,backup_source,backup_sha)
    else:
        print("G3_NOT_RUN external Backup input not supplied")


if __name__=="__main__":
    diag.ACTIVE=diag.Reporter()
    try:
        with diag.guard("SUITE","INVENTORY"):main()
    except Exception:
        sys.exit(1)
    if diag.ACTIVE.failed:sys.exit(1)
