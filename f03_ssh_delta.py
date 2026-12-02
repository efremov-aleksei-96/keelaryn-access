"""F03 public synthetic SSH delta. ONLY independently admitted disposable VM.
No production host, credentials or documents. Temporary loopback listener;
the existing host sshd and its configuration are never touched.
This is not operational installation code. UsePAM=no is a lab-only condition.
"""
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

BASE = "62a627124e88ac8baf89659c9fb140e01ec36c78"
F02_SHA = "7fdcd547f2fe88498952c1ca56cb2062908b26881a62de65d727be89401c2100"
ENV = {"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C.UTF-8"}
SAMPLE = b"# F02\n\xce\xb1 needle\n"
SHA = hashlib.sha256(SAMPLE).hexdigest()
MARKERS = []

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def passed(name):
    require(name not in MARKERS,"duplicate marker")
    MARKERS.append(name)
    print("DELTA_PASS",name,flush=True)

def run(args, *, root=False, check=True, data=None, limit=12):
    argv=(["/usr/bin/sudo","-n"] if root else [])+[str(a) for a in args]
    r=subprocess.run(argv,env=ENV,input=data,capture_output=True,timeout=limit)
    if check and r.returncode!=0:
        # No keys or raw environment/logs printed.
        raise RuntimeError("command failed: "+Path(str(args[0])).name+
                           " code "+str(r.returncode))
    require(len(r.stdout)<=131072 and len(r.stderr)<=131072,"command output bound")
    return r

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def status(pid):
    raw=run(["cat","/proc/"+str(pid)+"/status"],root=True).stdout.decode()
    return dict(x.split(":",1) for x in raw.splitlines() if ":" in x)

class Lab:
    def __init__(self, repo, helper, work):
        self.repo=repo
        self.helper=helper
        self.work=work
        self.stage=None
        self.user=None
        self.account=False
        self.profile_loaded=False
        self.unit_started=False
        self.procs=[]
        self.start=None
        self.cg=None
        self.privsep_created=None

    def put(self, name, data, mode="0644", group="0"):
        p=self.stage/name
        require(p.parent==self.stage and not p.exists(),"new fixture file")
        tmp=self.work/"install-input"
        tmp.write_bytes(data if isinstance(data,bytes) else data.encode())
        run(["install","-o","0","-g",group,"-m",mode,"--",tmp,p],root=True)
        tmp.unlink()
        return p

    def setup(self):
        require(Path("/sys/module/apparmor/parameters/enabled").read_text().strip()=="Y",
                "AppArmor unavailable")
        require(Path("/sys/fs/cgroup/cgroup.controllers").is_file(),"cgroup v2 required")
        for x in ("sshd","aa-exec","apparmor_parser","systemd-run","flock","setpriv"):
            require(shutil.which(x,path=ENV["PATH"]) is not None,"missing "+x)
        require(run(["systemd-detect-virt","--vm","--quiet"],check=False).returncode==0,
                "disposable VM required")
        stage=run(["mktemp","-d","/run/f03-public.XXXXXXXX"],root=True).stdout.decode().strip()
        require(re.fullmatch(r"/run/f03-public\.[A-Za-z0-9]{8}",stage),"stage name")
        self.stage=Path(stage)
        st=self.stage.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0,"stage identity")
        self.stage_identity=(st.st_dev,st.st_ino)
        self.user="f03p"+self.stage.name.split(".")[-1].lower()
        self.profile="f03-public-"+self.stage.name.split(".")[-1]
        self.unit=self.profile+".service"
        require(run(["getent","passwd",self.user],check=False).returncode==2,"account exists")
        require(self.prop("LoadState")=="not-found","unit exists")
        run(["chmod","0755",self.stage],root=True)
        run(["install","-d","-o","0","-g","0","-m","0755",self.stage/"empty"],root=True)
        # The test account has no usable password. Public-key authentication only.
        run(["useradd","-r","-U","-M","-l","-d",self.stage/"empty",
             "-s","/bin/dash","-p","*",self.user],root=True)
        self.account=True
        self.uid=int(run(["id","-u",self.user]).stdout)
        self.gid=int(run(["id","-g",self.user]).stdout)
        require(self.uid>0 and self.uid!=os.getuid() and self.gid>0 and
                run(["id","-G",self.user]).stdout.split()==[str(self.gid).encode()],
                "reader identity")
        run(["install","-d","-o","0","-g",str(self.gid),"-m","0750",
             self.stage/"docs"],root=True)
        src=self.stage/"src"
        run(["install","-d","-o","0","-g","0","-m","0755",src/"keelaryn_access"],root=True)
        for f in ("__init__.py","cli.py","interface.py","read_core.py"):
            run(["install","-o","0","-g","0","-m","0644",
                 self.repo/"src/keelaryn_access"/f,src/"keelaryn_access"/f],root=True)
            require(sha(src/"keelaryn_access"/f)==sha(self.repo/"src/keelaryn_access"/f),
                    "staged source mismatch")
        temp=self.work/"sample"
        temp.write_bytes(SAMPLE)
        run(["install","-o","0","-g",str(self.gid),"-m","0640",temp,
             self.stage/"docs/sample.md"],root=True)
        temp.unlink()
        self.cfg=self.put("config.json",json.dumps({"schema":"keelaryn-access.read.v1",
                "root":str(self.stage/"docs"),"allow":["sample.md"],"uid":0,"gid":self.gid,
                "dir_mode":"0750","file_mode":"0640"}),"0640",str(self.gid))
        self.hidden=self.put("hidden.md",b"public negative control\n")
        self.lock=self.put("admission.lock",b"","0640",str(self.gid))
        self.before=self.fixture()
        require(self.before["docs/sample.md"][1]==SHA,"fixture content identity")
        # Unique disposable host/client keys; never export private key bytes.
        self.key=self.work/"client"
        self.wrong=self.work/"unapproved"
        for k in (self.key,self.wrong):
            run(["ssh-keygen","-q","-t","ed25519","-N","","-f",k])
        host=self.stage/"host"
        run(["ssh-keygen","-q","-t","ed25519","-N","","-f",host],root=True)
        self.auth=self.stage/"authorized_keys"
        self.expiry=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=4)
        self.set_auth(self.expiry)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            self.port=sock.getsockname()[1]
        self.known=self.work/"known_hosts"
        pub=(self.stage/"host.pub").read_text().split()
        self.known.write_text("[127.0.0.1]:"+str(self.port)+" "+" ".join(pub[:2])+"\n")
        self.known.chmod(0o600)
        py=Path("/usr/bin/python3").resolve(strict=True)
        require(py==Path("/usr/bin/python3.12"),"interpreter identity")
        # Default-deny profile; only the public fixture, read-only code and trusted runtime.
        profile=f"""#include <tunables/global>
profile {self.profile} {{
  deny network,
  deny unix,
  deny capability,
  signal (receive) peer=unconfined,
  / r,
  /run/ r,
  {self.stage}/ r,
  {self.stage}/empty/ r,
  {self.stage}/docs/ r,
  {self.stage}/docs/sample.md r,
  {self.cfg} r,
  {src}/ r,
  {src}/keelaryn_access/ r,
  {src}/keelaryn_access/*.py r,
  /usr/bin/python3 rix,
  /usr/bin/python3.12 rix,
  /usr/lib/python3.12/ r,
  /usr/lib/python3.12/** mr,
  /usr/lib/x86_64-linux-gnu/** mr,
  /lib/x86_64-linux-gnu/** mr,
  /lib64/** mr,
  /etc/ld.so.cache r,
  /etc/localtime r,
  /usr/share/zoneinfo/** r,
  /usr/lib/locale/** r,
  /usr/share/locale/** r,
  /dev/null rw,
  /dev/urandom r,
  owner @{{PROC}}/@{{pid}}/fd/ r,
  owner @{{PROC}}/@{{pid}}/fd/[0-9]* r,
}}
"""
        # The tunables variable is literal in policy, not Python formatting.
        self.policy=self.put("profile",profile)
        profiles=run(["cat","/sys/kernel/security/apparmor/profiles"],root=True).stdout.decode()
        require(not any(x.startswith(self.profile+" ") for x in profiles.splitlines()),"profile exists")
        run(["apparmor_parser","-a","-T",self.policy],root=True)
        self.profile_loaded=True
        profiles=run(["cat","/sys/kernel/security/apparmor/profiles"],root=True).stdout.decode()
        require(self.profile+" (enforce)" in profiles.splitlines(),"profile not enforce")
        self.payload=["/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C.UTF-8",
                      "PYTHONPATH="+str(src),"/usr/bin/setpriv","--no-new-privs",
                      "/usr/bin/aa-exec","-p",self.profile,"--",str(py),"-B","-S"]
        self.force="cd "+str(self.stage/"empty")+" && exec /usr/bin/flock -n -E 75 --close "+str(self.lock)+" /usr/bin/timeout --kill-after=5s 15s "+" ".join(self.payload)+" -m keelaryn_access.cli --config "+str(self.cfg)
        conf=f"""Port {self.port}
ListenAddress 127.0.0.1
AddressFamily inet
HostKey {host}
PidFile {self.stage}/sshd.pid
AuthorizedKeysFile {self.auth}
AuthorizedKeysCommand none
TrustedUserCAKeys none
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
GSSAPIAuthentication no
PermitRootLogin no
AllowUsers {self.user}
UsePAM no
StrictModes yes
PermitUserEnvironment no
PermitUserRC no
PermitTTY no
DisableForwarding yes
PermitTunnel no
X11Forwarding no
MaxSessions 1
MaxStartups 3:100:3
LoginGraceTime 5
UnusedConnectionTimeout 20
LogLevel ERROR
ForceCommand {self.force}
Subsystem sftp internal-sftp
"""
        self.sshcfg=self.put("sshd_config",conf)
        # Validation of the new synthetic config only. Never edit the host
        # daemon, its configuration, keys or service state. Ubuntu's compiled
        # privilege-separation directory can be absent on an idle hosted VM.
        args=["/usr/sbin/sshd","-e","-t","-f",self.sshcfg]
        result=run(args,root=True,check=False)
        if result.returncode:
            msg=result.stderr.decode("utf-8",errors="replace").strip()
            print("LAB_SSHD_CONFIG_ERROR",json.dumps(msg[:800]),flush=True)
            if msg=="Missing privilege separation directory: /run/sshd":
                privsep=Path("/run/sshd")
                require(not privsep.exists() and not privsep.is_symlink() and
                        run(["systemctl","is-active","ssh.service"],check=False).stdout.strip()
                        ==b"inactive","privsep preparation not safe")
                run(["mkdir","-m","0755","--",privsep],root=True)
                q=privsep.lstat()
                require(stat.S_ISDIR(q.st_mode) and q.st_uid==q.st_gid==0 and
                        stat.S_IMODE(q.st_mode)==0o755,"privsep metadata")
                self.privsep_created=(q.st_dev,q.st_ino)
                print("LAB_PRIVSEP_PREPARED",flush=True)
                result=run(args,root=True,check=False)
                if result.returncode:
                    print("LAB_SSHD_CONFIG_ERROR_AFTER_PREP",
                          json.dumps(result.stderr.decode("utf-8",errors="replace")[:800]),flush=True)
            require(result.returncode==0,"synthetic sshd config rejected")
        print("LAB_SSHD_CONFIG_VALID",flush=True)
        er=run(["/usr/sbin/sshd","-T","-f",self.sshcfg,
                "-C","user="+self.user+",host=localhost,addr=127.0.0.1"],root=True,check=False)
        if er.returncode:
            print("LAB_EFFECTIVE_CONFIG_ERROR",json.dumps(er.stderr.decode("utf-8",errors="replace")[:800]),flush=True)
        require(er.returncode==0,"effective config rejected")
        effective=er.stdout.decode()
        e=dict(x.split(" ",1) for x in effective.splitlines() if " " in x)
        expected={"authenticationmethods":"publickey","passwordauthentication":"no",
                  "kbdinteractiveauthentication":"no","hostbasedauthentication":"no",
                  "gssapiauthentication":"no","permitrootlogin":"no","usepam":"no",
                  "permituserenvironment":"no","permituserrc":"no","permittty":"no",
                  "disableforwarding":"yes","permittunnel":"no","x11forwarding":"no",
                  "maxsessions":"1","strictmodes":"yes","forcecommand":self.force,
                  "authorizedkeysfile":str(self.auth),"authorizedkeyscommand":"none",
                  "trustedusercakeys":"none","allowusers":self.user}
        mismatches=[k for k,v in expected.items() if e.get(k)!=v]
        if mismatches or "acceptenv" in e:
            print("LAB_EFFECTIVE_MISMATCH",json.dumps({"keys":mismatches,"acceptenv":"acceptenv" in e}),flush=True)
        require(not mismatches and "acceptenv" not in e,"effective SSH settings")
        passed("R01_effective_config")
        run(["systemd-run","--quiet","--unit="+self.unit,"--service-type=exec",
             "--property=MemoryMax=256M","--property=MemorySwapMax=0",
             "--property=CPUQuota=25%","--property=TasksMax=32",
             "--property=RuntimeMaxSec=180s","--property=TimeoutStopSec=5s",
             "--property=KillMode=control-group","--property=Restart=no",
             "--property=PrivateIPC=yes",
             "--property=LimitCORE=0","--property=LimitNOFILE=128",
             "/usr/sbin/sshd","-D","-e","-f",self.sshcfg],root=True)
        self.unit_started=True
        self.start=time.monotonic()
        require(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=190)
                <self.expiry,"service deadline exceeds key window")
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if self.prop("ActiveState")=="active":
                pid=self.prop("MainPID")
                listeners=run(["ss","-H","-ltnp"],root=True).stdout.decode().splitlines()
                own=[l for l in listeners if "pid="+pid+"," in l]
                if own:
                    require(len(own)==1 and "127.0.0.1:"+str(self.port) in own[0].split(),
                            "not loopback-only")
                    break
            time.sleep(.1)
        else: raise RuntimeError("listener not ready")
        cg=self.prop("ControlGroup")
        require(cg=="/system.slice/"+self.unit,"cgroup path")
        self.cg=Path("/sys/fs/cgroup"+cg)
        self.check_limits()
        require(self.prop("PrivateIPC")=="yes","private IPC not configured")
        self.ipc_ns=run(["readlink","/proc/"+self.prop("MainPID")+"/ns/ipc"],root=True).stdout.decode().strip()
        require(re.fullmatch(r"ipc:\[\d+\]",self.ipc_ns) and
                self.ipc_ns!=os.readlink("/proc/self/ns/ipc"),"listener IPC namespace")
        print("LAB_IPC_NAMESPACE",json.dumps({"separate_from_observer":True}),flush=True)
        print("LAB_RUNTIME",json.dumps({"uid":self.uid,"gid":self.gid,
              "python":platform.python_version(),"profile":"enforce","loopback":True,
              "usepam":False,"cpu":"25%","memory":268435456,"swap":0,"tasks":32}),flush=True)
        passed("R04_aggregate_limits")

    def fixture(self):
        # Independent operator reads only the exact public synthetic fixture and
        # staged public source. Never widen permissions for the observer.
        names=["docs/sample.md","hidden.md","config.json","docs","src",
               "src/keelaryn_access"]
        names+=["src/keelaryn_access/"+f for f in
                ("__init__.py","cli.py","interface.py","read_core.py")]
        result={}
        for name in names:
            p=self.stage/name
            meta=run(["stat","-c","%f:%u:%g:%h:%s:%y:%z","--",p],root=True).stdout.decode().strip()
            mode=int(meta.split(":")[0],16)
            require(stat.S_ISDIR(mode) or stat.S_ISREG(mode),"fixture type")
            digest=(hashlib.sha256(run(["cat","--",p],root=True).stdout).hexdigest()
                    if stat.S_ISREG(mode) else None)
            result[name]=(meta,digest)
        return result

    def set_auth(self, expiry):
        # Replace only the new lab authorization file, not a host user's keys.
        text="restrict,expiry-time=\""+expiry.strftime("%Y%m%d%H%M%SZ")+"\" "+self.key.with_suffix(".pub").read_text()
        tmp=self.work/"auth"
        tmp.write_text(text)
        dest=self.stage/"authorized_keys.new"
        require(not dest.exists(),"auth staging exists")
        run(["install","-o","0","-g",str(self.gid),"-m","0640",tmp,dest],root=True)
        run(["mv","-T","--",dest,self.auth],root=True)
        tmp.unlink()

    def prop(self,key):
        r=run(["systemctl","show","--property="+key,"--value",self.unit],root=True,check=False)
        v=r.stdout.decode().strip()
        require(r.returncode==0 or (key=="LoadState" and v=="not-found"),"unit observation")
        return v

    def check_limits(self):
        p=self.cg
        v={x:(p/x).read_text().strip() for x in ("memory.max","memory.swap.max","pids.max","cpu.max")}
        cpu=v["cpu.max"].split()
        require(v["memory.max"]=="268435456" and v["memory.swap.max"]=="0" and
                v["pids.max"]=="32" and len(cpu)==2 and all(x.isdecimal() for x in cpu) and
                0<int(cpu[0])*4<=int(cpu[1]),"effective aggregate limits")

    def client(self, *, key=None, known=None, flags=(), command=()):
        return ["/usr/bin/ssh","-F","/dev/null","-o","BatchMode=yes",
                "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(known or self.known),
                "-o","GlobalKnownHostsFile=/dev/null","-o","IdentitiesOnly=yes",
                "-o","IdentityAgent=none","-o","ConnectTimeout=4",
                "-o","ControlMaster=no","-o","RequestTTY=no","-i",str(key or self.key),
                "-p",str(self.port),*flags,self.user+"@127.0.0.1",*command]

    def response(self,r,expected,code):
        require(r.returncode==code and not r.stderr and len(r.stdout)<=98305 and
                r.stdout.endswith(b"\n") and json.loads(r.stdout)==expected,
                "SSH response/exit mismatch")

    def request(self, tool, args, expected, *, command=(), flags=()):
        raw=json.dumps({"tool":tool,"arguments":args}).encode()+b"\n"
        r=run(self.client(flags=flags,command=command),data=raw,check=False,limit=24)
        self.response(r,expected,0 if expected["ok"] else 1)

    def stalled(self):
        proc=subprocess.Popen(self.client(),env=ENV,stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.procs.append(proc)
        self.observe(proc)
        return proc

    def observe(self,proc):
        deadline=time.monotonic()+6
        expected=[b"/usr/bin/python3.12",b"-B",b"-S",b"-m",b"keelaryn_access.cli",
                  b"--config",str(self.cfg).encode(),b""]
        while time.monotonic()<deadline and proc.poll() is None:
            ids=run(["pgrep","-u",str(self.uid)],root=True,check=False).stdout.split()
            for value in ids:
                pid=int(value)
                cmd=run(["cat","/proc/"+str(pid)+"/cmdline"],root=True,check=False)
                if cmd.returncode or cmd.stdout.split(b"\0")!=expected:
                    continue
                s=status(pid)
                require(all(int(x)==self.uid for x in s["Uid"].split()) and
                        all(int(x)==self.gid for x in s["Gid"].split()) and
                        set(s["Groups"].split())<={str(self.gid)} and
                        s["NoNewPrivs"].strip()=="1" and
                        all(int(s[k].strip(),16)==0 for k in
                            ("CapEff","CapPrm","CapInh","CapAmb")),"reader privileges")
                pp=Path("/proc")/str(pid)
                label=run(["cat",pp/"attr/current"],root=True).stdout.decode().strip()
                require(label==self.profile+" (enforce)","actual enforce label")
                raw=run(["cat",pp/"environ"],root=True).stdout
                env=dict(x.decode().split("=",1) for x in raw.split(b"\0") if x)
                require(env=={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8",
                              "PYTHONPATH":str(self.stage/"src")} or
                        env=={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8",
                              "PYTHONPATH":str(self.stage/"src"),"LC_CTYPE":"C.UTF-8"},
                        "payload environment")
                fds=run(["ls","-1",pp/"fd"],root=True).stdout.split()
                if set(fds)!={b"0",b"1",b"2"}:
                    continue
                require(run(["readlink",pp/"exe"],root=True).stdout.decode().strip()
                        =="/usr/bin/python3.12","actual interpreter")
                for fd in ("0","1","2"):
                    link=run(["readlink",pp/"fd"/fd],root=True).stdout.decode().strip()
                    require(link.startswith(("pipe:[","socket:[")),"stdio not transport")
                cgroup=run(["cat",pp/"cgroup"],root=True).stdout.decode().strip()
                require(cgroup=="0::/system.slice/"+self.unit,"actual payload cgroup")
                self.check_limits()
                ns=run(["readlink",pp/"ns/ipc"],root=True).stdout.decode().strip()
                require(ns==self.ipc_ns and ns!=os.readlink("/proc/self/ns/ipc"),
                        "reader IPC namespace")
                for reader_pid in run(["pgrep","-u",str(self.uid)],root=True).stdout.split():
                    q=Path("/proc")/str(int(reader_pid))
                    require(run(["cat",q/"cgroup"],root=True).stdout.decode().strip()==cgroup,
                            "reader process outside aggregate cgroup")
                require(proc.poll() is None and run(["cat",pp/"cmdline"],root=True).stdout.split(b"\0")==expected,
                        "process identity drift")
                print("OBSERVED_READER",json.dumps({"uid":self.uid,"profile":"enforce",
                     "nnp":True,"caps_zero":True,"stdio_only":True,"cgroup":True,
                     "private_ipc":True}),flush=True)
                return
            time.sleep(.05)
        raise RuntimeError("no observed reader")

    def os_probe(self):
        # Independent probe in exact profile as the same UID; not an SSH tool.
        # Negative fixture is deliberately DAC-readable, so policy denial is meaningful.
        probe=r"""
import errno,json,os,socket,sys,subprocess
from pathlib import Path
p,h,c,s=sys.argv[1:]
def deny_open(path,flags):
 try: fd=os.open(path,flags)
 except OSError as e: return e.errno in (errno.EPERM,errno.EACCES,errno.EROFS)
 else: os.close(fd);return False
def deny_socket(f):
 try: q=socket.socket(f,socket.SOCK_STREAM)
 except OSError as e: return e.errno in (errno.EACCES,errno.EPERM,errno.EAFNOSUPPORT)
 else: q.close();return False
def pair():
 try: a,b=socket.socketpair()
 except OSError as e: return e.errno in (errno.EACCES,errno.EPERM,errno.EAFNOSUPPORT)
 else: a.close();b.close();return False
def deny_exec():
 try: subprocess.run(["/usr/bin/true"],check=False,timeout=2)
 except OSError as e: return e.errno in (errno.EACCES,errno.EPERM)
 else: return False
d={"read":Path(p).read_bytes()==b"# F02\n\xce\xb1 needle\n",
 "hidden":deny_open(h,os.O_RDONLY),"write":deny_open(p,os.O_WRONLY),
 "config_write":deny_open(c,os.O_WRONLY),"source_write":deny_open(s,os.O_WRONLY),
 "unix":deny_socket(socket.AF_UNIX),"ipv4":deny_socket(socket.AF_INET),
 "ipv6":deny_socket(socket.AF_INET6),"socketpair":pair(),"exec":deny_exec()}
print(json.dumps(d))
raise SystemExit(0 if all(d.values()) else 1)
"""
        pos=run(["runuser","-u",self.user,"--","/usr/bin/test","-r",self.hidden],root=True)
        require(pos.returncode==0,"negative control not DAC readable")
        r=run(["runuser","-u",self.user,"--",*self.payload,"-c",probe,
               self.stage/"docs/sample.md",self.hidden,self.cfg,
               self.stage/"src/keelaryn_access/cli.py"],root=True,check=False)
        if r.returncode:
            # The probe uses fixed public bytes and booleans only.
            print("LAB_OS_PROBE_ERROR",json.dumps({"exit":r.returncode,
                  "stdout":r.stdout.decode("utf-8",errors="replace")[:800],
                  "stderr":r.stderr.decode("utf-8",errors="replace")[:800]}),flush=True)
        require(r.returncode==0,"OS negative control failure")
        d=json.loads(r.stdout)
        require(set(d)=={"read","hidden","write","config_write","source_write",
                         "unix","ipv4","ipv6","socketpair","exec"} and all(v is True for v in d.values()),
                "OS probe result")
        print("OS_DELTA",json.dumps(d,sort_keys=True),flush=True)
        passed("R04_profile_probe")

    def cases(self):
        self.os_probe()
        ok=lambda v:{"ok":True,"result":v}
        err=lambda e:{"ok":False,"error":e}
        listing=ok({"documents":[{"path":"sample.md","size":16}]})
        self.request("list_documents",{},listing)
        passed("R02_list")
        page=lambda start,end,c:ok({"path":"sample.md","sha256":SHA,"size":16,
                    "offset":start,"next_offset":end,"eof":end==16,"content":c})
        self.request("read_document",{"path":"sample.md","max_bytes":7},page(0,6,"# F02\n"))
        self.request("read_document",{"path":"sample.md","offset":6,"max_bytes":12,
                                     "expected_sha256":SHA},page(6,16,"α needle\n"))
        self.request("search_documents",{"query":"needle"},
                     ok({"matches":[{"path":"sample.md","sha256":SHA}],"truncated":False}))
        passed("R02_paging_search")
        self.request("replace_document",{"path":"sample.md","content":"changed"},err("DENIED"))
        self.request("read_document",{"path":"hidden.md"},err("DENIED"))
        passed("R03_readonly_scope")
        # Arbitrary exec and subsystem requests must remain the exact forced CLI.
        self.request("list_documents",{},listing,command=("printf UNEXPECTED_SHELL",))
        self.request("list_documents",{},listing,flags=("-s",),command=("sftp",))
        self.request("list_documents",{},listing,flags=("-o","SetEnv=PYTHONPATH=/nonexistent"))
        passed("R01_forced_command_subsystem_env")
        raw=b'{"tool":"list_documents","arguments":{}}\n'
        r=run(self.client(flags=("-tt",)),data=raw,check=False)
        require(b"PTY allocation request failed" in r.stderr and
                (r.returncode!=0 or json.loads(r.stdout)==listing),"PTY restriction")
        r=run(self.client(flags=("-W","127.0.0.1:"+str(self.port))),data=b"",check=False)
        require(r.returncode!=0 and b"administratively prohibited" in r.stderr,
                "forwarding restriction")
        passed("R01_pty_forward")
        r=run(self.client(key=self.wrong),data=raw,check=False)
        require(r.returncode==255 and not r.stdout and b"Permission denied" in r.stderr,
                "unapproved key")
        missing=self.work/"empty_known"
        missing.write_bytes(b"")
        r=run(self.client(known=missing),data=raw,check=False)
        require(r.returncode==255 and not r.stdout and b"Host key verification failed" in r.stderr,
                "host key pin")
        passed("R01_auth_host_pin")
        # Hold one real transport open, independently inspect its CLI, and
        # verify that another authenticated connection cannot execute a payload.
        p=self.stalled()
        r=run(self.client(),data=raw,check=False)
        require(r.returncode==75 and not r.stdout and not r.stderr,"concurrent payload not denied")
        out,errout=p.communicate(raw,timeout=8)
        self.response(subprocess.CompletedProcess([],p.returncode,out,errout),listing,0)
        passed("R04_concurrent_and_actual_reader")
        p=self.stalled()
        t=time.monotonic()
        code=p.wait(timeout=21)
        require(code==124 and time.monotonic()-t<=20 and p.stdout.read(1)==b"",
                "stall timeout")
        passed("R04_stalled_input")
        # Disconnected client must release payload admission; use bounded wait.
        p=self.stalled()
        p.kill();p.wait(timeout=5)
        until=time.monotonic()+22
        while time.monotonic()<until:
            r=run(self.client(),data=raw,check=False)
            if r.returncode==0:
                self.response(r,listing,0);break
            require(r.returncode==75 and not r.stdout,"disconnect admission state")
            time.sleep(.2)
        else: raise RuntimeError("disconnect cleanup timeout")
        passed("R04_disconnect")
        # Expired key rejects new auth; keep a real active channel during
        # revocation and explicitly stop the whole isolated lab cgroup.
        p=self.stalled()
        self.set_auth(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
        r=run(self.client(),data=raw,check=False)
        require(r.returncode==255 and not r.stdout and b"Permission denied" in r.stderr,
                "expired key")
        passed("R05_expired_key")
        self.auth_revoke()
        self.stop()
        require(p.wait(timeout=6)!=0 and p.stdout.read(1)==b"","active revoke")
        r=run(self.client(),data=raw,check=False)
        require(r.returncode==255 and not r.stdout,"post-revoke endpoint")
        passed("R05_active_revoke")
        require(self.fixture()==self.before,"fixture drift")
        passed("R03_fixture_unchanged")

    def auth_revoke(self):
        require(self.auth.parent==self.stage and self.auth.is_file() and
                not self.auth.is_symlink(),"auth revoke target")
        run(["rm","--",self.auth],root=True)
        require(not self.auth.exists(),"auth revoke not proven")

    def stop(self):
        if self.unit_started:
            run(["systemctl","stop",self.unit],root=True)
            state=self.prop("LoadState")
            require(state=="not-found" or (self.prop("MainPID")=="0" and
                    self.prop("ActiveState")=="inactive"),"unit not stopped")
            if self.cg and self.cg.exists():
                require("populated 0" in (self.cg/"cgroup.events").read_text().splitlines(),
                        "remaining lab processes")
            self.unit_started=False

    def cleanup(self):
        self.stop()
        for p in self.procs:
            if p.poll() is None: p.kill();p.wait(timeout=5)
            for stream in (p.stdin,p.stdout,p.stderr):
                if stream is not None and not stream.closed: stream.close()
        if self.account:
            require(run(["pgrep","-u",str(self.uid)],root=True,check=False).returncode==1,
                    "reader processes remain")
            run(["userdel",self.user],root=True)
            require(run(["getent","passwd",self.user],check=False).returncode==2 and
                    run(["getent","group",self.user],check=False).returncode==2,
                    "account/group remains")
            self.account=False
        if self.profile_loaded:
            run(["apparmor_parser","-R",self.policy],root=True)
            profiles=run(["cat","/sys/kernel/security/apparmor/profiles"],root=True).stdout.decode()
            require(not any(x.startswith(self.profile+" ") for x in profiles.splitlines()),"profile remains")
            self.profile_loaded=False
        if self.stage:
            s=self.stage.lstat()
            require(self.stage.parent==Path("/run") and stat.S_ISDIR(s.st_mode) and s.st_uid==0
                    and (s.st_dev,s.st_ino)==self.stage_identity and not os.path.ismount(self.stage),
                    "cleanup target identity")
            mounts=Path("/proc/self/mountinfo").read_text()
            require(not any(l.split()[4]==str(self.stage) or
                            l.split()[4].startswith(str(self.stage)+"/") for l in mounts.splitlines()),
                    "nested mount")
            run(["rm","-rf","--one-file-system","--",self.stage],root=True)
            require(not self.stage.exists(),"stage remains")
        if self.privsep_created:
            q=Path("/run/sshd")
            st=q.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and
                    (st.st_dev,st.st_ino)==self.privsep_created and
                    run(["systemctl","is-active","ssh.service"],check=False).stdout.strip()
                    ==b"inactive","privsep cleanup ownership/state")
            run(["rmdir","--",q],root=True)
            require(not q.exists(),"privsep remains")

def main():
    require(len(sys.argv)==4 and sys.argv[1]=="--disposable-hosted-ssh-delta" and
            os.environ.get("GITHUB_ACTIONS")=="true" and
            os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
            os.environ.get("GITHUB_REPOSITORY")=="efremov-aleksei-96/keelaryn-access" and
            os.environ.get("GITHUB_REF")=="refs/heads/qualification/f03-ssh-2bf21a9" and
            os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and
            os.geteuid()!=0 and sys.platform=="linux" and platform.machine()=="x86_64" and
            sys.version_info[:2]==(3,12),"hosted public SSH delta guard")
    repo=Path(sys.argv[2]).resolve(strict=True)
    helper=Path(sys.argv[3]).resolve(strict=True)
    require(sha(helper)==F02_SHA,"F02 helper identity")
    spec=importlib.util.spec_from_file_location("f02_exact",helper)
    f02=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(f02)
    before=f02.source_check(repo)
    require(f02.BASE==BASE,"G1 identity")
    print("DELTA_SOURCE",BASE,"F02",F02_SHA,"sample",SHA,flush=True)
    with tempfile.TemporaryDirectory(prefix="f03-public-client-") as d:
        lab=Lab(repo,f02,Path(d))
        try:
            lab.setup()
            lab.cases()
        finally:
            lab.cleanup()
            print("LAB_CLEANUP_COMPLETE",flush=True)
        passed("R05_cleanup")
    require(f02.source_check(repo)==before,"source drift")
    passed("R07_source_unchanged")
    expected=["R01_effective_config","R04_aggregate_limits","R04_profile_probe",
              "R02_list","R02_paging_search","R03_readonly_scope",
              "R01_forced_command_subsystem_env","R01_pty_forward","R01_auth_host_pin",
              "R04_concurrent_and_actual_reader","R04_stalled_input","R04_disconnect",
              "R05_expired_key","R05_active_revoke","R03_fixture_unchanged",
              "R05_cleanup","R07_source_unchanged"]
    require(MARKERS==expected,"incomplete delta inventory")
    print("F03_SSH_DELTA_PASS",len(MARKERS),
          "hosted synthetic only; production PAM/shared sshd and external C07 unverified",flush=True)

if __name__=="__main__":
    main()
