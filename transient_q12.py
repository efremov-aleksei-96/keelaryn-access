"""Access Transient Q1/Q2 public synthetic delta.
New separately authorized test, not a rerun of F03 or PAM.
Only disposable GitHub-hosted Ubuntu VM; two new loopback lab identities.
No existing sshd, real files, keys, production, or external endpoints touched.
"""
import datetime, hashlib, importlib.util, json, os, platform, re, selectors
import shutil, socket, stat, subprocess, sys, tempfile, time
from pathlib import Path
BASE="62a627124e88ac8baf89659c9fb140e01ec36c78"
PARENT="2b5d0e30111faf9af293a71f282b3446e67d366e"
F03_SHA="dec9ef1f41af05fdc22c85e1db63b48f72252f90fdb4a49c38b163be04690d68"
F02_SHA="7fdcd547f2fe88498952c1ca56cb2062908b26881a62de65d727be89401c2100"
ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C.UTF-8"}
SAMPLE=b"# F02\n\xce\xb1 needle\n"
SHA=hashlib.sha256(SAMPLE).hexdigest()
def require(ok,why):
    if not ok: raise RuntimeError(why)
def load(name,path,digest):
    p=Path(path).resolve(strict=True)
    require(hashlib.sha256(p.read_bytes()).hexdigest()==digest,"exact helper")
    spec=importlib.util.spec_from_file_location(name,p)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
require(__name__=="__main__" and len(sys.argv)==4 and os.getuid()!=0 and
        os.environ.get("GITHUB_ACTIONS")=="true" and
        os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
        os.environ.get("GITHUB_REPOSITORY")=="efremov-aleksei-96/keelaryn-access" and
        os.environ.get("GITHUB_REF")=="refs/heads/qualification/transient-q12-2b5d0e3" and
        os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and sys.platform=="linux" and
        platform.machine()=="x86_64" and sys.version_info[:2]==(3,12),"new hosted delta only")
g=load("f03_exact",sys.argv[2],F03_SHA)
f02=load("f02_exact",sys.argv[3],F02_SHA)
run=g.run
sha=g.sha
MARKERS=[]
def passed(name):
    require(name not in MARKERS,"duplicate delta marker")
    MARKERS.append(name);print("TRANSIENT_PASS",name,flush=True)

# Root-owned fixed synthetic admission gate. No caller input used to select
# configuration or executable. Checked before stdin is read; fail closed.
GATE=r'''
import json,os,stat,sys,time
def reject(): raise SystemExit(76)
def budget(d,now,wall):
 if not all(type(d[k]) is int for k in ("wall","mono","expiry_wall","cutoff_mono")): reject()
 if d["expiry_wall"]<=d["wall"] or d["cutoff_mono"]<=d["mono"]: reject()
 if abs((wall-d["wall"])-(now-d["mono"]))>1000000000: reject()
 if now<d["mono"] or wall<d["wall"] or wall>=d["expiry_wall"]: reject()
 remaining=min(d["cutoff_mono"]-now,d["expiry_wall"]-wall)/1e9
 if remaining<=5: reject()
 return min(15.0,remaining-5.0)
def main():
 try:
  if len(sys.argv)!=2: reject()
  fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
  with os.fdopen(fd,"rb") as f:
   s=os.fstat(f.fileno())
   if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_gid!=os.getgid() or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o640: reject()
   raw=f.read(8193)
  if len(raw)>8192: reject()
  d=json.loads(raw)
  seconds=budget(d,time.monotonic_ns(),time.time_ns())
  argv=d["argv"]
  if not isinstance(argv,list) or not argv or not all(isinstance(x,str) for x in argv): reject()
  os.execve("/usr/bin/timeout",["/usr/bin/timeout","--kill-after=5s",str(seconds)+"s",*argv],
            {"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"})
 except (OSError,ValueError,KeyError,TypeError,IndexError): reject()
if __name__=="__main__": main()
'''
def check_gate_logic():
    # Deterministic clock faults; never adjust the VM or host clock.
    ns={"__name__":"gate_test"}
    exec(compile(GATE,"fixed_gate","exec"),ns)
    b=ns["budget"]; n=1_000_000_000
    d={"mono":100*n,"wall":1000*n,"cutoff_mono":130*n,"expiry_wall":1060*n}
    require(b(d,100*n,1000*n)==15 and b(d,120*n,1020*n)==5,"valid budgets")
    for now,wall in ((99*n,999*n),(101*n,1003*n),(101*n,999*n),
                     (125*n,1025*n),(160*n,1060*n)):
        try:b(d,now,wall)
        except SystemExit as ex:require(ex.code==76,"clock denial code")
        else:raise RuntimeError("clock/budget false pass")
    passed("Q1_clock_logic")

class Window(g.Lab):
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
        self.expiry=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=85)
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
        self.gate=self.put("gate.py",GATE,"0644")
        self.admission=self.stage/"window.json"
        self.force="cd "+str(self.stage/"empty")+" && exec /usr/bin/flock -n -E 75 --close "+str(self.lock)+" /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3.12 -I -B -S "+str(self.gate)+" "+str(self.admission)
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
        passed("Q1_effective_config")
        self.open_window()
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
        passed("Q1_window_config_limits")

    def stop(self):
        # Natural timeout is a failed service result, not evidence of live
        # processes. Preserve the timeout witness before clearing that state.
        if not getattr(self,"natural_closed",False):
            return super().stop()
        require(self.unit_started and self.cg is not None,"natural cleanup identity")
        def empty():
            require(not self.cg.exists() or "populated 0" in
                    (self.cg/"cgroup.events").read_text().splitlines(),"cleanup cgroup populated")
            require(run(["pgrep","-u",str(self.uid)],root=True,check=False).returncode==1,
                    "cleanup reader processes remain")
            listeners=run(["ss","-H","-ltnp"],root=True).stdout.decode().splitlines()
            require(not any("127.0.0.1:"+str(self.port) in l.split() for l in listeners),
                    "cleanup listener remains")
        empty()
        load=self.prop("LoadState")
        before="not-found" if load=="not-found" else self.prop("ActiveState")
        require(before in ("not-found","failed","inactive"),"unexpected timeout unit state")
        if load!="not-found":
            require(self.prop("MainPID")=="0" and self.prop("Result")=="timeout",
                    "timeout result changed before cleanup")
        if before=="failed":
            run(["systemctl","reset-failed",self.unit],root=True)
        load=self.prop("LoadState")
        after="not-found" if load=="not-found" else self.prop("ActiveState")
        require(after in ("not-found","inactive") and
                (load=="not-found" or self.prop("MainPID")=="0"),"unit metadata not cleared")
        empty()
        self.unit_started=False
        print("NATURAL_TIMEOUT_CLEANUP_VERIFIED",
              json.dumps({"before":before,"after":after,"no_listener":True,
                          "empty_cgroup":True,"no_reader_processes":True}),flush=True)

    def consume(self):
        # A root-owned exclusive creation in a unique lab directory;
        # no second start and no recovery of the consumed admission.
        r=run(["mkdir","--",self.stage/"consumed"],root=True,check=False)
        if r.returncode!=0:
            s=(self.stage/"consumed").lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid==0,"consumption identity")
            return False
        return True

    def open_window(self):
        # Setup is not part of the active window. Bound it separately by the
        # workflow timeout; the final deadline is fixed before listener start.
        self.mono=time.monotonic_ns()
        self.wall=time.time_ns()
        self.expiry_wall=int(self.expiry.timestamp()*1e9)
        self.hard_mono=self.mono+(self.expiry_wall-self.wall)
        require(55e9<self.hard_mono-self.mono<=85e9,"expiry margin")
        self.cutoff=self.mono+30_000_000_000
        self.put("window.json",json.dumps({"mono":self.mono,"wall":self.wall,
                 "cutoff_mono":self.cutoff,"expiry_wall":self.expiry_wall,
                 "argv":[*self.payload,"-m","keelaryn_access.cli","--config",str(self.cfg)]}),
                 "0640",str(self.gid))
        require(self.consume(),"first admission")
        args=["/usr/bin/sudo","-n","/usr/bin/systemd-run","--quiet","--unit="+self.unit,
              "--service-type=exec","--property=MemoryMax=256M","--property=MemorySwapMax=0",
              "--property=CPUQuota=25%","--property=TasksMax=32",
              "--property=RuntimeMaxSec=40s","--property=TimeoutStopSec=5s",
              "--property=KillMode=control-group","--property=SendSIGKILL=yes",
              "--property=Restart=no","--property=PrivateIPC=yes","--property=LimitCORE=0",
              "--property=LimitNOFILE=128","/usr/sbin/sshd","-D","-e","-f",str(self.sshcfg)]
        # The initiating process really performs the start, then stays alive
        # until an independent observer kills it. No stop or cleanup in it.
        script="import subprocess,sys,time; subprocess.run(sys.argv[1:],check=True,timeout=8); print('STARTED',flush=True); time.sleep(120)"
        p=subprocess.Popen(["/usr/bin/python3.12","-I","-B","-S","-c",script,*args],
                           env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.procs.append(p)
        # Record ownership before uncertain start outcome for cleanup.
        self.unit_started=True
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            require(bool(sel.select(9)) and p.stdout.readline()==b"STARTED\n","start witness")
        require(p.poll() is None and self.prop("ActiveState")=="active","initiator live")
        self.initiator=p
        self.start=time.monotonic()
        require(time.monotonic_ns()+45_000_000_000<self.hard_mono,"stop margin")
        for k,v in (("RuntimeMaxUSec","40s"),("TimeoutStopUSec","5s"),("KillMode","control-group"),
                    ("SendSIGKILL","yes"),("Restart","no"),("Delegate","no")):
            require(self.prop(k)==v,"effective "+k)
        require(not self.consume(),"replay denied before second launch")
        passed("Q1_consumed_admission")

    def no_channel(self):
        p=subprocess.Popen(self.client(flags=("-v","-N","-T")),env=ENV,
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.procs.append(p)
        seen=bytearray(); deadline=time.monotonic()+5
        with selectors.DefaultSelector() as sel:
            sel.register(p.stderr,selectors.EVENT_READ)
            while time.monotonic()<deadline and p.poll() is None:
                if not sel.select(.1):continue
                b=os.read(p.stderr.fileno(),4096)
                if not b:break
                seen.extend(b);require(len(seen)<=32768,"auth evidence bound")
                if re.search(rb'Authenticated to 127\.0\.0\.1 .* using "publickey"\.',seen):break
        require(p.poll() is None and re.search(rb'Authenticated to 127\.0\.0\.1 .* using "publickey"\.',seen),
                "no-channel authentication")
        return p

    def transport_owners(self,minimum):
        # ss output limited to the two lab connections by exact local port.
        lines=run(["ss","-H","-tnp","state","established"],root=True).stdout.decode().splitlines()
        rows=[l for l in lines if len(l.split())>=4 and l.split()[2]=="127.0.0.1:"+str(self.port)]
        require(len(rows)>=minimum,"missing established transports")
        observed=[]
        for row in rows:
            pids=set(map(int,re.findall(r"pid=(\d+),",row)))
            require(bool(pids),"missing socket ownership")
            for pid in pids:
                path=Path("/proc")/str(pid)
                cg=run(["cat",path/"cgroup"],root=True).stdout.decode().strip()
                require(cg=="0::/system.slice/"+self.unit,"transport escaped cgroup")
                observed.append(pid)
        self.check_limits()
        print("TRANSPORT_WITNESS",json.dumps({"connections":len(rows),"owners":len(set(observed)),"all_inside":True}),flush=True)

    def wait_until(self,mono):
        while time.monotonic_ns()<mono:
            require(self.prop("ActiveState")=="active","window closed early")
            time.sleep(.1)

    def qualify(self,control):
        listing={"ok":True,"result":{"documents":[{"path":"sample.md","size":16}]}}
        raw=b'{"tool":"list_documents","arguments":{}}\n'
        # Both isolated roles positively authenticate before testing cross-login.
        control.request("list_documents",{},listing)
        self.request("list_documents",{},listing)
        for src,target in ((self,control),(control,self)):
            args=target.client(key=src.key)
            args[-1]=src.user+"@127.0.0.1"
            r=run(args,data=raw,check=False)
            require(r.returncode==255 and not r.stdout and b"Permission denied" in r.stderr,
                    "cross-role login not denied")
        self.request("list_documents",{},listing,command=("id",))
        self.request("list_documents",{},listing,flags=("-o","SetEnv=PYTHONPATH=/nonexistent"))
        self.request("replace_document",{"path":"sample.md","content":"changed"},
                     {"ok":False,"error":"DENIED"})
        passed("Q1_cross_login_lab")
        # Kill the true initiating process without invoking stop.
        self.initiator.kill();require(self.initiator.wait(timeout=4)==-9,"initiator death")
        require(self.prop("ActiveState")=="active","service did not outlive initiator")
        self.request("list_documents",{},listing)
        passed("Q2_initiator_loss")
        # Two authenticated sessions, one actual stalled G1 and one no-channel.
        p=self.stalled()
        idle=self.no_channel()
        self.transport_owners(2)
        r=run(self.client(),data=raw,check=False)
        require(r.returncode==75 and not r.stdout and not r.stderr,"concurrent payload admission")
        passed("Q2_aggregate_and_concurrency")
        require(p.wait(timeout=21)==124 and p.stdout.read(1)==b"","bounded active request")
        passed("Q2_active_deadline")
        # Late request refused by the gate while the unit is still active.
        self.wait_until(self.cutoff-3_000_000_000)
        r=run(self.client(),data=raw,check=False)
        require(r.returncode==76 and not r.stdout and not r.stderr and
                self.prop("ActiveState")=="active","late request not rejected")
        passed("Q2_late_request")
        # New authenticated no-channel connection close to runtime cutoff.
        late=self.no_channel()
        other=Window.no_channel(control)
        self.transport_owners(1)
        require(late.poll() is None and other.poll() is None,"independent sessions not live")
        print("LATE_TRANSPORTS_LIVE",flush=True)
        # No explicit stop, auth deletion, or observer signal. Wait on
        # systemd's own cutoff and verify both connection and process state.
        until=self.hard_mono-2_000_000_000
        while time.monotonic_ns()<until:
            if self.prop("MainPID")=="0" and self.prop("ActiveState") in ("inactive","failed"):
                break
            time.sleep(.15)
        else:raise RuntimeError("natural stop not observed before expiry")
        require(self.prop("Result")=="timeout","not a natural runtime timeout")
        require(late.wait(timeout=3)!=0 and idle.wait(timeout=3)!=0,"authenticated connection persists")
        require(other.poll() is None,"independent control connection interrupted")
        require(not self.cg.exists() or "populated 0" in (self.cg/"cgroup.events").read_text().splitlines(),
                "cgroup not empty")
        require(run(["pgrep","-u",str(self.uid)],root=True,check=False).returncode==1,"reader processes remain")
        lines=run(["ss","-H","-ltnp"],root=True).stdout.decode().splitlines()
        require(not any("127.0.0.1:"+str(self.port) in l.split() for l in lines),"listener remains")
        require(time.monotonic_ns()<self.hard_mono and time.time_ns()<self.expiry_wall,
                "natural close missed hard expiry")
        r=run(self.client(),data=raw,check=False)
        require(r.returncode==255 and not r.stdout,"post-expiry access")
        print("NATURAL_CLOSED",json.dumps({"result":"timeout","before_hard_expiry":True,"no_listener":True,"empty_cgroup":True,"control_alive":True}),flush=True)
        self.natural_closed=True
        passed("Q2_natural_closed")
        require(not self.consume(),"consumed admission reopened")
        require(self.fixture()==self.before,"fixture drift")
        control.request("list_documents",{},listing)
        passed("Q1_control_survives")
        passed("Q2_replay_and_unchanged")

def main():
    repo=Path(sys.argv[1]).resolve(strict=True)
    require(run(["systemd-detect-virt","--vm","--quiet"],check=False).returncode==0,"VM")
    require(f02.BASE==BASE,"source base")
    before=f02.source_check(repo)
    check_gate_logic()
    print("TRANSIENT_SOURCE",PARENT,F03_SHA,F02_SHA,flush=True)
    with tempfile.TemporaryDirectory(prefix="transient-public-") as d:
        c=Path(d)/"control";c.mkdir()
        w=Path(d)/"window";w.mkdir()
        control=g.Lab(repo,f02,c)
        window=Window(repo,f02,w)
        try:
            control.setup()
            window.setup()
            window.qualify(control)
        finally:
            try:window.cleanup()
            finally:control.cleanup()
            print("TRANSIENT_CLEANUP_COMPLETE",flush=True)
    require(f02.source_check(repo)==before,"G1 source drift")
    expected=["Q1_clock_logic","Q1_effective_config","Q1_consumed_admission","Q1_window_config_limits",
              "Q1_cross_login_lab","Q2_initiator_loss","Q2_aggregate_and_concurrency",
              "Q2_active_deadline","Q2_late_request","Q2_natural_closed",
              "Q1_control_survives","Q2_replay_and_unchanged"]
    require(MARKERS==expected,"delta inventory")
    print("TRANSIENT_HOSTED_DELTA_PASS",len(MARKERS),
          "Q1/Q2 lab scope; actual VPS route, real clock fault injection, persistent admission/recovery and C07 unverified",flush=True)
main()
