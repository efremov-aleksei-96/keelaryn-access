"""Public synthetic PAM aggregate-boundary gate, disposable hosted VM only.
No G1 request, real document, actual server config or existing key is used.
A fixed reject command is used for all channels: this tests authenticated
transport before a payload, not a replacement for the F03 qualification.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import selectors
import socket
import stat
import subprocess
import sys
import tempfile
import time

PARENT = "2b5d0e30111faf9af293a71f282b3446e67d366e"
HELPER_SHA = "dec9ef1f41af05fdc22c85e1db63b48f72252f90fdb4a49c38b163be04690d68"
ENV = {"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C.UTF-8"}

def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)

class Gate:
    def __init__(self, helper, work):
        self.run=helper.run
        self.work=work
        self.stage=None
        self.account=False
        self.slice_created=False
        self.unit_started=False
        self.privsep=None
        self.client=None

    def root(self,*args,check=True):
        return self.run(list(args),root=True,check=check)

    def prop(self,unit,key):
        return self.root("systemctl","show","--property="+key,"--value",unit,
                         check=False).stdout.decode().strip()

    def setup(self):
        need(self.run(["systemd-detect-virt","--vm","--quiet"],check=False).returncode==0,
             "independent hosted VM required")
        need(self.run(["systemctl","is-active","systemd-logind.service"],check=False).stdout.strip()==b"active",
             "logind inactive")
        need(Path("/sys/fs/cgroup/cgroup.controllers").is_file(),"cgroup v2 required")
        # Observe the actual disposable VM PAM stack without editing it.
        common=Path("/etc/pam.d/common-session").read_text().splitlines()
        ssh=Path("/etc/pam.d/sshd").read_text().splitlines()
        need(any(re.search(r"^\s*-?session\s+optional\s+pam_systemd\.so(?:\s|$)",l) for l in common)
             and any(re.search(r"^\s*@include\s+common-session\s*$",l) for l in ssh),
             "stock PAM stack not comparable")
        print("PAM_STACK optional pam_systemd; unmodified",flush=True)
        d=self.root("mktemp","-d","/run/pam-public.XXXXXXXX").stdout.decode().strip()
        need(re.fullmatch(r"/run/pam-public\.[A-Za-z0-9]{8}",d),"stage")
        self.stage=Path(d)
        s=self.stage.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0,"stage owner")
        self.identity=(s.st_dev,s.st_ino)
        suffix=self.stage.name.split(".")[-1].lower()
        self.user="pamp"+suffix
        self.unit="pam-public-"+suffix+".service"
        need(self.root("getent","passwd",self.user,check=False).returncode==2,"account exists")
        need(self.prop(self.unit,"LoadState")=="not-found","unit exists")
        self.root("chmod","0755",self.stage)
        self.root("install","-d","-o","0","-g","0","-m","0755",self.stage/"empty")
        self.root("useradd","-U","-M","-l","-d",self.stage/"empty",
                  "-s","/bin/dash","-p","*",self.user)
        self.account=True
        self.uid=int(self.run(["id","-u",self.user]).stdout)
        self.gid=int(self.run(["id","-g",self.user]).stdout)
        need(self.uid>=1000 and self.uid!=os.getuid() and self.gid>0 and
             self.run(["id","-G",self.user]).stdout.split()==[str(self.gid).encode()],
             "unique unprivileged user")
        self.slice="user-"+str(self.uid)+".slice"
        self.cgroup="/user.slice/"+self.slice
        need(self.root("pgrep","-u",str(self.uid),check=False).returncode==1,"unexpected user processes")
        # Never overwrite an existing unit or per-user customization.
        for base in ("/run/systemd/system","/etc/systemd/system","/run/systemd/system.control",
                     "/etc/systemd/system.control","/usr/lib/systemd/system"):
            need(not (Path(base)/self.slice).exists() and
                 not (Path(base)/(self.slice+".d")).exists(),"preexisting slice customization")
        self.root("systemctl","set-property","--runtime",self.slice,
                  "CPUQuota=25%","MemoryMax=256M","MemorySwapMax=0","TasksMax=32")
        self.slice_created=True
        self.root("systemctl","start",self.slice)
        cg=Path("/sys/fs/cgroup"+self.cgroup)
        values={x:(cg/x).read_text().strip() for x in ("cpu.max","memory.max","memory.swap.max","pids.max")}
        cpu=values["cpu.max"].split()
        need(len(cpu)==2 and all(x.isdecimal() for x in cpu) and
             0<int(cpu[0])*4<=int(cpu[1]) and values["memory.max"]=="268435456" and
             values["memory.swap.max"]=="0" and values["pids.max"]=="32","effective reader limits")
        print("READER_SLICE",json.dumps({"uid":self.uid,"gid":self.gid,"path":self.cgroup,
              "limits":values},sort_keys=True),flush=True)
        self.key=self.work/"reader"
        self.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",self.key])
        host=self.stage/"host"
        self.root("ssh-keygen","-q","-t","ed25519","-N","","-f",host)
        auth=self.work/"auth"
        import datetime
        expiry=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=3)
        auth.write_text('restrict,expiry-time="'+expiry.strftime("%Y%m%d%H%M%SZ")+'" '+self.key.with_suffix(".pub").read_text())
        self.auth=self.stage/"authorized_keys"
        self.root("install","-o","0","-g",str(self.gid),"-m","0640",auth,self.auth)
        auth.unlink()
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            self.port=s.getsockname()[1]
        self.known=self.work/"known_hosts"
        self.known.write_text("[127.0.0.1]:"+str(self.port)+" "+" ".join((self.stage/"host.pub").read_text().split()[:2])+"\n")
        self.known.chmod(0o600)
        cfg=self.work/"config"
        cfg.write_text(f"""Port {self.port}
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
UsePAM yes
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
ForceCommand /usr/bin/false
LogLevel ERROR
""")
        self.cfg=self.stage/"sshd_config"
        self.root("install","-o","0","-g","0","-m","0644",cfg,self.cfg)
        r=self.root("/usr/sbin/sshd","-e","-t","-f",self.cfg,check=False)
        if r.returncode:
            msg=r.stderr.decode("utf-8",errors="replace").strip()
            print("CONFIG_DIAGNOSTIC",json.dumps(msg[:800]),flush=True)
            need(msg=="Missing privilege separation directory: /run/sshd","config rejected")
            q=Path("/run/sshd")
            need(not q.exists() and not q.is_symlink() and
                 self.run(["systemctl","is-active","ssh.service"],check=False).stdout.strip()==b"inactive",
                 "privsep directory cannot be prepared")
            self.root("mkdir","-m","0755","--",q)
            st=q.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==0 and
                 stat.S_IMODE(st.st_mode)==0o755,"privsep directory metadata")
            self.privsep=(st.st_dev,st.st_ino)
            self.root("/usr/sbin/sshd","-t","-f",self.cfg)
        r=self.root("/usr/sbin/sshd","-T","-f",self.cfg,"-C",
                    "user="+self.user+",host=localhost,addr=127.0.0.1")
        eff=dict(l.split(" ",1) for l in r.stdout.decode().splitlines() if " " in l)
        expected={"usepam":"yes","authenticationmethods":"publickey","allowusers":self.user,
                  "forcecommand":"/usr/bin/false","disableforwarding":"yes","permittty":"no",
                  "passwordauthentication":"no","kbdinteractiveauthentication":"no",
                  "permituserenvironment":"no","permituserrc":"no","maxsessions":"1",
                  "authorizedkeysfile":str(self.auth),"authorizedkeyscommand":"none","trustedusercakeys":"none"}
        need(all(eff.get(k)==v for k,v in expected.items()) and "acceptenv" not in eff,
             "effective lab config")
        # Outer safety cap for the disposable lab; NOT counted as per-UID coverage.
        self.root("systemd-run","--quiet","--unit="+self.unit,"--service-type=exec",
                  "--property=RuntimeMaxSec=75s","--property=TimeoutStopSec=5s",
                  "--property=KillMode=control-group","--property=Restart=no",
                  "--property=MemoryMax=256M","--property=MemorySwapMax=0",
                  "--property=CPUQuota=25%","--property=TasksMax=32","--property=LimitCORE=0",
                  "/usr/sbin/sshd","-D","-e","-f",self.cfg)
        self.unit_started=True
        until=time.monotonic()+5
        while time.monotonic()<until:
            pid=self.prop(self.unit,"MainPID")
            if pid.isdecimal() and int(pid)>1:
                own=[l for l in self.root("ss","-H","-ltnp").stdout.decode().splitlines()
                     if "pid="+pid+"," in l]
                if own:
                    need(len(own)==1 and "127.0.0.1:"+str(self.port) in own[0].split(),"listener scope")
                    self.pid=int(pid)
                    break
            time.sleep(.1)
        else: raise RuntimeError("listener not ready")
        print("P01_EFFECTIVE_PAM_CONFIG_PASS",flush=True)

    def observe(self):
        argv=["/usr/bin/ssh","-v","-N","-T","-F","/dev/null","-o","BatchMode=yes",
              "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(self.known),
              "-o","GlobalKnownHostsFile=/dev/null","-o","IdentitiesOnly=yes","-o","IdentityAgent=none",
              "-o","ControlMaster=no","-o","ConnectTimeout=4","-i",str(self.key),
              "-p",str(self.port),self.user+"@127.0.0.1"]
        self.client=subprocess.Popen(argv,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        # Confirm successful client authentication, not merely an established TCP socket.
        log=bytearray()
        deadline=time.monotonic()+8
        with selectors.DefaultSelector() as sel:
            sel.register(self.client.stderr,selectors.EVENT_READ)
            while time.monotonic()<deadline and self.client.poll() is None:
                if not sel.select(.2):continue
                chunk=os.read(self.client.stderr.fileno(),4096)
                if not chunk:break
                log.extend(chunk)
                need(len(log)<=32768,"bounded auth evidence")
                if re.search(rb'Authenticated to 127\.0\.0\.1 .* using "publickey"\.',log):
                    break
            else: pass
        need(self.client.poll() is None and re.search(rb'Authenticated to 127\.0\.0\.1 .* using "publickey"\.',log),
             "authenticated no-channel connection not confirmed")
        print("AUTHENTICATED_NO_CHANNEL",flush=True)
        time.sleep(.5)
        # Server-side socket ownership; exact isolated listener port only.
        # Independently compare the socket owner's actual cgroup with the bounded reader slice.
        rows=[]
        for _ in range(2):
            need(self.client.poll() is None,"connection ended before observation")
            lines=self.root("ss","-H","-tnp","state","established").stdout.decode().splitlines()
            target=[l for l in lines if len(l.split())>=4 and
                    l.split()[2]=="127.0.0.1:"+str(self.port)]
            need(len(target)==1,"unique server-side established socket")
            pids=sorted(set(map(int,re.findall(r"pid=(\d+),",target[0]))))
            need(pids and self.pid not in pids,"connection process identity")
            result=[]
            for pid in pids:
                pref="/proc/"+str(pid)
                st=self.root("cat",pref+"/status").stdout.decode()
                uid=re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",st,re.M)
                need(uid is not None,"uid witness")
                ids=list(map(int,uid.groups()))
                cg=self.root("cat",pref+"/cgroup").stdout.decode().strip()
                need(cg.startswith("0::/"),"cgroup witness")
                path=cg[3:]
                inside=path==self.cgroup or path.startswith(self.cgroup+"/")
                # Attribute only exact server-side socket owners in our single listener.
                need(inside or path=="/system.slice/"+self.unit,"unattributed connection owner")
                need(all(x in (0,self.uid) for x in ids),"unexpected connection uid")
                result.append({"pid":pid,"uids":ids,"cgroup":path,"inside_reader_slice":inside})
            rows.append(result)
            time.sleep(.25)
        need(rows[0]==rows[1] and self.client.poll() is None,"unstable evidence")
        print("P02_SOCKET_OWNER_WITNESS",json.dumps(rows,sort_keys=True),flush=True)
        outside=any(not p["inside_reader_slice"] for p in rows[0])
        if outside:
            print("P02_COUNTEREXAMPLE authenticated transport outside reader aggregate",flush=True)
            return "BLOCKED_AGGREGATE"
        print("P02_NO_COUNTEREXAMPLE_IN_THIS_PROBE",flush=True)
        return "INCONCLUSIVE"

    def cleanup(self):
        if self.client is not None:
            if self.client.poll() is None:
                self.client.terminate()
                try:self.client.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    self.client.kill();self.client.wait(timeout=3)
            self.client.stderr.close()
        if self.unit_started:
            self.root("systemctl","stop",self.unit)
            need(self.prop(self.unit,"LoadState")=="not-found" or
                 (self.prop(self.unit,"MainPID")=="0" and self.prop(self.unit,"ActiveState")=="inactive"),
                 "lab service remains")
        if self.account:
            uid=int(self.run(["id","-u",self.user]).stdout)
            if self.slice_created:
                self.root("loginctl","terminate-user",str(uid),check=False)
            until=time.monotonic()+5
            while time.monotonic()<until:
                if self.root("pgrep","-u",str(uid),check=False).returncode==1:break
                time.sleep(.1)
            else:raise RuntimeError("reader processes remain")
            if self.slice_created:
                self.root("systemctl","stop",self.slice)
                self.root("systemctl","revert",self.slice)
                need(not Path("/sys/fs/cgroup"+self.cgroup).exists() or
                     "populated 0" in (Path("/sys/fs/cgroup"+self.cgroup)/"cgroup.events").read_text().splitlines(),
                     "reader slice populated")
            self.root("userdel",self.user)
            need(self.root("getent","passwd",self.user,check=False).returncode==2 and
                 self.root("getent","group",self.user,check=False).returncode==2,"account remains")
        if self.stage is not None:
            st=self.stage.lstat()
            need(self.stage.parent==Path("/run") and (st.st_dev,st.st_ino)==self.identity and
                 stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not os.path.ismount(self.stage),
                 "stage cleanup identity")
            mounts=Path("/proc/self/mountinfo").read_text().splitlines()
            need(not any(l.split()[4]==str(self.stage) or l.split()[4].startswith(str(self.stage)+"/")
                         for l in mounts),"nested mount")
            self.root("rm","-rf","--one-file-system","--",self.stage)
            need(not self.stage.exists(),"stage remains")
        if self.privsep is not None:
            q=Path("/run/sshd");s=q.lstat()
            need((s.st_dev,s.st_ino)==self.privsep and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and
                 self.run(["systemctl","is-active","ssh.service"],check=False).stdout.strip()==b"inactive",
                 "privsep cleanup identity")
            self.root("rmdir","--",q)
            need(not q.exists(),"privsep remains")

def main():
    need(len(sys.argv)==2 and os.environ.get("GITHUB_ACTIONS")=="true" and
         os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         os.environ.get("GITHUB_REPOSITORY")=="efremov-aleksei-96/keelaryn-access" and
         os.environ.get("GITHUB_REF")=="refs/heads/qualification/pam-delta-2b5d0e3" and
         os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.geteuid()!=0 and
         sys.platform=="linux" and platform.machine()=="x86_64" and sys.version_info[:2]==(3,12),
         "hosted public PAM gate only")
    p=Path(sys.argv[1]).resolve(strict=True)
    need(hashlib.sha256(p.read_bytes()).hexdigest()==HELPER_SHA,"exact helper")
    spec=importlib.util.spec_from_file_location("f03_exact",p)
    h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
    print("PAM_GATE_SOURCE",PARENT,HELPER_SHA,flush=True)
    with tempfile.TemporaryDirectory(prefix="pam-public-client-") as d:
        g=Gate(h,Path(d))
        try:
            g.setup()
            outcome=g.observe()
        finally:
            g.cleanup()
            print("PAM_GATE_CLEANUP_COMPLETE",flush=True)
    print("PAM_GATE_OUTCOME",outcome,flush=True)
    # A counterexample is a successful diagnostic, not qualification PASS.
    raise SystemExit(3 if outcome=="BLOCKED_AGGREGATE" else 4)

if __name__=="__main__":
    main()
