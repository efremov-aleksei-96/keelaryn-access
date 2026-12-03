"""Public synthetic systemd job delta. No SSH, network, secrets or real data.
Only a new disposable hosted VM. This independent fixture models the admission
invariant; it is not the private Admission implementation or a deployment tool.
"""
import contextlib, fcntl, hashlib, json, os, pathlib, re, shutil, stat
import subprocess, sys, tempfile, time, uuid

ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C.UTF-8"}
ROOT=pathlib.Path("/run")
MARKS=[]
def need(ok,reason):
    if not ok: raise RuntimeError(reason)
def boot():
    return uuid.UUID(pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()).hex
def run(args,check=True,limit=10,**kw):
    r=subprocess.run([str(x) for x in args],env=ENV,capture_output=True,text=True,timeout=limit,**kw)
    need(len(r.stdout)+len(r.stderr)<262144,"output bound")
    if check and r.returncode:
        raise RuntimeError("command failed "+str(args[0])+" "+str(r.returncode))
    return r
def mark(n):
    need(n not in MARKS,"duplicate")
    MARKS.append(n); print("MANAGER_DELTA_PASS",n,flush=True)
def stage_check(p):
    need(p.parent==ROOT and re.fullmatch(r"manager-public\.[A-Za-z0-9_]+",p.name),"stage path")
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700,"stage owner")
    return s.st_dev,s.st_ino
@contextlib.contextmanager
def locked(p):
    stage_check(p)
    fd=os.open(p,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield fd
    finally: os.close(fd)
def write_state(p,d):
    # Fixture writer, not a replacement for the qualified Admission store.
    tmp=p/"state.new"
    with tmp.open("x") as f:
        json.dump(d,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    os.replace(tmp,p/"state.json")
    fd=os.open(p,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
def read_state(p):
    need(not (p/"state.new").exists(),"pending state")
    return json.loads((p/"state.json").read_bytes())
def digest(p):
    return hashlib.sha256((p/"fixture").read_bytes()).hexdigest()
def gate(p,token):
    # Executed only by the test unit. The sole action is an exclusive marker.
    stage_check(p)
    with locked(p):
        d=read_state(p)
        reason="ok"
        if d.get("status")!="CONSUMED" or d.get("token")!=token or d.get("boot")!=boot():
            reason="state"
        elif d.get("binding")!=digest(p):reason="binding"
        elif time.clock_gettime_ns(time.CLOCK_BOOTTIME)>=d["deadline"]:reason="expired"
        with (p/"verdict").open("x") as f:f.write(reason)
        if reason!="ok":return 76
        with (p/"witness").open("x") as f:f.write(token)
        return 0
class Lab:
    def __init__(self,p):
        self.p=p; self.identity=stage_check(p);self.units=set();self.n=0
        self.prefix="manager-public-"+p.name.split(".")[-1].lower()
        self.script=p/"lab.py"
        shutil.copyfile(__file__,self.script);self.script.chmod(0o600)
        (p/"fixture").write_bytes(b"public synthetic fixture\n")
        self.state={"status":"CLOSED","token":uuid.uuid4().hex}
        write_state(p,self.state)
    def unit(self):
        self.n+=1
        u=self.prefix+"-"+str(self.n)+".service"
        need(self.props(u).get("LoadState")=="not-found","unit already present")
        self.units.add(u);return u
    def props(self,u):
        r=run(["systemctl","show",u,"-p","LoadState","-p","ActiveState","-p","MainPID",
               "-p","ControlGroup","-p","Result","-p","ExecMainStatus"],check=False)
        d=dict(l.split("=",1) for l in r.stdout.splitlines() if "=" in l)
        need(d.get("LoadState") in ("loaded","not-found"),"unit metadata unavailable")
        return d
    def jobs(self,u):
        need(u in self.units,"unknown unit")
        rows=run(["systemctl","list-jobs","--no-legend","--no-pager","--plain"]).stdout.splitlines()
        return [l.split()[:4] for l in rows if len(l.split())>=4 and l.split()[1]==u]
    def until(self,fn,seconds=12):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if fn():return
            time.sleep(.05)
        raise RuntimeError("observation timeout")
    def stopped(self,u):
        d=self.props(u);cg=d.get("ControlGroup","")
        if self.jobs(u):return False
        expected="/system.slice/"+u
        need(not cg or cg==expected,"unexpected cgroup path")
        f=pathlib.Path("/sys/fs/cgroup"+expected+"/cgroup.events")
        if f.exists() and "populated 0" not in f.read_text().splitlines():return False
        if d.get("LoadState")=="not-found":return True
        return d.get("ActiveState") in ("inactive","failed") and d.get("MainPID")=="0"
    def fence(self):
        return all(self.stopped(u) for u in self.units)
    def recover(self):
        with locked(self.p):
            if not self.fence():return False
            self.state={"status":"CLOSED","token":uuid.uuid4().hex}
            write_state(self.p,self.state)
            return True
    def prepare(self,seconds=20):
        with locked(self.p):
            need(self.fence() and read_state(self.p)["status"]=="CLOSED","previous job not fenced")
            for name in ("witness","verdict"):
                (self.p/name).unlink(missing_ok=True)
            (self.p/"fixture").write_bytes(b"public synthetic fixture\n")
            self.state={"status":"ARMED","token":uuid.uuid4().hex,"boot":boot(),
                        "binding":digest(self.p),"deadline":time.clock_gettime_ns(time.CLOCK_BOOTTIME)+seconds*10**9}
            write_state(self.p,self.state)
            return self.state["token"]
    def command(self,u,argv,after=None,remain=False):
        args=["/usr/bin/systemd-run","--no-block","--no-ask-password","--quiet","--unit="+u,
              "--service-type=oneshot","--property=TimeoutStartSec=15s","--property=TimeoutStopSec=3s",
              "--property=KillMode=control-group","--property=Restart=no","--property=MemoryMax=96M",
              "--property=TasksMax=8","--property=NoNewPrivileges=yes","--property=LimitCORE=0"]
        if remain:args+=["--property=RemainAfterExit=yes"]
        if after:args+=["--property=After="+after]
        return args+argv
    def barrier(self):
        u=self.unit()
        run(self.command(u,["/usr/bin/sleep","8"]))
        self.until(lambda:self.props(u).get("ActiveState")=="activating",3)
        return u
    def submit(self,u,token,after=None):
        # Real enqueue acknowledgement while holding the shared fixture lock.
        with locked(self.p):
            d=read_state(self.p)
            need(d["status"]=="ARMED" and d["token"]==token,"admission mismatch")
            d["status"]="CONSUMED";write_state(self.p,d)
            need(time.clock_gettime_ns(time.CLOCK_BOOTTIME)<d["deadline"],"expired before dispatch")
            run(self.command(u,["/usr/bin/python3","-I","-B",self.script,"--gate",self.p,token],after,True))
            need(read_state(self.p)==d and not (self.p/"witness").exists(),"action before lock released")
            rows=self.jobs(u)
            need(len(rows)==1 and rows[0][2]=="start","real start job not observed")
            print("START_JOB",json.dumps({"id":int(rows[0][0]),"state":rows[0][3],"after":after is not None}),flush=True)
            if after:need(rows[0][3]=="waiting","dependency did not delay activation")
            need(time.clock_gettime_ns(time.CLOCK_BOOTTIME)<d["deadline"],"dispatch ack outside admission deadline")
            print("DISPATCH_BEFORE_DEADLINE",flush=True)
            return rows[0][0]
    def verdict(self,u,reason):
        self.until(lambda:(self.p/"verdict").exists())
        if reason=="ok":
            self.until(lambda:self.props(u).get("ActiveState")=="active")
            need((self.p/"verdict").read_text()==reason and (self.p/"witness").read_text()==read_state(self.p)["token"],"positive witness")
        else:
            self.until(lambda:self.stopped(u))
            d=self.props(u)
            need(d.get("ActiveState")=="failed" and d.get("ExecMainStatus")=="76" and
                 (self.p/"verdict").read_text()==reason and not (self.p/"witness").exists(),"negative witness")
        print("GATE_VERDICT",reason,flush=True)
    def stop(self,u):
        need(u in self.units,"unknown unit")
        if self.props(u).get("LoadState")!="not-found":
            run(["systemctl","stop",u])
        self.until(lambda:self.stopped(u))
        if self.props(u).get("ActiveState")=="failed":
            run(["systemctl","reset-failed",u])
        need(self.stopped(u),"stop not verified")
    def cases(self):
        token=self.prepare();u=self.unit();self.submit(u,token);self.verdict(u,"ok")
        need(not self.recover(),"active job recovery allowed")
        self.stop(u);need(self.recover(),"closed recovery failed");mark("V02_submit_lock_and_positive")
        token=self.prepare(5);b=self.barrier();u=self.unit();self.submit(u,token,b)
        need(not self.recover(),"queued recovery allowed")
        self.verdict(u,"expired");self.stop(u);self.stop(b)
        need(self.recover(),"expiry recovery");mark("V03_real_delayed_expiry")
        token=self.prepare();b=self.barrier();u=self.unit();self.submit(u,token,b)
        with locked(self.p):(self.p/"fixture").write_bytes(b"changed synthetic fixture\n")
        self.verdict(u,"binding");self.stop(u);self.stop(b)
        need(self.recover(),"drift recovery");mark("V03_real_delayed_binding")
        token=self.prepare();b=self.barrier();u=self.unit();jid=self.submit(u,token,b)
        need(not self.recover(),"pending recovery permitted")
        # Cancel only the one witnessed job, not the manager's other jobs.
        with locked(self.p):
            rows=self.jobs(u)
            need(len(rows)==1 and rows[0][0]==jid and rows[0][2:]==["start","waiting"],"cancel target drift")
            run(["systemctl","cancel",jid])
        self.until(lambda:not self.jobs(u))
        # Let dependency finish: cancellation cannot be credited merely because
        # the dependency was stopped first.
        self.until(lambda:self.stopped(b))
        need(self.stopped(u) and not (self.p/"verdict").exists() and not (self.p/"witness").exists(),"cancelled action ran")
        self.stop(u);self.stop(b);need(self.recover(),"cancel fence")
        mark("V04_real_job_cancel")
        # Simulated late submission of an OLD ticket by the trusted test driver.
        # No claim of cancelling unobserved D-Bus requests.
        u=self.unit()
        run(self.command(u,["/usr/bin/python3","-I","-B",self.script,"--gate",self.p,token],remain=True))
        self.verdict(u,"state");self.stop(u);need(self.recover(),"stale fence")
        mark("V04_stale_ticket_actual_manager")
        # Verify that the distinct unprivileged UID cannot ask the system manager
        # to execute even a benign, uniquely named unit. No policy edits.
        u=self.unit()
        r=run(self.command(u,["/usr/bin/true"]),check=False,user=65534,group=65534,extra_groups=[])
        need(r.returncode!=0 and self.props(u).get("LoadState")=="not-found" and not self.jobs(u),"unprivileged start allowed")
        need(any(x in r.stderr.lower() for x in ("authentication","access denied","permission denied","not authorized")),"not a demonstrated auth denial")
        mark("V05_manager_authorization_denied")
    def cleanup(self):
        for u in sorted(self.units,reverse=True):self.stop(u)
        need(self.fence(),"cleanup fence")
        need(stage_check(self.p)==self.identity and not os.path.ismount(self.p),"cleanup identity")
        shutil.rmtree(self.p)
        need(not self.p.exists(),"stage remains")
        print("MANAGER_CLEANUP_COMPLETE",flush=True)

def main():
    need(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and
         os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         os.environ.get("GITHUB_REPOSITORY")=="efremov-aleksei-96/keelaryn-access" and
         os.environ.get("GITHUB_REF")=="refs/heads/qualification/manager-delta-9f30c84" and
         os.environ.get("GITHUB_RUN_ATTEMPT")=="1","hosted guard")
    need(run(["systemd-detect-virt","--vm","--quiet"],check=False).returncode==0 and
         pathlib.Path("/proc/1/comm").read_text().strip()=="systemd","actual hosted system manager")
    need(pathlib.Path("/sys/fs/cgroup/cgroup.controllers").is_file(),"cgroup v2 required")
    print("MANAGER_VERSION",run(["systemctl","--version"]).stdout.splitlines()[0],flush=True)
    os.umask(0o077)
    p=pathlib.Path(tempfile.mkdtemp(prefix="manager-public.",dir=ROOT));p.chmod(0o700)
    lab=Lab(p)
    try:lab.cases()
    finally:lab.cleanup()
    need(MARKS==["V02_submit_lock_and_positive","V03_real_delayed_expiry","V03_real_delayed_binding",
                 "V04_real_job_cancel","V04_stale_ticket_actual_manager","V05_manager_authorization_denied"],"inventory")
    print("MANAGER_DELTA_COMPLETE 6 public fixture only; actual Admission and SSH integration not tested",flush=True)

if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--gate":
        need(os.geteuid()==0,"gate role")
        sys.exit(gate(pathlib.Path(sys.argv[2]),sys.argv[3]))
    need(len(sys.argv)==1,"fixed controller args")
    main()
