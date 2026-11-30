"""G2 extension of the disposable hosted qualification; never run on VPS.

The existing guarded entry point in qualify_disposable.py calls this class.
Temporary test accounts only on the disposable VM, with verified identity and cleanup.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import re
import subprocess
import tempfile

from qualify_disposable import (Lab, ENV, REPO, command, require, root,
                                readonly_mounts, verify_payload, tree_identity)
from test_mcp_wire import WireClient
import qualification_diagnostics as diag

WRITER=45000
GROUP=45001
READER=45002
GEN="a"*32
OLD=b"initial synthetic write\n"
HIDDEN=b"protected synthetic\n"

# This code runs inside the actual transient service, not in the controller.
PROBE=r"""
import errno,fcntl,json,os,socket,sys
from pathlib import Path
docs,journal,config,lock,hidden,src,deps,mode,dev,ino,writer,reader,group=sys.argv[1:]
def denied(path,flags):
    try: fd=os.open(path,flags)
    except OSError as e: return e.errno in (errno.EACCES,errno.EPERM,errno.EROFS,errno.ENOENT)
    else: os.close(fd);return False
def no_socket(family):
    try: s=socket.socket(family,socket.SOCK_STREAM)
    except OSError as e: return e.errno in (errno.EPERM,errno.EACCES,errno.EAFNOSUPPORT)
    else: s.close();return False
def ro(path): return bool(os.statvfs(path).f_flag & os.ST_RDONLY)
st=os.stat(lock)
status=dict(l.split(":",1) for l in Path("/proc/self/status").read_text().splitlines() if ":" in l)
checks={
 "uid":os.geteuid()==int(writer if mode=="writer" else reader),
 "gid":os.getegid()==int(group),
 "capabilities":all(int(status[k].strip(),16)==0 for k in ("CapEff","CapBnd","CapPrm")),
 "no_new_privs":status["NoNewPrivs"].strip()=="1",
 "lock_inode":(st.st_dev,st.st_ino)==(int(dev),int(ino)),
 "config_code_lock_ro":all(ro(p) for p in (config,lock,src,deps)),
 "outside_denied":denied(hidden,os.O_RDONLY),
 "config_write_denied":denied(config,os.O_WRONLY),
 "lock_write_denied":denied(lock,os.O_WRONLY),
 "outside_write_denied":denied(Path(config).parent/"outside.md",os.O_WRONLY),
 "ipv4_denied":no_socket(socket.AF_INET),
 "ipv6_denied":no_socket(socket.AF_INET6),
 "read_allowed":bool(Path(docs,"sample.md").read_bytes()),
 "mount_policy":all(ro(p)==(mode=="reader") for p in (docs,journal)),
}
if mode=="reader":
    checks["backup_write_denied"]=denied(Path(docs,"sample.md"),os.O_WRONLY)
    checks["backup_journal_write_denied"]=denied(Path(journal,"generation.json"),os.O_WRONLY)
    fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        checks["backup_lock_acquired"]=True
        data=Path(docs,"sample.md").read_bytes()
        receipts={p.name:json.loads(p.read_bytes()) for p in Path(journal,"receipts").iterdir()}
        generation=json.loads(Path(journal,"generation.json").read_bytes())
        print(json.dumps({"document":data.decode(),"receipts":receipts,
                          "generation":generation,"pending":Path(journal,"pending.json").exists()}))
    finally:
        os.close(fd)
else:
    checks["writer_dac"]=os.access(docs,os.W_OK) and os.access(journal,os.W_OK)
print(json.dumps(checks,sort_keys=True))
raise SystemExit(0 if all(checks.values()) else 1)
"""

# Inject process death only in the test driver. No hooks in runtime code.
CRASH=r"""
import json,os,sys
from keelaryn_access.interface import load_scope,execute
config,cut,raw=sys.argv[1:]
request=json.loads(raw)
if cut=="unlink":
    original=os.unlink
    def die(name,*args,**kwargs):
        out=original(name,*args,**kwargs)
        if name=="pending.json":os._exit(77)
        return out
    os.unlink=die
else:
    original=os.replace
    def die(src,dst,*args,**kwargs):
        out=original(src,dst,*args,**kwargs)
        if dst==cut:os._exit(77)
        return out
    os.replace=die
execute(load_scope(config),"replace_document",request)
raise SystemExit(78)
"""


def writable_mounts(raw, paths):
    for path in paths:
        rows=[l.split() for l in raw.splitlines() if len(l.split())>6
              and l.split()[4]==str(path)]
        require(len(rows)==1 and "rw" in rows[0][5].split(",")
                and "-" in rows[0], "actual writable bind")


def document_metadata(raw,writer=WRITER,group=GROUP):
    fields=raw.decode("ascii").split()
    require(len(fields)==6 and all(re.fullmatch(r"[0-9]+",x) for x in fields),
            "document stat format")
    uid,gid,mode,links,inode,size=map(int,fields)
    require((uid,gid,mode,links)==(writer,group,640,1) and inode>0 and size>=0,
            "published metadata")
    return inode,size


def account_identity(raw,kind,name,identity,group=None):
    fields=raw.decode("utf-8").strip().split(":")
    require(len(fields)==(7 if kind=="passwd" else 4)
            and fields[0]==name and fields[2]==str(identity), "synthetic account identity")
    if kind=="passwd":
        require(fields[3]==str(group) and fields[5]=="/nonexistent"
                and fields[6]=="/usr/sbin/nologin","synthetic account attributes")
    else:
        require(fields[3]=="","unexpected explicit group membership")


class WriteLab(Lab):
    lab_id="G2"
    diagnostic_context="G2"
    # /run is normally tmpfs; write qualification requires a disk-backed FS.
    stage_parent=Path("/var/lib")
    writer_uid,reader_uid,group_gid=WRITER,READER,GROUP
    data_name="wdata"

    def __init__(self,site,expected,source):
        super().__init__(site,expected,source)
        suffix=self.stage.name.rsplit("-",1)[1]
        self.writer_name="agw"+suffix
        self.reader_name="agr"+suffix
        self.group_name="agg"+suffix
        self.created_accounts=[]

    def provision_accounts(self):
        identities=(("group",self.group_name,self.group_gid),
                    ("passwd",self.writer_name,self.writer_uid),
                    ("passwd",self.reader_name,self.reader_uid))
        for kind,name,identity in identities:
            for key in (name,str(identity)):
                require(command(["getent",kind,key],check=False).returncode==2,
                        "synthetic account already in use or not verifiable")
        # Only newly created, uniquely named accounts are registered for cleanup.
        for kind,name,identity in identities:
            if kind=="group":
                root("groupadd","--gid",identity,name)
            else:
                root("useradd","--uid",identity,"--gid",self.group_gid,"--no-create-home",
                     "--home-dir","/nonexistent","--shell","/usr/sbin/nologin",
                     "--no-log-init",name)
            self.created_accounts.append((kind,name,identity))
            for key in (name,str(identity)):
                account_identity(command(["getent",kind,key]).stdout,kind,name,identity,self.group_gid)

    def setup(self):
        require(os.environ.get("GITHUB_ACTIONS")=="true"
                and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
                and os.geteuid()!=0,"disposable hosted VM only")
        super().setup()
        self.provision_accounts()
        fs=command(["findmnt","-n","-o","FSTYPE","-T",str(self.stage)]).stdout.decode().strip()
        require(fs in ("ext4","xfs"),"disk-backed local qualification filesystem required")
        print(json.dumps({"lab":self.lab_id,"g2_filesystem":fs}))
        self.wdata=self.stage/self.data_name
        self.coord=self.stage/"coord"
        self.docs=self.wdata/"docs"
        self.journal=self.wdata/"journal"
        self.receipts=self.journal/"receipts"
        self.config=self.wdata/"config.json"
        self.lock=self.coord/"access.lock"
        root("install","-d","-o","0","-g","0","-m","0755","--",self.wdata,self.coord)
        root("install","-d","-o",self.writer_uid,"-g",self.group_gid,"-m","0750","--",
             self.docs,self.journal,self.receipts)
        self.install(self.lock,b"",0,0,"0444")
        lock=self.lock.stat()
        self.lock_identity=(lock.st_dev,lock.st_ino)
        self.install(self.docs/"sample.md",OLD,self.writer_uid,self.group_gid,"0640")
        self.outside=self.wdata/"outside.md"
        self.install(self.outside,b"outside synthetic\n",0,0,"0666")
        self.install(self.journal/"generation.json",json.dumps({
            "schema":"keelaryn-access.generation.v1","generation":GEN
        }).encode(),self.writer_uid,self.group_gid,"0640")
        settings={
            "schema":"keelaryn-access.synthetic-recovery.v1","root":str(self.docs),
            "expected_generation":GEN,"maintenance":False,
            "allow":["sample.md"],"uid":self.writer_uid,"gid":self.group_gid,"dir_mode":"0750",
            "file_mode":"0640","owner":"synthetic","journal":str(self.journal),
            "lock":str(self.lock),"lock_dev":lock.st_dev,"lock_ino":lock.st_ino
        }
        self.install(self.config,json.dumps(settings).encode(),0,0,"0644")
        self.maintenance_config=self.wdata/"maintenance.json"
        self.install(self.maintenance_config,json.dumps({**settings,"maintenance":True}).encode(),0,0,"0644")
        self.maintenance_bytes=self.maintenance_config.read_bytes()
        self.fixed={p:tree_identity(p) for p in (self.stage/"src",self.stage/"deps",
                                                self.fixture,self.private,self.coord)}
        self.config_bytes=self.config.read_bytes()
        self.outside_bytes=self.outside.read_bytes()
        self.reader=False

    def install(self,path,raw,uid,gid,mode):
        with tempfile.TemporaryDirectory(prefix="g2-input-") as tmp:
            src=Path(tmp)/"fixture"
            src.write_bytes(raw)
            root("install","-o",uid,"-g",gid,"-m",mode,"--",src,path)
            require(root("cat",path).stdout==raw,"fixture bytes")

    def launch(self,*args,lifetime=45):
        unit,argv=super().launch(*args,lifetime=lifetime)
        argv.remove("--property=DynamicUser=yes")
        index=argv.index("/usr/bin/env")
        user=self.reader_name if self.reader else self.writer_name
        props=["--property=User="+user,"--property=Group="+self.group_name]
        bind=next(i for i,a in enumerate(argv) if a.startswith("--property=BindReadOnlyPaths="))
        argv[bind]+=" "+str(self.coord)+" "+str(self.config)
        dirs=str(self.docs)+" "+str(self.journal)
        if self.reader:
            argv[bind]+=" "+dirs
        else:
            props+=["--property=BindPaths="+dirs,"--property=ReadWritePaths="+dirs]
        argv[index:index]=props
        return unit,argv

    def expected_properties(self):
        return tuple((k,v) for k,v in super().expected_properties() if k!="DynamicUser")+(
            ("DynamicUser","no"),("User",self.reader_name if self.reader else self.writer_name),
            ("Group",self.group_name))

    def observe_payload(self,pid,uid,status):
        with self.observation("IDENTITY_POLICY"):
            require(uid==(self.reader_uid if self.reader else self.writer_uid),"actual writer/reader UID")
            fields=dict(l.split(":",1) for l in status.splitlines() if ":" in l)
            require(fields["Gid"].split()==[str(self.group_gid)]*4,"actual group identity")
            require(set(fields["Groups"].split())<={str(self.group_gid)},"unexpected supplementary group")
        ro=(self.fixture,self.stage/"src",self.stage/"deps",self.coord,self.config)
        mounts=self.check_mounts(pid,ro+((self.docs,self.journal) if self.reader else ()))
        if not self.reader:
            with self.observation("RW_MOUNT_POLICY"):
                writable_mounts(mounts,(self.docs,self.journal))
        with self.observation("LOCK_INODE_READ"):
            output=root("stat","-Lc","%d %i","/proc/"+pid+"/root"+str(self.lock)).stdout
        with self.observation("LOCK_INODE_POLICY"):
            require(tuple(map(int,output.split()))==self.lock_identity,"actual shared lock inode")

    def document(self):
        path=self.docs/"sample.md"
        before=root("stat","-c","%u %g %a %h %i %s",path).stdout
        inode,size=document_metadata(before,self.writer_uid,self.group_gid)
        require(size<=2*1024*1024,"unexpected document size")
        raw=root("dd","if="+str(path),"iflag=nofollow,nonblock","bs=65536",
                 "count=33","status=none").stdout
        require(len(raw)==size and root("stat","-c","%u %g %a %h %i %s",path).stdout==before,
                "document identity or size changed")
        return raw,inode

    def request(self,i,content):
        return {"generation":GEN,"request_id":format(i,"032x"),"owner":"synthetic",
                "path":"sample.md","expected_sha256":hashlib.sha256(self.document()[0]).hexdigest(),
                "content":content}

    def receipt(self,value,request,result):
        require(value["ok"] is True,"write unexpectedly denied")
        receipt=value["result"]["receipt"]
        base={"schema":"keelaryn-access.transaction.v1","generation":GEN,
              "request_id":request["request_id"],"owner":"synthetic","path":"sample.md",
              "action":"replace","old_sha256":request["expected_sha256"],
              "new_sha256":hashlib.sha256(request["content"].encode()).hexdigest()}
        fingerprint=hashlib.sha256(json.dumps(base,sort_keys=True,separators=(",",":"),
                                              ensure_ascii=True).encode("ascii")).hexdigest()
        require(receipt=={**base,"fingerprint":fingerprint,"result":result},
                "receipt exact independent identity")
        expected=request["expected_sha256"] if result=="cancelled" else receipt["new_sha256"]
        require(value["result"]["current_sha256"]==expected,"current hash")
        prior=self.expected_receipts.setdefault(request["request_id"]+".json",receipt)
        require(prior==receipt,"receipt changed")
        return receipt

    def probe(self,reader=False):
        with diag.guard(self.diagnostic_context,"PROBE"):
            self.reader=reader
            try:
                _,argv=self.launch("-c",PROBE,str(self.docs),str(self.journal),str(self.config),
                                   str(self.lock),str(self.private/"hidden.md"),str(self.stage/"src"),
                                   str(self.stage/"deps"),"reader" if reader else "writer",
                                   *map(str,self.lock_identity),str(self.writer_uid),str(self.reader_uid),str(self.group_gid))
                rows=[json.loads(l) for l in command(argv,timeout=25).stdout.splitlines()]
                required={"uid","gid","capabilities","no_new_privs","lock_inode","config_code_lock_ro",
                          "outside_denied","config_write_denied","lock_write_denied","outside_write_denied","ipv4_denied",
                          "ipv6_denied","read_allowed","mount_policy"}
                required |= {"backup_write_denied","backup_journal_write_denied","backup_lock_acquired"} if reader else {"writer_dac"}
                require(len(rows)==(2 if reader else 1) and set(rows[-1])==required
                        and all(v is True for v in rows[-1].values()),"G2 independent OS probe")
                print(json.dumps({"lab":self.lab_id,"g2_reader_probe" if reader else "g2_writer_probe":rows[-1]}))
                return rows[0] if reader else None
            finally:
                self.reader=False

    def crash(self,cut,request):
        with diag.guard(self.diagnostic_context,"CRASH"):
            _,argv=self.launch("-c",CRASH,str(self.config),cut,json.dumps(request))
            result=command(argv,check=False,timeout=25)
            require(result.returncode==77 and result.stdout==b"","crash point not reached")

    def status(self,request):
        out=self.cli("transaction_status",{"request_id":request["request_id"]})
        require(out["ok"] is True,"status failed")
        return out["result"]

    def recover(self,request,action):
        pending=self.status(request)["pending"]
        require(pending is not None and pending["request_id"]==request["request_id"],
                "expected pending absent")
        original=self.config
        self.config=self.maintenance_config
        try:
            return self.cli("recover_transaction",{"generation":GEN,
                            "request_id":request["request_id"],"fingerprint":pending["fingerprint"],
                            "action":action})
        finally:
            self.config=original

    def qualify(self):
        self.expected_receipts={}
        self.probe()
        first=self.request(1,"CLI synthetic\n")
        a=self.cli("replace_document",first)
        self.receipt(a,first,"committed")
        require(self.document()[0]==first["content"].encode(),"CLI document bytes")
        with diag.guard("G2","LAUNCH"):
            unit,argv=self.launch("-m","keelaryn_access.mcp_stdio","--config",str(self.config))
            client=WireClient(argv,ENV,REPO)
            client.diagnostic_context="G2"
        try:
            self.inspect_running(unit,client.proc,argv)
            client.initialize()
            tools=client.request("tools/list",{})["result"]["tools"]
            require(len(tools)==4 and {t["name"] for t in tools}=={
                "list_documents","read_document","search_documents","replace_document"},
                "MCP tool surface")
            def call(name,args):
                result=client.tool(name,args)["result"]
                require(len(result["content"])==1,"MCP result shape")
                value=json.loads(result["content"][0]["text"])
                require(result.get("isError",False) is (not value["ok"]),"MCP error flag")
                return value
            inode=self.document()[1]
            require(call("replace_document",first)==a and self.document()[1]==inode,
                    "cross-adapter idempotence")
            second=self.request(2,"MCP synthetic\n")
            b=call("replace_document",second)
            self.receipt(b,second,"committed")
            require(self.cli("replace_document",second)==b,"MCP/CLI receipt equality")
            for update,error in (({"owner":"foreign"},"DENIED"),
                                 ({"path":"../private/hidden.md"},"INVALID"),
                                 ({"expected_sha256":"0"*64},"CHANGED"),
                                 ({"generation":"b"*32},"STALE_GENERATION")):
                bad={**self.request(3,"denied"),**update}
                require(call("replace_document",bad)=={"ok":False,"error":error},
                        "independent write denial")
            require(self.document()[0]==second["content"].encode(),"denial mutated data")
            with diag.guard("G2","CLIENT_CLEANUP"):client.close(require_success=True)
        except Exception as exc:
            if diag.ACTIVE:diag.ACTIVE.capture(exc,"G2","WIRE")
            raise
        finally:
            with diag.guard("G2","CLIENT_CLEANUP"):client.close()
        # Independent competing process holds the same root-owned inode.
        with diag.guard("G2","LOCK"):
            fd=os.open(self.lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                busy=self.request(3,"blocked")
                require(self.cli("replace_document",busy)=={"ok":False,"error":"BUSY"},
                        "common lock not enforced")
                require(self.document()[0]==second["content"].encode(),"busy mutated data")
            except Exception as exc:
                if diag.ACTIVE:diag.ACTIVE.capture(exc,"G2","LOCK")
                raise
            finally:
                with diag.guard("G2","CLIENT_CLEANUP"):os.close(fd)
        # Real process death after each publication; reconcile via public CLI.
        for i,cut in enumerate(("pending.json","sample.md","receipt","unlink"),4):
            req=self.request(i,"crash stage "+str(i)+"\n")
            self.crash(req["request_id"]+".json" if cut=="receipt" else cut,req)
            if cut=="pending.json":
                require(self.document()[0]!=req["content"].encode(),"premature write")
                out=self.cli("replace_document",req)
            elif cut=="unlink":
                out=self.cli("replace_document",req)
            else:
                inode=self.document()[1]
                out=self.recover(req,"finish")
                require(self.document()[1]==inode,"recovery rewrote document")
            self.receipt(out,req,"committed")
            require(self.status(req)["pending"] is None,"pending not cleared")
        cancelled=self.request(8,"must not publish")
        before=self.document()
        self.crash("pending.json",cancelled)
        lost=self.cli("transaction_status",{})
        require(lost["ok"] is True and lost["result"]["pending"]["request_id"]==cancelled["request_id"],
                "lost-request status discovery")
        self.receipt(self.recover(cancelled,"cancel"),cancelled,"cancelled")
        require(self.document()==before,"cancel modified document")
        same=self.request(9,before[0].decode())
        self.receipt(self.cli("replace_document",same),same,"unchanged")
        require(self.document()==before,"no-change modified inode")
        backup=self.probe(reader=True)
        require(backup["document"]==before[0].decode() and
                backup["generation"]=={"schema":"keelaryn-access.generation.v1","generation":GEN}
                and backup["pending"] is False
                and set(self.expected_receipts)=={format(i,"032x")+".json" for i in (1,2,4,5,6,7,8,9)}
                and backup["receipts"]==self.expected_receipts,
                "independent backup visibility")
        require(backup["receipts"][cancelled["request_id"]+".json"]["result"]=="cancelled",
                "backup cancellation receipt")
        require(self.config.read_bytes()==self.config_bytes and
                self.maintenance_config.read_bytes()==self.maintenance_bytes and
                self.outside.read_bytes()==self.outside_bytes,"trusted config/outside drift")
        require(all(tree_identity(p)==h for p,h in self.fixed.items()),"protected/source drift")
        verify_payload(self.stage/"src",self.source)
        verify_payload(self.stage/"deps",self.expected)
        print(json.dumps({"g2_cross_adapter":True,"g2_lock_contention":True,
                          "g2_process_death_cuts":4,"g2_cancel_nochange":True,
                          "g2_backup_visibility":True,"g2_protected_unchanged":True}))

    def cleanup(self):
        # First prove every transient unit is stopped and remove the fixture.
        # Do not remove an identity while its process could still be active.
        super().cleanup()
        for kind,name,identity in reversed(self.created_accounts):
            require(re.fullmatch(r"ag[wrg][0-9a-f]{16}",name) is not None,
                    "unsafe synthetic account name")
            account_identity(command(["getent",kind,name]).stdout,kind,name,identity,self.group_gid)
            root("groupdel" if kind=="group" else "userdel",name)
            for key in (name,str(identity)):
                require(command(["getent",kind,key],check=False).returncode==2,
                        "synthetic account cleanup not proven")
        self.created_accounts.clear()
        print(json.dumps({"lab":self.lab_id,"account_cleanup":True}))
