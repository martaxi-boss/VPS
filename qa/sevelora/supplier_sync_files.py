"""Filesystem operations for a pre-staged, separately guarded selector release.

No CLI, SSH, HTTP, supplier credentials, timer changes, or permission grants.
The privileged gate, effective shared-service interlock, independently fetched
GitHub evidence and live health checks must be supplied by a reviewed adapter.
The caller must stage an authenticated, byte-identical app and only the single
approved new ops blob in the scoped incoming directory before this can run.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

HEX=re.compile(r"[0-9a-f]{40}\Z")
OPS="sync-vivelavita.mjs"


def require(x,label):
    if not x:raise ValueError(label)


def regular(path):
    require(path.is_file() and not path.is_symlink() and path.resolve()==path,"unsafe_regular_file")
    return path


def directory(path):
    require(path.is_dir() and not path.is_symlink() and path.resolve()==path,"unsafe_directory")
    return path


def syncdir(path):
    fd=os.open(str(directory(path)),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def atomic(path,data,*,like):
    """Preserve mode and owner; do not write through links or replace unknown targets."""
    parent=directory(path.parent);source=regular(like).stat()
    if os.path.lexists(path):regular(path)
    fd,tmp=tempfile.mkstemp(prefix=".selector-tx-",dir=parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data);stream.flush()
            target=os.fstat(stream.fileno())
            if (source.st_uid,source.st_gid)!=(target.st_uid,target.st_gid):
                os.fchown(stream.fileno(),source.st_uid,source.st_gid)
            os.fchmod(stream.fileno(),stat.S_IMODE(source.st_mode))
            os.fsync(stream.fileno())
        os.replace(tmp,path);syncdir(parent)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)


def link(path,rel):
    require(path.is_symlink(),"current_not_link")
    temp=path.with_name(".supplier-current-next")
    require(not os.path.lexists(temp),"existing_controls_temp")
    os.symlink(rel,temp)
    try:os.replace(temp,path);syncdir(path.parent)
    finally:
        if os.path.lexists(temp):temp.unlink()


def move(a,b):
    directory(a);directory(b.parent)
    require(not os.path.lexists(b),"directory_already_exists")
    os.rename(a,b);syncdir(a.parent);syncdir(b.parent)


def fingerprint(path):
    h=hashlib.sha256()
    with regular(path).open("rb") as stream:
        for chunk in iter(lambda:stream.read(1<<20),b""):h.update(chunk)
    return h.hexdigest()

def tree_digest(root):
    """Fingerprint a staged release tree without following external links."""
    root=directory(root);h=hashlib.sha256()
    def entry(p):
        rel=p.relative_to(root).as_posix()
        st=p.lstat()
        if stat.S_ISLNK(st.st_mode):
            target=os.readlink(p)
            require(not os.path.isabs(target) and (p.parent/target).resolve().is_relative_to(root),
                    "external_link_in_release")
            value=("symlink",target)
        elif stat.S_ISDIR(st.st_mode):
            value=("dir","")
        elif stat.S_ISREG(st.st_mode):
            value=("file",fingerprint(p))
            after=p.lstat()
            require((st.st_ino,st.st_size,st.st_mtime_ns)==(after.st_ino,after.st_size,after.st_mtime_ns),
                    "release_changed_during_hash")
        else:raise ValueError("unexpected_release_file_type")
        # Length framing avoids ambiguous path concatenation.
        row=json.dumps([rel,value,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid],ensure_ascii=True).encode()
        h.update(len(row).to_bytes(8,"big"));h.update(row)
        if value[0]=="dir":
            for child in sorted(p.iterdir(),key=lambda x:x.name):entry(child)
    entry(root);return h.hexdigest()


def identical_stage(baseline,staged,t):
    """Evidence from real staged bytes; nothing is fetched or executed."""
    for folder in (directory(baseline),directory(staged)):
        require({p.name for p in folder.iterdir()}=={"app","ops"},"unexpected_release_content")
    a,b=directory(baseline/"ops"),directory(staged/"ops")
    required={"sync-vivelavita.mjs","parse-csv.mjs","vivelavita-selection.json","check-vivelavita-health.mjs",
              "vivelavita-selection-policy.mjs","sexshop-vivelavita-sync.timer"}
    require(OPS in {"sync-vivelavita.mjs","vivelavita-selection-policy.mjs"},"unexpected_selector")
    require({p.name for p in a.iterdir()}=={p.name for p in b.iterdir()}==required,
            "unexpected_operations_inventory")
    for name in sorted(required):
        x,y=regular(a/name),regular(b/name);xs,ys=x.stat(),y.stat()
        require((xs.st_uid,xs.st_gid,stat.S_IMODE(xs.st_mode))==(ys.st_uid,ys.st_gid,stat.S_IMODE(ys.st_mode)),
                "operation_ownership_or_mode_changed")
        if name!=OPS:require(fingerprint(x)==fingerprint(y),"nonselector_operation_changed")
    require(tree_digest(baseline/"app")==tree_digest(staged/"app")==t.old.app,"application_bytes_changed")
    return True


class Files:
    """Concrete bounded release-controls adapter. No implicit live authorization."""
    def __init__(self,root,ticket,snapshot_type,*,approved,shared_guard,health,operational,verify_stage):
        self.root=directory(Path(root));self.t=ticket;self.snapshot_type=snapshot_type
        self.approved=approved;self.shared_guard=shared_guard;self.health=health
        self.operational=operational;self.validate_stage=verify_stage
        for rev in (ticket.old.active,ticket.old.rollback,ticket.new.active):
            require(isinstance(rev,str) and HEX.fullmatch(rev),"invalid_revision")
        require(re.fullmatch(r"[a-f0-9]{64}",ticket.digest),"invalid_ticket_digest")
        self.rel=directory(self.root/"releases");self.infra=directory(self.root/"infra")
        self.stage=directory(self.root/".incoming"/("selector-"+ticket.digest))
        self.current=self.root/"current";self.previous=self.infra/"previous-release.txt"
        self.live=self.root/"scripts"/OPS;self.j=self.infra/".supplier-selector-transaction.json"
        # This marker must already exist, not be writable by group/others, and
        # identity/authorization must be revalidated by the production gate.
        self.marker=regular(self.stage/"approval.json")
        require(not self.marker.stat().st_mode&0o077,"insecure_approval_mode")
        self.lock=regular(self.infra/".supplier-alignment.lock");self.held=False
    @contextlib.contextmanager
    def exclusive(self):
        require(not self.held,"recursive_lock")
        with self.lock.open("rb") as handle:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB);self.held=True
            try:yield
            finally:self.held=False
    def holds_shared_sync_gate(self):
        return self.held and self.shared_guard(self.lock) is True
    def verify_receipts(self,t):
        return t==self.t and self.approved(self.marker,t) is True
    def _active(self):
        match=re.fullmatch(r"releases/([a-f0-9]{40})/app",os.readlink(self.current))
        require(match,"invalid_active");return match[1]
    def _previous(self):
        match=re.fullmatch(rb"releases/([a-f0-9]{40})/app\n",regular(self.previous).read_bytes())
        require(match,"invalid_rollback");return match[1].decode()
    def state(self):
        a,b=self._active(),self._previous();static=self.operational(a)
        require(isinstance(static,tuple) and len(static)==5,"invalid_operational_receipt")
        return self.snapshot_type(a,b,fingerprint(self.live),*static)
    def journal(self):
        if not os.path.lexists(self.j):return None
        require(regular(self.j).stat().st_size<=512,"invalid_journal")
        v=json.loads(self.j.read_bytes())
        require(isinstance(v,dict) and set(v)=={"digest","phase","index"}
                and v["digest"]==self.t.digest and v["phase"] in ("apply","rollback","committed")
                and type(v["index"]) is int and 0<=v["index"]<=6,"foreign_journal")
        return v
    def advance(self,d,p,i):
        require(self.held and d==self.t.digest and p in ("apply","rollback","committed")
                and type(i) is int and 0<=i<=6,"unauthorized_journal_write")
        self.journal()
        atomic(self.j,json.dumps({"digest":d,"phase":p,"index":i}).encode(),like=self.marker)
    def clear_journal(self,d):
        require(self.held and self.journal()["digest"]==d,"foreign_journal")
        regular(self.j).unlink();syncdir(self.infra)
    def check_staging(self,t):
        require(self.held and self.t==t and self.state()==t.old,"wrong_baseline")
        require({p.name for p in self.rel.iterdir()}=={t.old.active,t.old.rollback},"unexpected_releases")
        require(not os.path.lexists(self.stage/"held-rollback")
                and not os.path.lexists(self.rel/t.new.active),"unclean_stage")
        baseline=directory(self.rel/t.old.active);candidate=directory(self.stage/"release")
        require(fingerprint(baseline/"ops"/OPS)==t.old.selector
                and fingerprint(candidate/"ops"/OPS)==t.new.selector,"wrong_selector_blob")
        # Must prove the staged app and all non-selector ops bytes/metadata are
        # identical against trusted baseline; do not rely on checkout labels.
        require(self.validate_stage(baseline,candidate,t) is True,"unproven_staged_release")
    def verify_health(self,t,*,restored):
        require(self.health(t,restored) is True,"health_refused")
    def apply(self,step,t):
        require(self.held and self.t==t and self.journal()["phase"]=="apply","missing_intent")
        if step=="stage_isolated_release":
            move(self.stage/"release",self.rel/t.new.active)
        elif step=="retain_old_rollback":
            move(self.rel/t.old.rollback,self.stage/"held-rollback")
        elif step=="install_selector":
            n=regular(self.rel/t.new.active/"ops"/OPS)
            require(fingerprint(n)==t.new.selector and fingerprint(self.live)==t.old.selector,"changed_blob")
            atomic(self.live,n.read_bytes(),like=self.live)
        elif step=="activate_release":
            require(self._active()==t.old.active,"changed_active")
            link(self.current,"releases/"+t.new.active+"/app")
        elif step=="record_previous":
            require(self._previous()==t.old.rollback,"changed_previous")
            atomic(self.previous,("releases/"+t.old.active+"/app\n").encode(),like=self.previous)
        elif step=="verify_readback":
            require(self.state()==t.new and {x.name for x in self.rel.iterdir()}=={t.new.active,t.old.active}
                    and (self.stage/"held-rollback").is_dir(),"readback_failed")
        else:raise ValueError("unknown_step")
    def rollback_controls(self,t):
        require(self.held and self.t==t and self.journal()["phase"]=="rollback","missing_rollback_intent")
        a,b=self._active(),self._previous();blob=fingerprint(self.live)
        require(a in (t.old.active,t.new.active) and b in (t.old.rollback,t.new.rollback)
                and blob in (t.old.selector,t.new.selector),"foreign_controls")
        # Restore the rollback directory before restoring a pointer to it.
        held=self.stage/"held-rollback"
        if os.path.lexists(held):move(held,self.rel/t.old.rollback)
        old=regular(self.rel/t.old.active/"ops"/OPS)
        require(fingerprint(old)==t.old.selector,"rollback_blob_changed")
        if a!=t.old.active:link(self.current,"releases/"+t.old.active+"/app")
        if b!=t.old.rollback:atomic(self.previous,("releases/"+t.old.rollback+"/app\n").encode(),like=self.previous)
        if blob!=t.old.selector:atomic(self.live,old.read_bytes(),like=self.live)
        if os.path.lexists(self.rel/t.new.active):move(self.rel/t.new.active,self.stage/"release")
        require({x.name for x in self.rel.iterdir()}=={t.old.active,t.old.rollback},"unexpected_restored_inventory")
