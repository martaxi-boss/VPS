"""Preflight/commit/recovery engine for an independently guarded supplier release.

This module is not a deployment entry point and has no production host, shell,
credentials, privileges or default paths. The caller implements a transactional
adapter with durable control records and a shared daily-sync/deployment lease.
It must authenticate the evidence and run the actual protected approval gate.
"""
import dataclasses
import re
from typing import Protocol

HASH = re.compile(r"[a-f0-9]{64}\Z")
STEPS = ("stage_isolated_release", "retain_old_rollback", "install_selector",
         "activate_release", "record_previous", "verify_readback")


class Blocked(RuntimeError):
    pass


@dataclasses.dataclass(frozen=True)
class Snapshot:
    # Each control identity must include its file type, target/contents and mode.
    active: str
    rollback: str
    selector: str
    app: str
    timer: str
    catalog: str
    overlay: str
    service: str

    def data(self):
        return self.app, self.timer, self.catalog, self.overlay, self.service


@dataclasses.dataclass(frozen=True)
class Ticket:
    # Digest of a separately authenticated release, not a bearer credential.
    digest: str
    old: Snapshot
    new: Snapshot


class Adapter(Protocol):
    def exclusive(self): ...
    def holds_shared_sync_gate(self): ...
    def verify_receipts(self, ticket): ...
    def state(self) -> Snapshot: ...
    def journal(self): ...
    def advance(self, digest, phase, index): ...
    def clear_journal(self, digest): ...
    def check_staging(self, ticket): ...
    def apply(self, step, ticket): ...
    def rollback_controls(self, ticket): ...
    def verify_health(self, ticket, *, restored): ...


def need(value, code):
    if not value:
        raise Blocked(code)


def check_ticket(t):
    need(isinstance(t,Ticket) and isinstance(t.digest,str) and HASH.fullmatch(t.digest), "invalid_ticket")
    need(isinstance(t.old,Snapshot) and isinstance(t.new,Snapshot), "invalid_snapshot")
    for snap in (t.old,t.new):
        need(all(isinstance(x,str) and x for x in dataclasses.astuple(snap)), "incomplete_identity")
    need(t.old.active!=t.old.rollback and t.new.active not in (t.old.active,t.old.rollback)
         and t.new.rollback==t.old.active and t.old.selector!=t.new.selector,
         "invalid_transition")
    need(t.old.data()==t.new.data(), "non_selector_change")


def require_protected(io,t):
    # The adapter's shared interlock must remain held for the complete operation;
    # seeing an idle systemd task is NOT a substitute.
    need(io.holds_shared_sync_gate(), "no_proven_shared_sync_interlock")
    need(io.verify_receipts(t) is True, "unverified_or_unapproved_release")


def preflight(io:Adapter,t:Ticket):
    check_ticket(t)
    with io.exclusive():
        require_protected(io,t)
        need(io.journal() is None, "recovery_required")
        need(io.state()==t.old,"baseline_changed")
        io.check_staging(t)
        io.verify_health(t,restored=True)
        need(io.state()==t.old, "baseline_changed_during_preflight")
    return "ready"


def restore_locked(io,t):
    # An adapter must restore only release controls/selector, never catalogue,
    # overlay, timer, application data or other projects. If data changed during
    # a crash, preserving and validating the newest data takes precedence.
    record=io.journal()
    need(isinstance(record,dict) and record.get("digest")==t.digest and record.get("phase") in
         ("apply","rollback","committed"),"unknown_recovery_record")
    # Completed publications are never reverted on a retry merely because a
    # crash happened after data-plane success but before removing the journal.
    if record["phase"]=="committed":
        n=io.state()
        need((n.active,n.rollback,n.selector)==(t.new.active,t.new.rollback,t.new.selector),
             "committed_state_changed")
        io.verify_health(t,restored=False)
        io.clear_journal(t.digest)
        return "committed"
    before=io.state()
    # Do not overwrite another operator's unrelated release after a crash.
    controls=(before.active,before.rollback,before.selector)
    legal={(t.old.active,t.old.rollback,t.old.selector),
           (t.old.active,t.old.rollback,t.new.selector),
           (t.new.active,t.old.rollback,t.new.selector),
           (t.new.active,t.new.rollback,t.new.selector)}
    if record["phase"]=="rollback":
        # Restoration can itself be interrupted. Each individual control must
        # still be one of the two identities approved in this ticket.
        need(all(c in (o,n) for c,o,n in zip(controls,
             (t.old.active,t.old.rollback,t.old.selector),(t.new.active,t.new.rollback,t.new.selector))),
             "foreign_control_identity")
    else:
        need(controls in legal,"foreign_control_identity")
    need((before.app,before.timer,before.service)==(t.old.app,t.old.timer,t.old.service),
         "foreign_operational_state")
    io.advance(t.digest,"rollback",record.get("index",0))
    io.rollback_controls(t)
    after=io.state()
    need((after.active,after.rollback,after.selector)==(t.old.active,t.old.rollback,t.old.selector),
         "rollback_controls_not_restored")
    need(after.data()==before.data(),"rollback_modified_data")
    io.verify_health(t,restored=True)
    io.clear_journal(t.digest)
    return "restored"


def recover(io:Adapter,t:Ticket):
    check_ticket(t)
    with io.exclusive():
        require_protected(io,t)
        return restore_locked(io,t)


def commit(io:Adapter,t:Ticket):
    check_ticket(t)
    with io.exclusive():
        require_protected(io,t)
        need(io.journal() is None,"recovery_required")
        need(io.state()==t.old,"baseline_changed")
        io.check_staging(t)
        io.verify_health(t,restored=True)
        need(io.state()==t.old,"baseline_changed_during_preflight")
        # Must durably record intent before modifying any control. An abrupt
        # termination leaves an explicit recovery record, not a silent success.
        io.advance(t.digest,"apply",0)
        try:
            for index,step in enumerate(STEPS,1):
                io.advance(t.digest,"apply",index)
                io.apply(step,t)
                need(io.state().data()==t.old.data(),"operational_data_changed")
            need(io.state()==t.new,"new_controls_mismatch")
            io.verify_health(t,restored=False)
            need(io.state()==t.new,"verification_race")
            io.advance(t.digest,"committed",len(STEPS))
        except Exception:
            restore_locked(io,t)
            raise
        io.clear_journal(t.digest)
    return "committed"
