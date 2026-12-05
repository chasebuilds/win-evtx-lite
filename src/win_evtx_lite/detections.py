"""Stateful detections plus the scan entry point that combines them with rule-based ones."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta

from .model import SEVERITY_ORDER, Event, Finding, is_empty
from .rules import Rule, builtin_rules, run_rules

LOCAL_IPS = {"-", "", "127.0.0.1", "::1", "0.0.0.0"}
WELL_KNOWN = {"system", "local service", "network service", "anonymous logon", "localsystem"}
ADMIN_NAME_RE = re.compile(r"(^adm[-_.]|[-_.]adm$|admin)", re.IGNORECASE)


@dataclass
class Meta:
    id: str
    title: str
    severity: str
    attack: str
    description: str
    falsepositives: list[str]


STATEFUL = {
    "WEL-001": Meta(
        "WEL-001", "Brute force: repeated failures for one account and source", "high",
        "T1110.001",
        "Many failed logons (4625) for the same account from the same source in a short window. "
        "Severity is high when a successful logon (4624) for that account and source follows.",
        ["A user or device retrying an old password after a password change",
         "A mapped drive or mail client with a stale saved password"],
    ),
    "WEL-003": Meta(
        "WEL-003", "Logon from an unusual type or new source", "medium", "T1021.001",
        "A Remote Desktop logon (type 10) or network logon (type 3) for an account from a source "
        "address not seen for that account during the baseline period.",
        ["New laptop, new VPN pool address or DHCP change",
         "Admins using a new jump host",
         "Baseline too short to have seen normal sources"],
    ),
    "WEL-005": Meta(
        "WEL-005", "Special privileges assigned to a non-admin account", "medium", "T1078",
        "Event 4672 (sensitive privileges such as SeDebugPrivilege on a new logon) for an account "
        "that is not a well-known service principal, not on the admin list and not seen with "
        "4672 during the baseline.",
        ["Newly appointed admins not yet on the admin list",
         "Service accounts granted backup or debug rights on purpose"],
    ),
}


@dataclass
class Options:
    baseline_hours: float = 24.0
    admins: set[str] = field(default_factory=set)
    brute_threshold: int = 5
    brute_window_minutes: int = 10
    success_window_minutes: int = 10


def _finding(meta: Meta, events: list[Event], explanation: str, severity: str | None = None):
    return Finding(meta.id, meta.title, severity or meta.severity, meta.attack,
                   f"{meta.description} {explanation}".strip(), list(meta.falsepositives),
                   sorted(events, key=lambda e: e.time))


def _norm(value: str) -> str:
    return value.strip().lower()


def detect_brute_force(events: list[Event], opts: Options) -> list[Finding]:
    meta = STATEFUL["WEL-001"]
    window = timedelta(minutes=opts.brute_window_minutes)
    success_window = timedelta(minutes=opts.success_window_minutes)
    groups: dict[tuple[str, str], list[Event]] = {}
    for e in events:
        if e.event_id in (4624, 4625):
            user, ip = _norm(e.get("TargetUserName")), _norm(e.get("IpAddress"))
            if user and not user.endswith("$"):
                groups.setdefault((user, ip), []).append(e)
    findings = []
    for (user, ip), evs in groups.items():
        evs.sort(key=lambda x: x.time)
        burst: list[Event] = []
        i = 0
        while i < len(evs):
            e = evs[i]
            if e.event_id == 4625:
                burst = [b for b in burst if e.time - b.time <= window] + [e]
                i += 1
                continue
            # a success: does it close a qualifying burst?
            if len(burst) >= opts.brute_threshold and e.time - burst[-1].time <= success_window:
                findings.append(_finding(
                    meta, burst + [e],
                    f"{len(burst)} failures for {user} from {ip or 'unknown source'} then a "
                    f"successful logon (type {e.get('LogonType') or '?'}).", "high"))
            elif len(burst) >= opts.brute_threshold:
                findings.append(_finding(
                    meta, burst, f"{len(burst)} failures for {user} from {ip or 'unknown'}; "
                    "no success followed in time.", "medium"))
            burst = []
            i += 1
        if len(burst) >= opts.brute_threshold:
            findings.append(_finding(
                meta, burst, f"{len(burst)} failures for {user} from {ip or 'unknown'}; "
                "no success seen.", "medium"))
    return findings


def _baseline_end(events: list[Event], hours: float):
    return events[0].time + timedelta(hours=hours) if events else None


def detect_unusual_logon(events: list[Event], opts: Options) -> list[Finding]:
    meta = STATEFUL["WEL-003"]
    end = _baseline_end(events, opts.baseline_hours)
    seen_any: set[tuple[str, str]] = set()
    seen_rdp: set[tuple[str, str]] = set()
    findings = []
    for e in events:
        if e.event_id != 4624:
            continue
        ltype = e.get("LogonType").strip()
        user, ip = _norm(e.get("TargetUserName")), _norm(e.get("IpAddress"))
        if ltype not in ("3", "10") or not user or user.endswith("$") or user in WELL_KNOWN:
            continue
        if ip in LOCAL_IPS:
            continue
        key = (user, ip)
        is_new = key not in (seen_rdp if ltype == "10" else seen_any)
        seen_any.add(key)
        if ltype == "10":
            seen_rdp.add(key)
        if end is not None and e.time < end:
            continue
        if is_new:
            kind = "Remote Desktop (type 10)" if ltype == "10" else "network (type 3)"
            findings.append(_finding(
                meta, [e], f"{kind} logon for {user} on {e.computer} from {ip}, first seen "
                "after the baseline."))
    return findings


def detect_special_privileges(events: list[Event], opts: Options) -> list[Finding]:
    meta = STATEFUL["WEL-005"]
    end = _baseline_end(events, opts.baseline_hours)
    admins = {_norm(a) for a in opts.admins}
    learned: set[str] = set()
    findings = []
    for e in events:
        if e.event_id != 4672:
            continue
        user = _norm(e.get("SubjectUserName"))
        sid = e.get("SubjectUserSid")
        if (not user or user.endswith("$") or user in WELL_KNOWN or sid in
                ("S-1-5-18", "S-1-5-19", "S-1-5-20") or user.startswith(("dwm-", "umfd-"))):
            continue
        if end is not None and e.time < end:
            learned.add(user)
            continue
        if user in admins or user in learned or ADMIN_NAME_RE.search(user):
            continue
        findings.append(_finding(
            meta, [e], f"{user} on {e.computer} received: "
            f"{' '.join(e.get('PrivilegeList').split()[:4]) or 'unknown privileges'}."))
        learned.add(user)  # one alert per account
    return findings


def stateful_meta() -> list[Meta]:
    return list(STATEFUL.values())


def scan(events: list[Event], rules: list[Rule] | None = None, opts: Options | None = None,
         stateful: bool = True) -> list[Finding]:
    """Run built-in stateful detections plus rules over time-sorted events."""
    opts = opts or Options()
    events = sorted(events, key=lambda e: (e.time, e.record_id or 0))
    rules = builtin_rules() if rules is None else rules
    findings = run_rules(rules, events)
    if stateful:
        findings += detect_brute_force(events, opts)
        findings += detect_unusual_logon(events, opts)
        findings += detect_special_privileges(events, opts)
    findings.sort(key=lambda f: (f.first, -SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
    return findings


def filter_severity(findings: list[Finding], minimum: str) -> list[Finding]:
    floor = SEVERITY_ORDER[minimum]
    return [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= floor]


def flagged_index(findings: list[Finding]) -> dict[int, list[str]]:
    """Map id(event) to the rule ids that flagged it."""
    out: dict[int, list[str]] = {}
    for f in findings:
        for e in f.events:
            ids = out.setdefault(id(e), [])
            if f.rule_id not in ids:
                ids.append(f.rule_id)
    return out


__all__ = ["Options", "scan", "filter_severity", "flagged_index", "stateful_meta", "is_empty"]
