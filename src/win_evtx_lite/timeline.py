"""Merged timeline, swimlanes and entity pivots."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .model import Event, Finding


@dataclass
class Row:
    event: Event
    rules: list[str]


def build_timeline(events: list[Event], findings: list[Finding] | None = None,
                   only_flagged: bool = False) -> list[Row]:
    flags: dict[int, list[str]] = {}
    for f in findings or []:
        for e in f.events:
            ids = flags.setdefault(id(e), [])
            if f.rule_id not in ids:
                ids.append(f.rule_id)
    rows = [Row(e, sorted(flags.get(id(e), []))) for e in
            sorted(events, key=lambda x: (x.time, x.computer, x.record_id or 0))]
    return [r for r in rows if r.rules] if only_flagged else rows


def swimlanes(rows: list[Row], by: str = "host") -> dict[str, list[Row]]:
    if by not in ("host", "account"):
        raise ValueError("lane must be 'host' or 'account'")
    lanes: dict[str, list[Row]] = {}
    for r in rows:
        key = r.event.computer if by == "host" else r.event.user
        lanes.setdefault(key or "(none)", []).append(r)
    return dict(sorted(lanes.items(), key=lambda kv: (-sum(1 for r in kv[1] if r.rules),
                                                      kv[0].lower())))


def _norm_user(value: str) -> str:
    v = value.strip().lower()
    if v.startswith("cn="):
        v = v[3:].split(",", 1)[0]
    return v.split("\\")[-1]


def pivot(events: list[Event], user: str | None = None, host: str | None = None,
          ip: str | None = None) -> list[Event]:
    """Events that mention the given user, host or IP anywhere (system or data fields)."""
    if not (user or host or ip):
        raise ValueError("give at least one of user, host, ip")
    out = []
    for e in events:
        ok = True
        if user:
            want = _norm_user(user)
            names = {_norm_user(e.user)}
            for k in ("SubjectUserName", "TargetUserName", "MemberName", "AccountName",
                      "UserName"):
                names.add(_norm_user(e.get(k)))
            ok = ok and want in names
        if host:
            want = host.strip().lower()
            vals = {e.computer.lower(), e.computer.lower().split(".")[0]}
            vals |= {e.get(k).lower() for k in ("WorkstationName", "TargetServerName")}
            ok = ok and (want in vals or want.split(".")[0] in vals)
        if ip:
            ok = ok and any(v.strip().lower() == ip.strip().lower() for v in e.values())
        if ok:
            out.append(e)
    return sorted(out, key=lambda x: (x.time, x.record_id or 0))


def entity_counts(events: list[Event]) -> dict[str, Counter]:
    return {
        "hosts": Counter(e.computer for e in events if e.computer),
        "users": Counter(e.user for e in events if e.user),
        "ips": Counter(e.ip for e in events if e.ip and e.ip not in ("-", "::1", "127.0.0.1")),
    }
