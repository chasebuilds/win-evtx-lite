"""Output formatters: text, JSON, CSV, Markdown and a self-contained HTML timeline report."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from importlib import resources

from . import __version__
from .model import SEVERITY_ORDER, Event, Finding, iso
from .timeline import Row, build_timeline, entity_counts, swimlanes

FORMATS = ("text", "json", "csv", "md", "html")


def _short(e: Event) -> str:
    d = e.data
    for key in ("CommandLine", "ScriptBlockText", "ImagePath", "ServiceFileName", "TaskName",
                "PrivilegeList", "MemberName"):
        if d.get(key):
            v = " ".join(d[key].split())
            return f"{key}={v[:110]}{'...' if len(v) > 110 else ''}"
    return ""


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.first,
                                           f.rule_id))


# ---------------------------------------------------------------- findings


def findings_text(findings: list[Finding], n_events: int | None = None) -> str:
    if not findings:
        return "No findings.\n"
    out = []
    if n_events is not None:
        out.append(f"{len(findings)} findings over {n_events} events\n")
    for f in _sorted_findings(findings):
        out.append(f"[{f.severity.upper()}] {f.rule_id} {f.title}  ({f.attack})")
        out.append(f"  when:  {iso(f.first)} .. {iso(f.last)}  events: {len(f.events)}")
        out.append(f"  hosts: {', '.join(f.hosts) or '-'}  users: {', '.join(f.users) or '-'}"
                   f"  ips: {', '.join(f.ips) or '-'}")
        out.append(f"  why:   {f.explanation}")
        out.append(f"  false positives: {'; '.join(f.false_positives) or '-'}")
        out.append(f"  records: {', '.join(map(str, f.record_ids[:20]))}"
                   f"{' ...' if len(f.record_ids) > 20 else ''}")
        out.append("")
    return "\n".join(out)


def findings_json(findings: list[Finding], n_events: int | None = None) -> str:
    return json.dumps({"tool": "win-evtx-lite", "version": __version__,
                       "events": n_events, "findings": [f.to_dict() for f in
                                                        _sorted_findings(findings)]},
                      indent=2) + "\n"


CSV_FIELDS = ["severity", "rule_id", "title", "attack", "first", "last", "hosts", "users",
              "ips", "event_count", "record_ids", "explanation"]


def findings_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for f in _sorted_findings(findings):
        d = f.to_dict()
        w.writerow({k: ";".join(map(str, d[k])) if isinstance(d[k], list) else d[k]
                    for k in CSV_FIELDS})
    return buf.getvalue()


def _md_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def findings_md(findings: list[Finding], n_events: int | None = None) -> str:
    out = ["# win-evtx-lite findings", ""]
    if n_events is not None:
        out += [f"{len(findings)} findings over {n_events} events.", ""]
    out += ["| Severity | Rule | Title | ATT&CK | First (UTC) | Hosts | Users | Events |",
            "|---|---|---|---|---|---|---|---|"]
    for f in _sorted_findings(findings):
        out.append("| " + " | ".join(_md_cell(x) for x in [
            f.severity, f.rule_id, f.title, f.attack, iso(f.first), ", ".join(f.hosts),
            ", ".join(f.users), len(f.events)]) + " |")
    out.append("")
    for f in _sorted_findings(findings):
        out += [f"## {f.rule_id}: {f.title}", "",
                f"- Severity: {f.severity}", f"- ATT&CK: {f.attack}",
                f"- Window: {iso(f.first)} to {iso(f.last)}",
                f"- Records: {', '.join(map(str, f.record_ids))}", "",
                _md_cell(f.explanation), "",
                "False positives: " + "; ".join(f.false_positives), ""]
    return "\n".join(out)


# ---------------------------------------------------------------- events / timeline


def events_text(rows: list[Row], lane: str | None = None) -> str:
    if not rows:
        return "No events.\n"

    def line(r: Row) -> str:
        e = r.event
        flag = f" [{','.join(r.rules)}]" if r.rules else ""
        extra = _short(e)
        return (f"{iso(e.time)}  {e.computer:<24} {e.event_id:>5} {e.label:<34} "
                f"user={e.user or '-'} ip={e.ip or '-'}{flag}{'  ' + extra if extra else ''}")

    if not lane:
        return "\n".join(line(r) for r in rows) + "\n"
    out = []
    for name, lane_rows in swimlanes(rows, lane).items():
        flagged = sum(1 for r in lane_rows if r.rules)
        out.append(f"== {name} ({len(lane_rows)} events, {flagged} flagged)")
        out += ["  " + line(r) for r in lane_rows]
        out.append("")
    return "\n".join(out)


def _row_dict(r: Row) -> dict:
    return {**r.event.to_dict(), "rules": r.rules}


def events_json(rows: list[Row]) -> str:
    return json.dumps({"tool": "win-evtx-lite", "version": __version__,
                       "events": [_row_dict(r) for r in rows]}, indent=2) + "\n"


def events_csv(rows: list[Row]) -> str:
    buf = io.StringIO()
    fields = ["time", "computer", "event_id", "label", "user", "ip", "record_id", "channel",
              "provider", "rules", "detail"]
    w = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    w.writeheader()
    for r in rows:
        e = r.event
        w.writerow({"time": iso(e.time), "computer": e.computer, "event_id": e.event_id,
                    "label": e.label, "user": e.user, "ip": e.ip, "record_id": e.record_id,
                    "channel": e.channel, "provider": e.provider, "rules": ";".join(r.rules),
                    "detail": _short(e)})
    return buf.getvalue()


def events_md(rows: list[Row], title: str = "Timeline") -> str:
    out = [f"# {title}", "", "| Time (UTC) | Host | ID | Event | User | IP | Rules |",
           "|---|---|---|---|---|---|---|"]
    for r in rows:
        e = r.event
        out.append("| " + " | ".join(_md_cell(x) for x in [
            iso(e.time), e.computer, e.event_id, e.label, e.user or "-", e.ip or "-",
            ", ".join(r.rules) or "-"]) + " |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- HTML


def _js_json(obj) -> str:
    return json.dumps(obj, separators=(",", ":")).replace("</", "<\\/").replace("<!--", "<\\!--")


def report_data(events: list[Event], findings: list[Finding], title: str,
                max_events: int = 5000) -> dict:
    rows = build_timeline(events, findings)
    if len(rows) > max_events:
        keep = [r for r in rows if r.rules]
        rest = [r for r in rows if not r.rules]
        rows = sorted(keep + rest[: max(0, max_events - len(keep))],
                      key=lambda r: (r.event.time, r.event.record_id or 0))
    sev: dict[int, int] = {}
    for f in findings:
        for x in f.events:
            sev[id(x)] = max(sev.get(id(x), -1), SEVERITY_ORDER[f.severity])
    inv = {v: k for k, v in SEVERITY_ORDER.items()}
    counts = entity_counts(events)
    finding_hits: dict[str, dict[str, int]] = {"hosts": {}, "users": {}, "ips": {}}
    for f in findings:
        for kind, vals in (("hosts", f.hosts), ("users", f.users), ("ips", f.ips)):
            for v in vals:
                finding_hits[kind][v] = finding_hits[kind].get(v, 0) + 1
    t0 = min((e.time for e in events), default=datetime.now(UTC))
    t1 = max((e.time for e in events), default=t0)
    return {
        "title": title, "version": __version__,
        "generated": iso(datetime.now(UTC)),
        "range": [iso(t0), iso(t1)], "event_count": len(events),
        "shown_events": len(rows),
        "findings": [{**f.to_dict(), "id": i} for i, f in enumerate(_sorted_findings(findings))],
        "events": [{"t": iso(r.event.time), "h": r.event.computer, "u": r.event.user,
                    "ip": r.event.ip, "id": r.event.event_id, "l": r.event.label,
                    "rec": r.event.record_id, "r": r.rules, "d": _short(r.event),
                    "s": inv.get(sev.get(id(r.event), -1), "")} for r in rows],
        "entities": {k: [{"name": n, "events": c, "findings": finding_hits[k].get(n, 0)}
                         for n, c in counts[k].most_common(40)] for k in counts},
    }


def html_report(events: list[Event], findings: list[Finding],
                title: str = "Windows event triage") -> str:
    template = resources.files("win_evtx_lite").joinpath("report_template.html").read_text(
        "utf-8")
    data = report_data(events, findings, title)
    return (template.replace("__TITLE__", title.replace("<", "&lt;").replace(">", "&gt;"))
            .replace("/*__DATA__*/null", _js_json(data)))


# ---------------------------------------------------------------- dispatch


def render_findings(fmt: str, events: list[Event], findings: list[Finding]) -> str:
    if fmt == "text":
        return findings_text(findings, len(events))
    if fmt == "json":
        return findings_json(findings, len(events))
    if fmt == "csv":
        return findings_csv(findings)
    if fmt == "md":
        return findings_md(findings, len(events))
    if fmt == "html":
        return html_report(events, findings)
    raise ValueError(f"unknown format {fmt}")


def render_events(fmt: str, rows: list[Row], lane: str | None = None,
                  events: list[Event] | None = None, findings: list[Finding] | None = None,
                  title: str = "Timeline") -> str:
    if fmt == "text":
        return events_text(rows, lane)
    if fmt == "json":
        return events_json(rows)
    if fmt == "csv":
        return events_csv(rows)
    if fmt == "md":
        return events_md(rows, title)
    if fmt == "html":
        return html_report(events if events is not None else [r.event for r in rows],
                           findings or [], title)
    raise ValueError(f"unknown format {fmt}")
