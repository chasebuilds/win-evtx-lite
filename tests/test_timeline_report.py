from __future__ import annotations

import csv
import io
import json
import re

import pytest
from conftest import ev

from win_evtx_lite.detections import scan
from win_evtx_lite.report import (
    events_csv,
    events_json,
    events_md,
    events_text,
    findings_csv,
    findings_json,
    findings_md,
    findings_text,
    html_report,
    render_findings,
)
from win_evtx_lite.timeline import build_timeline, entity_counts, pivot, swimlanes


@pytest.fixture(scope="module")
def scanned():
    from win_evtx_lite.synth import generate
    ds = generate(7)
    return ds.events, scan(ds.events)


def test_timeline_sorted_and_flagged(scanned):
    events, findings = scanned
    rows = build_timeline(list(reversed(events)), findings)
    assert [r.event.time for r in rows] == sorted(r.event.time for r in rows)
    flagged = build_timeline(events, findings, only_flagged=True)
    assert flagged and all(r.rules for r in flagged)
    assert len(flagged) < len(rows)


def test_swimlanes_by_host_and_account(scanned):
    events, findings = scanned
    rows = build_timeline(events, findings)
    hosts = swimlanes(rows, "host")
    assert "SRV-FILE01.corp.example" in hosts
    assert sum(len(v) for v in hosts.values()) == len(rows)
    first_lane = next(iter(hosts.values()))
    assert any(r.rules for r in first_lane)  # lanes with flags sort first
    accounts = swimlanes(rows, "account")
    assert "bob.ortiz" in accounts
    with pytest.raises(ValueError):
        swimlanes(rows, "planet")


def test_pivot_user_host_ip(scanned):
    events, _ = scanned
    bob = pivot(events, user="BOB.ORTIZ")
    assert bob and all("bob.ortiz" in {e.user.lower(), e.get("TargetUserName").lower(),
                                       e.get("SubjectUserName").lower(),
                                       e.get("UserName").lower()} for e in bob)
    assert any(e.event_id == 4104 for e in bob)  # SID-resolved script block
    host = pivot(events, host="SRV-FILE01")
    assert host and all(e.computer == "SRV-FILE01.corp.example" for e in host)
    ip = pivot(events, ip="203.0.113.50")
    assert len(ip) == 9
    both = pivot(events, user="carol.kim", ip="203.0.113.50")
    assert len(both) == 2
    with pytest.raises(ValueError):
        pivot(events)


def test_pivot_matches_member_dn():
    events = [ev(4732, MemberName="CN=helpdesk-tmp,CN=Users,DC=corp,DC=example",
                 TargetUserName="Administrators", SubjectUserName="bob")]
    assert pivot(events, user="helpdesk-tmp") == events


def test_entity_counts(scanned):
    events, _ = scanned
    c = entity_counts(events)
    assert c["hosts"]["DC01.corp.example"] > 0 and "203.0.113.77" in c["ips"]


def test_findings_text_json_csv_md(scanned):
    events, findings = scanned
    text = findings_text(findings, len(events))
    assert "[HIGH] WEL-" in text and "false positives:" in text
    data = json.loads(findings_json(findings, len(events)))
    assert data["events"] == len(events) and len(data["findings"]) == len(findings)
    sev = [f["severity"] for f in data["findings"]]
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    assert sev == sorted(sev, key=lambda s: -order[s])
    rows = list(csv.DictReader(io.StringIO(findings_csv(findings))))
    assert len(rows) == len(findings) and rows[0]["rule_id"].startswith("WEL-")
    md = findings_md(findings, len(events))
    assert md.startswith("# win-evtx-lite findings") and "| Severity |" in md


def test_no_findings_text():
    assert findings_text([]) == "No findings.\n"


def test_events_outputs(scanned):
    events, findings = scanned
    rows = build_timeline(events, findings, only_flagged=True)
    assert "== " in events_text(rows, "host")
    assert "[WEL-" in events_text(rows)
    assert len(json.loads(events_json(rows))["events"]) == len(rows)
    assert len(list(csv.DictReader(io.StringIO(events_csv(rows))))) == len(rows)
    assert events_md(rows).count("\n|") >= len(rows)


def test_md_cells_escape_pipes():
    e = ev(4688, NewProcessName=r"C:\x.exe", CommandLine="a | b", SubjectUserName="u|v")
    md = events_md(build_timeline([e]))
    assert "u\\|v" in md


def test_html_is_self_contained_and_accessible(scanned):
    events, findings = scanned
    html = html_report(events, findings, "Demo")
    assert html.startswith("<!doctype html>")
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    assert "<link" not in html and "@import" not in html and "url(http" not in html
    assert "prefers-reduced-motion" in html and "prefers-color-scheme: dark" in html
    assert 'data-theme="dark"' in html and 'id="theme"' in html
    payload = re.search(r"const DATA = (\{.*?\});\n", html, re.S).group(1)
    data = json.loads(payload)
    assert len(data["findings"]) == len(findings)
    assert data["event_count"] == len(events)


def test_html_escapes_script_breakout():
    e = ev(4104, ScriptBlockText="</script><script>alert(1)</script>")
    html = html_report([e], scan([e]), "x</title><b>")
    assert "</script><script>alert" not in html
    assert "<title>x&lt;/title&gt;&lt;b&gt;</title>" in html


def test_render_findings_rejects_unknown_format():
    with pytest.raises(ValueError):
        render_findings("pdf", [], [])
