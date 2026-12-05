from __future__ import annotations

import json

import pytest

from win_evtx_lite.cli import main
from win_evtx_lite.synth import generate, to_jsonl, to_xml


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    d = tmp_path_factory.mktemp("in")
    ds = generate(7)
    half = len(ds.events) // 2
    (d / "part1.xml").write_text(to_xml(ds.events[:half]), encoding="utf-8")
    (d / "part2.jsonl").write_text(to_jsonl(ds.events[half:]), encoding="utf-8")
    return d


def test_scan_text(sample, capsys):
    assert main(["scan", str(sample)]) == 0
    out = capsys.readouterr().out
    assert "findings over 339 events" in out and "WEL-002" in out


@pytest.mark.parametrize("fmt,check", [
    ("json", lambda s: json.loads(s)["findings"]),
    ("csv", lambda s: s.startswith("severity,rule_id")),
    ("md", lambda s: "| Severity |" in s),
    ("html", lambda s: s.startswith("<!doctype html>")),
])
def test_scan_formats_to_file(sample, tmp_path, fmt, check):
    out = tmp_path / f"r.{fmt}"
    assert main(["scan", str(sample), "-f", fmt, "-o", str(out)]) == 0
    assert check(out.read_text(encoding="utf-8"))


def test_scan_fail_on_and_min_severity(sample, capsys):
    assert main(["scan", str(sample), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main(["scan", str(sample), "-f", "json", "--min-severity", "high"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {f["severity"] for f in data["findings"]} == {"high"}


def test_scan_admins_option_suppresses_wel005(sample, capsys):
    main(["scan", str(sample), "-f", "json", "--admins", "dave.li"])
    ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "WEL-005" not in ids


def test_timeline_lanes_and_flagged(sample, capsys):
    assert main(["timeline", str(sample), "--lane", "account", "--only-flagged"]) == 0
    out = capsys.readouterr().out
    assert "== bob.ortiz" in out
    assert main(["timeline", str(sample), "--lane", "none", "-f", "csv"]) == 0
    assert capsys.readouterr().out.count("\n") == 340


def test_pivot(sample, capsys, tmp_path):
    assert main(["pivot", str(sample), "--ip", "203.0.113.77"]) == 0
    out = capsys.readouterr().out
    assert out.count("203.0.113.77") >= 13
    assert main(["pivot", str(sample), "--user", "carol.kim", "-f", "html",
                 "-o", str(tmp_path / "p.html")]) == 0
    assert "Pivot: carol.kim" in (tmp_path / "p.html").read_text(encoding="utf-8")
    assert main(["pivot", str(sample)]) == 2


def test_rules_list_and_check(tmp_path, capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert out.count("WEL-") == 12
    assert main(["rules", "-f", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 12
    good = tmp_path / "r.toml"
    good.write_text('[[rules]]\nid="X-1"\ntitle="x"\nseverity="low"\ncondition="s"\n'
                    '[rules.selections.s]\nEventID=4720\n', encoding="utf-8")
    assert main(["rules", "--check", str(good)]) == 0
    bad = tmp_path / "bad.toml"
    bad.write_text('[[rules]]\nid="X-2"\ntitle="x"\nseverity="low"\ncondition="nope"\n'
                   '[rules.selections.s]\nEventID=4720\n', encoding="utf-8")
    assert main(["rules", "--check", str(bad)]) == 2
    assert "unknown selection" in capsys.readouterr().err


def test_custom_rules_only(sample, tmp_path, capsys):
    r = tmp_path / "mine.json"
    rule = {"id": "MY-1", "title": "any 4720", "severity": "low", "condition": "s",
            "selections": {"s": {"EventID": 4720}}}
    r.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
    assert main(["scan", str(sample), "--no-builtin", "--rules", str(r), "-f", "json"]) == 0
    ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert ids == {"MY-1"}


def test_duplicate_rule_id_is_an_error(sample, tmp_path, capsys):
    r = tmp_path / "dup.toml"
    r.write_text('[[rules]]\nid="WEL-008"\ntitle="x"\nseverity="low"\ncondition="s"\n'
                 '[rules.selections.s]\nEventID=1\n', encoding="utf-8")
    assert main(["scan", str(sample), "--rules", str(r)]) == 2
    assert "already loaded" in capsys.readouterr().err


def test_eval_formats(capsys):
    assert main(["eval", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["overall"]["tp"] > 0 and len(data["per_rule"]) == 12
    assert main(["eval", "-f", "md"]) == 0
    assert "| rule |" in capsys.readouterr().out


def test_demo_writes_files(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path / "d")]) == 0
    names = {p.name for p in (tmp_path / "d").iterdir()}
    assert names == {"security-part1.xml", "security-part2.jsonl", "findings.md", "report.html"}


def test_errors_return_2(tmp_path, capsys):
    bad = tmp_path / "evil.xml"
    bad.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><Events/>',
                   encoding="utf-8")
    assert main(["scan", str(bad)]) == 2
    assert "DOCTYPE" in capsys.readouterr().err
    assert main(["scan", str(tmp_path / "missing.xml")]) == 2


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "win-evtx-lite" in capsys.readouterr().out
