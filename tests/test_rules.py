from __future__ import annotations

import json
from datetime import timedelta

import pytest
from conftest import ev

from win_evtx_lite.rules import (
    RuleError,
    build_rule,
    builtin_rules,
    load_rules_file,
    load_rules_text,
    parse_timeframe,
    run_rules,
)


def rule(selections, condition="sel", **extra):
    return build_rule({"id": "T-1", "title": "t", "severity": "low", "condition": condition,
                       "selections": selections, **extra})


def test_equals_is_case_insensitive_and_numeric_as_text():
    r = rule({"sel": {"EventID": 4625, "TargetUserName": "Alice"}})
    assert r.matches(ev(4625, TargetUserName="alice"))
    assert not r.matches(ev(4624, TargetUserName="alice"))


@pytest.mark.parametrize("mod,value,actual,hit", [
    ("contains", "temp", r"C:\Users\x\AppData\Local\TEMP\a.exe", True),
    ("startswith", "c:\\program files", r"C:\Program Files\x.exe", True),
    ("endswith", "\\certutil.exe", r"C:\Windows\System32\certutil.exe", True),
    ("endswith", "\\certutil.exe", r"C:\Users\Public\cu.exe", False),
    ("re", r"-urlcache\b", "certutil -URLCACHE -f x", True),
    ("equals", "x", "xy", False),
])
def test_modifiers(mod, value, actual, hit):
    r = rule({"sel": {f"Field|{mod}": value}})
    assert r.matches(ev(1, Field=actual)) is hit


def test_list_values_are_or_and_all_modifier_is_and():
    any_r = rule({"sel": {"F|contains": ["aaa", "bbb"]}})
    all_r = rule({"sel": {"F|contains|all": ["aaa", "bbb"]}})
    assert any_r.matches(ev(1, F="xxbbb")) and not all_r.matches(ev(1, F="xxbbb"))
    assert all_r.matches(ev(1, F="aaa-bbb"))


def test_missing_field_never_matches():
    r = rule({"sel": {"Nope|contains": ""}})
    assert not r.matches(ev(1, Other="x"))


def test_system_fields_resolve():
    r = rule({"sel": {"Channel": "System", "Provider|contains": "eventlog", "Computer|endswith":
                      ".example", "EventRecordID": 42}})
    assert r.matches(ev(104, channel="System", provider="Microsoft-Windows-Eventlog", rec=42))


@pytest.mark.parametrize("cond,expect", [
    ("a and b", False), ("a or b", True), ("a and not b", True), ("not a", False),
    ("a and (b or c)", True), ("a and b or c", True), ("(a and b) or not c", False),
    ("1 of x_*", True), ("all of x_*", False), ("any of x_*", True), ("NOT b AND a", True),
])
def test_condition_logic(cond, expect):
    sels = {"a": {"F": "1"}, "b": {"F": "2"}, "c": {"G": "1"},
            "x_one": {"F": "1"}, "x_two": {"G": "9"}}
    assert rule(sels, cond).matches(ev(1, F="1", G="1")) is expect


def test_and_binds_tighter_than_or():
    sels = {"a": {"F": "1"}, "b": {"F": "2"}, "c": {"G": "1"}}
    # a or (b and c): a true -> true even though b false
    assert rule(sels, "a or b and c").matches(ev(1, F="1", G="0"))


@pytest.mark.parametrize("cond,msg", [
    ("a and", "ended early"), ("a b", "unexpected"), ("missing", "unknown selection"),
    ("(a", "parenthesis"), ("a & b", "bad condition"), ("1 of z*", "matches no selection"),
    ("", "empty"),
])
def test_condition_errors(cond, msg):
    with pytest.raises(RuleError, match=msg):
        rule({"a": {"F": "1"}}, cond)


@pytest.mark.parametrize("bad,msg", [
    ({"sel": {"F|fuzzy": "x"}}, "unknown modifier"),
    ({"sel": {"F|re": "("}}, "bad regex"),
    ({"sel": {"F|contains|endswith": "x"}}, "only one"),
    ({"sel": {}}, "non-empty"),
    ({"sel": {"F": []}}, "empty value"),
])
def test_selection_errors(bad, msg):
    with pytest.raises(RuleError, match=msg):
        rule(bad)


def test_missing_keys_and_bad_severity():
    with pytest.raises(RuleError, match="missing"):
        build_rule({"id": "x", "title": "t", "severity": "low", "selections": {"a": {"F": 1}}})
    with pytest.raises(RuleError, match="severity"):
        rule({"sel": {"F": 1}}, severity="spicy")


@pytest.mark.parametrize("text,seconds", [("30s", 30), ("10m", 600), ("2h", 7200),
                                          ("1d", 86400), (45, 45)])
def test_timeframe(text, seconds):
    assert parse_timeframe(text) == timedelta(seconds=seconds)


def test_timeframe_bad():
    with pytest.raises(RuleError):
        parse_timeframe("ten minutes")


def _agg_rule(threshold=3, distinct=None, timeframe="10m"):
    agg = {"timeframe": timeframe, "group_by": ["IpAddress"], "threshold": threshold}
    if distinct:
        agg["count_distinct"] = distinct
    return rule({"sel": {"EventID": 4625}}, aggregate=agg)


def test_aggregate_count_inside_window_fires_once():
    events = [ev(4625, m, IpAddress="203.0.113.1", TargetUserName="u") for m in (0, 2, 4, 6)]
    findings = run_rules([_agg_rule()], events)
    assert len(findings) == 1 and len(findings[0].events) == 4


def test_aggregate_window_too_wide_does_not_fire():
    events = [ev(4625, m, IpAddress="203.0.113.1") for m in (0, 11, 22)]
    assert run_rules([_agg_rule()], events) == []


def test_aggregate_window_boundary_is_inclusive():
    events = [ev(4625, m, IpAddress="203.0.113.1") for m in (0, 5, 10)]
    assert len(run_rules([_agg_rule()], events)) == 1


def test_aggregate_groups_are_separate():
    events = [ev(4625, m, IpAddress=f"203.0.113.{m}") for m in range(5)]
    assert run_rules([_agg_rule()], events) == []


def test_aggregate_distinct_counts_unique_values():
    same = [ev(4625, m, IpAddress="203.0.113.1", TargetUserName="bob") for m in range(6)]
    assert run_rules([_agg_rule(distinct="TargetUserName")], same) == []
    many = [ev(4625, m, IpAddress="203.0.113.1", TargetUserName=f"u{m}") for m in range(3)]
    assert len(run_rules([_agg_rule(distinct="TargetUserName")], many)) == 1


def test_aggregate_two_bursts_two_findings():
    events = [ev(4625, m, IpAddress="203.0.113.1") for m in (0, 1, 2, 60, 61, 62)]
    assert len(run_rules([_agg_rule()], events)) == 2


def test_aggregate_bad_threshold():
    with pytest.raises(RuleError, match="aggregate|threshold"):
        _agg_rule(threshold=0)


def test_builtin_rules_load_with_attack_and_fp_notes():
    rules = builtin_rules()
    ids = {r.id for r in rules}
    assert {"WEL-002", "WEL-004", "WEL-006", "WEL-007", "WEL-008", "WEL-009", "WEL-010",
            "WEL-011", "WEL-012"} <= ids
    for r in rules:
        assert r.attack.startswith("T") and r.falsepositives and r.description


def test_json_rule_file_and_duplicate_ids(tmp_path):
    doc = {"rules": [{"id": "J-1", "title": "j", "severity": "medium", "condition": "s",
                      "selections": {"s": {"EventID": 4720}}}]}
    p = tmp_path / "r.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert load_rules_file(p)[0].id == "J-1"
    doc["rules"].append(doc["rules"][0])
    with pytest.raises(RuleError, match="duplicate"):
        load_rules_text(json.dumps(doc), "json")


def test_toml_parse_error_is_rule_error():
    with pytest.raises(RuleError, match="cannot parse"):
        load_rules_text("[[rules]\nid=", "toml")
