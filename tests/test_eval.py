from __future__ import annotations

import ipaddress
import re

import pytest

from win_evtx_lite.detections import scan
from win_evtx_lite.evaluate import eval_table, predicted_pairs, run_eval, score
from win_evtx_lite.synth import HARMLESS_B64, generate

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24",
                                              "203.0.113.0/24")]


@pytest.fixture(scope="module")
def result():
    return run_eval(7)


def test_every_detection_has_a_true_positive(result):
    res, _, _ = result
    assert len(res.per_rule) == 12
    for r in res.per_rule:
        assert r.tp > 0, r.rule_id


def test_attack_scenarios_fire_exactly_expected_rules(result):
    res, _, _ = result
    attacks = [s for s in res.scenarios if s["kind"] == "attack"]
    assert len(attacks) >= 4
    assert all(s["ok"] for s in attacks), [s for s in attacks if not s["ok"]]


def test_hard_negatives_fire_nothing(result):
    res, _, _ = result
    hn = [s for s in res.scenarios if s["kind"] == "hard_negative"]
    assert len(hn) >= 6
    assert all(s["fired_rules"] == [] for s in hn)


def test_known_limits_are_missed_and_counted(result):
    res, ds, _ = result
    known = [s for s in res.scenarios if s["kind"] == "known_limit"]
    assert {"slow-spray", "renamed-lolbin", "split-encoded-command"} <= {s["name"] for s in known}
    assert res.overall.fn == res.overall.fn_known_limit > 0
    assert res.overall.recall_excl_known == 1.0
    assert res.overall.recall < 1.0


def test_known_false_positives_are_the_only_false_positives(result):
    res, ds, _ = result
    known_fp = {r for s in ds.scenarios if s.kind == "known_fp" for r in s.record_ids()}
    fps = {rec for r in res.per_rule for rec in r.false_pos}
    assert fps == known_fp


def test_eval_is_deterministic_per_seed():
    a, _, _ = run_eval(11)
    b, _, _ = run_eval(11)
    assert a.to_dict() == b.to_dict()


def test_score_with_no_findings_has_zero_recall(dataset):
    res = score(dataset, [], ["WEL-001"])
    assert res.overall.tp == 0 and res.overall.recall == 0.0
    assert res.overall.precision is None


def test_predicted_pairs_use_record_ids(dataset):
    pairs = predicted_pairs(scan(dataset.events))
    assert all(isinstance(rec, int) for _, rec in pairs)


def test_eval_table_text_and_markdown(result):
    res, _, _ = result
    text = eval_table(res)
    assert "WEL-001" in text and "ALL" in text and "known limit" in text.lower()
    md = eval_table(res, markdown=True)
    assert md.count("| WEL-") == 12


def test_generator_uses_only_documentation_ips_and_example_hosts():
    ds = generate(3)
    for e in ds.events:
        assert e.computer.endswith(".example")
        for v in e.data.values():
            for m in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", v):
                ip = ipaddress.ip_address(m)
                assert ip.is_loopback or any(ip in n for n in DOC_NETS), m


def test_generator_strings_are_inert():
    ds = generate(3)
    blob = "\n".join(v for e in ds.events for v in e.data.values())
    for url in re.findall(r"https?://[^\s'\"<>]+", blob):
        assert "example.invalid" in url, url
    assert "AMSI-BYPASS-MARKER-EXAMPLE" in blob
    # The only encoded command is a harmless Write-Output.
    assert HARMLESS_B64 in blob
    import base64
    assert base64.b64decode(HARMLESS_B64).decode("utf-16-le") == "Write-Output hello"


def test_generator_requires_three_days():
    with pytest.raises(ValueError):
        generate(1, days=2)


def test_record_ids_unique(dataset):
    recs = [e.record_id for e in dataset.events]
    assert len(recs) == len(set(recs))
