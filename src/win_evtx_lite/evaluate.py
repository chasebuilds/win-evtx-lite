"""Score detections against the seeded synthetic dataset by (rule id, event record id)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .detections import Options, scan, stateful_meta
from .model import Finding
from .rules import Rule, builtin_rules
from .synth import Dataset, generate


@dataclass
class RuleScore:
    rule_id: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    fn_known_limit: int = 0
    missed: list[int] = field(default_factory=list)
    false_pos: list[int] = field(default_factory=list)

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def recall_excl_known(self) -> float | None:
        denom = self.tp + self.fn - self.fn_known_limit
        return self.tp / denom if denom else None

    def to_dict(self) -> dict:
        return {"rule_id": self.rule_id, "tp": self.tp, "fp": self.fp, "fn": self.fn,
                "fn_known_limit": self.fn_known_limit, "precision": self.precision,
                "recall": self.recall, "recall_excl_known_limits": self.recall_excl_known,
                "missed_record_ids": self.missed, "false_positive_record_ids": self.false_pos}


@dataclass
class EvalResult:
    seed: int
    events: int
    findings: int
    per_rule: list[RuleScore]
    overall: RuleScore
    scenarios: list[dict]

    def to_dict(self) -> dict:
        return {"seed": self.seed, "events": self.events, "findings": self.findings,
                "overall": self.overall.to_dict(),
                "per_rule": [r.to_dict() for r in self.per_rule], "scenarios": self.scenarios}


def predicted_pairs(findings: list[Finding]) -> set[tuple[str, int]]:
    return {(f.rule_id, e.record_id) for f in findings for e in f.events
            if e.record_id is not None}


def score(dataset: Dataset, findings: list[Finding], rule_ids: list[str]) -> EvalResult:
    expected = dataset.labels()
    known = dataset.known_limit_labels()
    predicted = predicted_pairs(findings)
    per: dict[str, RuleScore] = {rid: RuleScore(rid) for rid in rule_ids}
    for rid, _rec in predicted | expected:
        per.setdefault(rid, RuleScore(rid))
    for pair in predicted & expected:
        per[pair[0]].tp += 1
    for pair in sorted(predicted - expected):
        per[pair[0]].fp += 1
        per[pair[0]].false_pos.append(pair[1])
    for pair in sorted(expected - predicted):
        s = per[pair[0]]
        s.fn += 1
        s.missed.append(pair[1])
        if pair in known:
            s.fn_known_limit += 1
    overall = RuleScore("ALL")
    for s in per.values():
        overall.tp += s.tp
        overall.fp += s.fp
        overall.fn += s.fn
        overall.fn_known_limit += s.fn_known_limit
    scen = []
    for s in dataset.scenarios:
        ids = set(s.record_ids())
        fired = sorted({rid for rid, rec in predicted if rec in ids})
        want = sorted(s.expect)
        scen.append({"name": s.name, "kind": s.kind, "description": s.description,
                     "expected_rules": want, "fired_rules": fired,
                     "ok": (set(fired) == set(want)) if s.kind in ("attack", "hard_negative")
                     else None})
    return EvalResult(dataset.seed, len(dataset.events), len(findings),
                      sorted(per.values(), key=lambda r: r.rule_id), overall, scen)


def run_eval(seed: int = 7, rules: list[Rule] | None = None,
             opts: Options | None = None) -> tuple[EvalResult, Dataset, list[Finding]]:
    dataset = generate(seed)
    rules = builtin_rules() if rules is None else rules
    findings = scan(dataset.events, rules, opts)
    ids = sorted([r.id for r in rules] + [m.id for m in stateful_meta()])
    return score(dataset, findings, ids), dataset, findings


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def eval_table(result: EvalResult, markdown: bool = False) -> str:
    head = ["rule", "TP", "FP", "FN", "FN known-limit", "precision", "recall",
            "recall excl. known limits"]
    rows = [[r.rule_id, str(r.tp), str(r.fp), str(r.fn), str(r.fn_known_limit),
             _pct(r.precision), _pct(r.recall), _pct(r.recall_excl_known)]
            for r in [*result.per_rule, result.overall]]
    if markdown:
        lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
        lines += ["| " + " | ".join(r) + " |" for r in rows]
    else:
        widths = [max(len(x) for x in col) for col in zip(head, *rows, strict=False)]
        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        lines = [fmt.format(*head), fmt.format(*["-" * w for w in widths])]
        lines += [fmt.format(*r) for r in rows]
    misses = [f"{r.rule_id}: missed records {r.missed} ({r.fn_known_limit} known-limit)"
              for r in result.per_rule if r.missed]
    fps = [f"{r.rule_id}: false-positive records {r.false_pos}"
           for r in result.per_rule if r.false_pos]
    out = [f"seed {result.seed}: {result.events} events, {result.findings} findings", "",
           *lines, ""]
    if misses:
        out += ["Misses:", *[f"  {m}" for m in misses], ""]
    if fps:
        out += ["False positives:", *[f"  {m}" for m in fps], ""]
    out.append("Scenarios:")
    for s in result.scenarios:
        status = {True: "ok", False: "MISMATCH", None: "expected gap"}[s["ok"]]
        out.append(f"  [{status}] {s['kind']:<13} {s['name']}: expected "
                   f"{','.join(s['expected_rules']) or '-'}; fired "
                   f"{','.join(s['fired_rules']) or '-'}")
    return "\n".join(out) + "\n"
