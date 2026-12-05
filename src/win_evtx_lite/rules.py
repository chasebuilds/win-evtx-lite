"""A small Sigma-like rule engine, stdlib only (rules are TOML or JSON, not YAML).

Rule shape (TOML)::

    [[rules]]
    id = "WEL-008"
    title = "Event log cleared"
    severity = "high"                  # info | low | medium | high | critical
    attack = "T1685.005"
    description = "Why it matters."
    falsepositives = ["Planned maintenance"]
    condition = "security or system"   # and / or / not / ( ) / "1 of sel_*" / "all of sel_*"

    [rules.selections.security]
    EventID = 1102                     # bare field = equals (case-insensitive)
    [rules.selections.system]
    EventID = 104
    "Provider|contains" = "Eventlog"   # modifiers: equals contains startswith endswith re
                                       # add "|all" to require every listed value

    [rules.aggregate]                  # optional threshold over a sliding window
    timeframe = "30m"                  # s, m, h, d
    group_by = ["IpAddress"]
    count_distinct = "TargetUserName"  # optional; plain event count when absent
    threshold = 5

A list value means "any of these" unless ``|all`` is given.
"""

from __future__ import annotations

import fnmatch
import json
import re
import tomllib
from dataclasses import dataclass, field
from datetime import timedelta
from importlib import resources
from pathlib import Path
from typing import Any

from .model import SEVERITY_ORDER, Event, Finding

MODIFIERS = {"equals", "contains", "startswith", "endswith", "re"}


class RuleError(ValueError):
    """Raised for an invalid rule definition."""


# ---------------------------------------------------------------- matchers


@dataclass
class Matcher:
    field: str
    op: str
    values: list[str]
    all_of: bool = False
    _regex: list[re.Pattern[str]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        if self.op == "re":
            try:
                self._regex = [re.compile(v, re.IGNORECASE) for v in self.values]
            except re.error as exc:
                raise RuleError(f"bad regex for {self.field}: {exc}") from exc
        else:
            self.values = [v.lower() for v in self.values]

    def _one(self, actual: str, expected: str, idx: int) -> bool:
        if self.op == "re":
            return self._regex[idx].search(actual) is not None
        actual = actual.lower()
        if self.op == "equals":
            return actual == expected
        if self.op == "contains":
            return expected in actual
        if self.op == "startswith":
            return actual.startswith(expected)
        return actual.endswith(expected)

    def match(self, event: Event) -> bool:
        if not event.has(self.field):
            return False
        actual = event.get(self.field)
        hits = (self._one(actual, v, i) for i, v in enumerate(self.values))
        return all(hits) if self.all_of else any(hits)


def _parse_matchers(name: str, sel: Any) -> list[Matcher]:
    if not isinstance(sel, dict) or not sel:
        raise RuleError(f"selection {name!r} must be a non-empty table")
    out = []
    for key, raw in sel.items():
        parts = key.split("|")
        field_name, mods = parts[0], parts[1:]
        all_of = "all" in mods
        mods = [m for m in mods if m != "all"]
        if len(mods) > 1:
            raise RuleError(f"{name}.{key}: only one match modifier allowed")
        op = mods[0] if mods else "equals"
        if op not in MODIFIERS:
            raise RuleError(f"{name}.{key}: unknown modifier {op!r}")
        values = raw if isinstance(raw, list) else [raw]
        if not values:
            raise RuleError(f"{name}.{key}: empty value list")
        out.append(Matcher(field_name, op, [str(v) for v in values], all_of))
    return out


# ---------------------------------------------------------------- conditions

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*\-]+)")


def _tokenize(text: str) -> list[str]:
    pos, tokens = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise RuleError(f"bad condition near {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _Cond:
    """Recursive-descent parser producing a predicate over selection results."""

    def __init__(self, text: str, names: list[str]) -> None:
        self.tokens = _tokenize(text)
        self.names = names
        self.pos = 0
        if not self.tokens:
            raise RuleError("empty condition")
        self.tree = self._expr()
        if self.pos != len(self.tokens):
            raise RuleError(f"unexpected token {self.tokens[self.pos]!r} in condition")

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise RuleError("condition ended early")
        self.pos += 1
        return tok

    def _expr(self) -> Any:
        node = self._term()
        while self._peek() and self._peek().lower() == "or":
            self._take()
            node = ("or", node, self._term())
        return node

    def _term(self) -> Any:
        node = self._factor()
        while self._peek() and self._peek().lower() == "and":
            self._take()
            node = ("and", node, self._factor())
        return node

    def _factor(self) -> Any:
        tok = self._take()
        low = tok.lower()
        if low == "not":
            return ("not", self._factor())
        if tok == "(":
            node = self._expr()
            if self._peek() != ")":
                raise RuleError("missing closing parenthesis")
            self._take()
            return node
        if (low in ("1", "all", "any")) and self._peek() and self._peek().lower() == "of":
            self._take()
            pattern = self._take()
            matched = [n for n in self.names if fnmatch.fnmatchcase(n, pattern)]
            if not matched:
                raise RuleError(f"pattern {pattern!r} matches no selection")
            return ("all" if low == "all" else "any", matched)
        if tok in ("and", "or", ")", "of"):
            raise RuleError(f"unexpected {tok!r} in condition")
        if tok not in self.names:
            raise RuleError(f"condition references unknown selection {tok!r}")
        return ("sel", tok)

    def eval(self, hits: dict[str, bool], node: Any = None) -> bool:
        node = self.tree if node is None else node
        kind = node[0]
        if kind == "sel":
            return hits[node[1]]
        if kind == "not":
            return not self.eval(hits, node[1])
        if kind == "and":
            return self.eval(hits, node[1]) and self.eval(hits, node[2])
        if kind == "or":
            return self.eval(hits, node[1]) or self.eval(hits, node[2])
        if kind == "all":
            return all(hits[n] for n in node[1])
        return any(hits[n] for n in node[1])


# ---------------------------------------------------------------- rules


def parse_timeframe(text: str | int) -> timedelta:
    if isinstance(text, int):
        return timedelta(seconds=text)
    m = re.fullmatch(r"\s*(\d+)\s*([smhd])\s*", str(text))
    if not m:
        raise RuleError(f"bad timeframe {text!r}; use e.g. 30s, 10m, 2h, 1d")
    n, unit = int(m.group(1)), m.group(2)
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]: n})


@dataclass
class Aggregate:
    timeframe: timedelta
    group_by: list[str]
    threshold: int
    count_distinct: str | None = None


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    attack: str
    description: str
    falsepositives: list[str]
    selections: dict[str, list[Matcher]]
    condition: _Cond
    condition_text: str
    aggregate: Aggregate | None = None
    origin: str = ""

    def matches(self, event: Event) -> bool:
        hits = {n: all(m.match(event) for m in ms) for n, ms in self.selections.items()}
        return self.condition.eval(hits)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": self.id, "title": self.title, "severity": self.severity,
            "attack": self.attack, "description": self.description,
            "falsepositives": self.falsepositives, "condition": self.condition_text,
            "selections": sorted(self.selections), "origin": self.origin,
        }
        if self.aggregate:
            a = self.aggregate
            d["aggregate"] = {"timeframe_seconds": int(a.timeframe.total_seconds()),
                              "group_by": a.group_by, "threshold": a.threshold,
                              "count_distinct": a.count_distinct}
        return d


def build_rule(raw: dict[str, Any], origin: str = "") -> Rule:
    if not isinstance(raw, dict):
        raise RuleError("rule must be a table/object")
    for key in ("id", "title", "severity", "condition", "selections"):
        if key not in raw:
            raise RuleError(f"rule {raw.get('id', '?')}: missing {key!r}")
    rid = str(raw["id"])
    sev = str(raw["severity"]).lower()
    if sev not in SEVERITY_ORDER:
        raise RuleError(f"rule {rid}: severity must be one of {sorted(SEVERITY_ORDER)}")
    sels = raw["selections"]
    if not isinstance(sels, dict) or not sels:
        raise RuleError(f"rule {rid}: selections must be a non-empty table")
    try:
        selections = {name: _parse_matchers(name, s) for name, s in sels.items()}
        cond = _Cond(str(raw["condition"]), list(selections))
    except RuleError as exc:
        raise RuleError(f"rule {rid}: {exc}") from exc
    agg = None
    if "aggregate" in raw:
        a = raw["aggregate"]
        try:
            threshold = int(a["threshold"])
            if threshold < 1:
                raise RuleError("threshold must be at least 1")
            agg = Aggregate(parse_timeframe(a["timeframe"]), list(a.get("group_by", [])),
                            threshold, a.get("count_distinct"))
        except (KeyError, TypeError, ValueError) as exc:
            raise RuleError(f"rule {rid}: bad aggregate: {exc}") from exc
    fps = raw.get("falsepositives", [])
    return Rule(rid, str(raw["title"]), sev, str(raw.get("attack", "")),
                str(raw.get("description", "")), [str(x) for x in fps], selections, cond,
                str(raw["condition"]), agg, origin)


def load_rules_text(text: str, fmt: str, origin: str = "") -> list[Rule]:
    try:
        doc = tomllib.loads(text) if fmt == "toml" else json.loads(text)
    except (tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise RuleError(f"{origin or 'rules'}: cannot parse {fmt}: {exc}") from exc
    raws = doc.get("rules") if isinstance(doc, dict) else doc
    if not isinstance(raws, list):
        raise RuleError(f"{origin or 'rules'}: expected a 'rules' list")
    rules = [build_rule(r, origin) for r in raws]
    seen: set[str] = set()
    for r in rules:
        if r.id in seen:
            raise RuleError(f"duplicate rule id {r.id}")
        seen.add(r.id)
    return rules


def load_rules_file(path: str | Path) -> list[Rule]:
    p = Path(path)
    fmt = "json" if p.suffix.lower() == ".json" else "toml"
    return load_rules_text(p.read_text(encoding="utf-8"), fmt, origin=str(p))


def builtin_rules() -> list[Rule]:
    text = resources.files("win_evtx_lite").joinpath("rules/builtin.toml").read_text("utf-8")
    return load_rules_text(text, "toml", origin="builtin")


# ---------------------------------------------------------------- evaluation


def _explain(rule: Rule, events: list[Event]) -> str:
    e = events[0]
    bits = [rule.description.strip()]
    who = ", ".join(sorted({x.user for x in events if x.user})[:5])
    where = ", ".join(sorted({x.computer for x in events if x.computer})[:3])
    if rule.aggregate:
        a = rule.aggregate
        what = f"distinct {a.count_distinct}" if a.count_distinct else "events"
        bits.append(f"{len(events)} matching events; threshold {a.threshold} {what} within "
                    f"{int(a.timeframe.total_seconds() // 60)} min.")
    else:
        bits.append(f"{e.label} on {e.computer or 'unknown host'}.")
    if who:
        bits.append(f"Accounts: {who}.")
    if where and rule.aggregate:
        bits.append(f"Hosts: {where}.")
    return " ".join(b for b in bits if b)


def _finding(rule: Rule, events: list[Event]) -> Finding:
    return Finding(rule.id, rule.title, rule.severity, rule.attack, _explain(rule, events),
                   list(rule.falsepositives), events)


def _aggregate(rule: Rule, matched: list[Event]) -> list[Finding]:
    agg = rule.aggregate
    assert agg is not None
    groups: dict[tuple[str, ...], list[Event]] = {}
    for e in matched:
        groups.setdefault(tuple(e.get(f).lower() for f in agg.group_by), []).append(e)
    findings = []
    for evs in groups.values():
        evs.sort(key=lambda x: x.time)
        flagged: list[list[Event]] = []
        start = 0
        for end, ev in enumerate(evs):
            while ev.time - evs[start].time > agg.timeframe:
                start += 1
            window = evs[start:end + 1]
            size = (len({w.get(agg.count_distinct).lower() for w in window})
                    if agg.count_distinct else len(window))
            if size >= agg.threshold:
                # merge overlapping windows into one finding per burst
                if flagged and window[0].time <= flagged[-1][-1].time:
                    ids = {id(x) for x in flagged[-1]}
                    flagged[-1].extend(w for w in window if id(w) not in ids)
                else:
                    flagged.append(list(window))
        findings += [_finding(rule, sorted(f, key=lambda x: x.time)) for f in flagged]
    return findings


def run_rules(rules: list[Rule], events: list[Event]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        matched = [e for e in events if rule.matches(e)]
        if rule.aggregate:
            findings += _aggregate(rule, matched)
        else:
            findings += [_finding(rule, [e]) for e in matched]
    return findings
