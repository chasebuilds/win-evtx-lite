"""Command line interface: scan, timeline, pivot, rules, eval, demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detections import Options, filter_severity, scan, stateful_meta
from .evaluate import eval_table, run_eval
from .model import SEVERITY_ORDER, Event
from .parse import ParseError, load_paths, resolve_sids
from .report import FORMATS, html_report, render_events, render_findings
from .rules import Rule, RuleError, builtin_rules, load_rules_file
from .synth import generate, to_jsonl, to_xml
from .timeline import build_timeline, pivot


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _load(args) -> list[Event]:
    events = load_paths(args.inputs)
    resolve_sids(events)
    return events


def _rules(args) -> list[Rule]:
    rules = [] if getattr(args, "no_builtin", False) else builtin_rules()
    for path in getattr(args, "rules", None) or []:
        extra = load_rules_file(path)
        clash = {r.id for r in rules} & {r.id for r in extra}
        if clash:
            raise RuleError(f"{path}: rule ids already loaded: {', '.join(sorted(clash))}")
        rules += extra
    return rules


def _opts(args) -> Options:
    admins = {a.strip() for a in (args.admins or "").split(",") if a.strip()}
    return Options(baseline_hours=args.baseline_hours, admins=admins)


def _findings(args, events):
    rules = _rules(args)
    findings = scan(events, rules, _opts(args), stateful=not args.no_builtin)
    return filter_severity(findings, args.min_severity)


def cmd_scan(args) -> int:
    events = _load(args)
    findings = _findings(args, events)
    _write(render_findings(args.format, events, findings), args.output)
    if args.fail_on and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on]
                            for f in findings):
        return 1
    return 0


def cmd_timeline(args) -> int:
    events = _load(args)
    findings = _findings(args, events)
    rows = build_timeline(events, findings, only_flagged=args.only_flagged)
    lane = None if args.lane == "none" else args.lane
    _write(render_events(args.format, rows, lane, events, findings, "Timeline"), args.output)
    return 0


def cmd_pivot(args) -> int:
    if not (args.user or args.host or args.ip):
        print("pivot: give --user, --host or --ip", file=sys.stderr)
        return 2
    events = _load(args)
    findings = _findings(args, events)
    hits = pivot(events, args.user, args.host, args.ip)
    hit_ids = {id(e) for e in hits}
    rows = [r for r in build_timeline(events, findings) if id(r.event) in hit_ids]
    who = args.user or args.host or args.ip
    if args.format == "html":
        keep = [f for f in findings if any(id(e) in hit_ids for e in f.events)]
        _write(html_report(hits, keep, f"Pivot: {who}"), args.output)
    else:
        _write(render_events(args.format, rows, None, title=f"Pivot: {who}"), args.output)
    return 0


def cmd_rules(args) -> int:
    if args.check:
        for path in args.check:
            rules = load_rules_file(path)
            print(f"{path}: {len(rules)} rules OK")
        return 0
    rules = _rules(args)
    items = [r.to_dict() for r in rules] + [
        {"id": m.id, "title": m.title, "severity": m.severity, "attack": m.attack,
         "description": m.description, "falsepositives": m.falsepositives,
         "origin": "builtin (stateful, detections.py)"} for m in stateful_meta()]
    items.sort(key=lambda d: d["id"])
    if args.format == "json":
        _write(json.dumps(items, indent=2) + "\n", args.output)
    else:
        lines = [f"{d['id']:<9} {d['severity']:<8} {d['attack']:<10} {d['title']}" for d in items]
        _write("\n".join(lines) + "\n", args.output)
    return 0


def cmd_eval(args) -> int:
    result, _, _ = run_eval(args.seed, opts=Options(baseline_hours=args.baseline_hours))
    if args.format == "json":
        _write(json.dumps(result.to_dict(), indent=2) + "\n", args.output)
    else:
        _write(eval_table(result, markdown=args.format == "md"), args.output)
    return 0


def cmd_demo(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ds = generate(args.seed)
    split = len(ds.events) // 2
    (out / "security-part1.xml").write_text(to_xml(ds.events[:split]), "utf-8", newline="\n")
    (out / "security-part2.jsonl").write_text(to_jsonl(ds.events[split:]), "utf-8",
                                              newline="\n")
    events = load_paths([out / "security-part1.xml", out / "security-part2.jsonl"])
    resolve_sids(events)
    findings = scan(events, builtin_rules(), Options())
    (out / "report.html").write_text(html_report(events, findings, "Synthetic demo triage"),
                                     "utf-8", newline="\n")
    (out / "findings.md").write_text(render_findings("md", events, findings), "utf-8",
                                     newline="\n")
    print(f"demo: {len(events)} synthetic events, {len(findings)} findings -> {out}")
    for name in ("security-part1.xml", "security-part2.jsonl", "findings.md", "report.html"):
        print(f"  {out / name}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="win-evtx-lite",
        description="Triage exported Windows event data (wevtutil/Event Viewer XML or JSON).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, formats=FORMATS):
        sp.add_argument("inputs", nargs="+", help="XML/JSON/JSONL files or directories")
        sp.add_argument("-f", "--format", choices=formats, default="text")
        sp.add_argument("-o", "--output", help="write to a file instead of stdout")
        sp.add_argument("--rules", action="append", help="extra TOML/JSON rule file")
        sp.add_argument("--no-builtin", action="store_true",
                        help="only run rules given with --rules")
        sp.add_argument("--admins", help="comma-separated admin accounts (for WEL-005)")
        sp.add_argument("--baseline-hours", type=float, default=24.0,
                        help="learning window for WEL-003/WEL-005 (default 24)")
        sp.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info")

    s = sub.add_parser("scan", help="run detections and print findings")
    common(s)
    s.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                   help="exit 1 if any finding is at or above this severity")
    s.set_defaults(func=cmd_scan)

    t = sub.add_parser("timeline", help="merged timeline with swimlanes")
    common(t)
    t.add_argument("--lane", choices=["host", "account", "none"], default="host")
    t.add_argument("--only-flagged", action="store_true")
    t.set_defaults(func=cmd_timeline)

    v = sub.add_parser("pivot", help="all events naming a user, host or IP")
    common(v)
    v.add_argument("--user")
    v.add_argument("--host")
    v.add_argument("--ip")
    v.set_defaults(func=cmd_pivot)

    r = sub.add_parser("rules", help="list rules or validate rule files")
    r.add_argument("--rules", action="append", help="extra rule file to include in the list")
    r.add_argument("--no-builtin", action="store_true")
    r.add_argument("--check", nargs="+", metavar="FILE", help="validate rule files and exit")
    r.add_argument("-f", "--format", choices=["text", "json"], default="text")
    r.add_argument("-o", "--output")
    r.set_defaults(func=cmd_rules)

    e = sub.add_parser("eval", help="score detections on the seeded synthetic dataset")
    e.add_argument("--seed", type=int, default=7)
    e.add_argument("--baseline-hours", type=float, default=24.0)
    e.add_argument("-f", "--format", choices=["text", "json", "md"], default="text")
    e.add_argument("-o", "--output")
    e.set_defaults(func=cmd_eval)

    d = sub.add_parser("demo", help="write synthetic sample exports and an HTML report")
    d.add_argument("--out", default="demo-output")
    d.add_argument("--seed", type=int, default=7)
    d.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ParseError, RuleError, OSError) as exc:
        print(f"win-evtx-lite: error: {exc}", file=sys.stderr)
        return 2
