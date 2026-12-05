"""Regenerate docs/example-report.html, docs/eval.md and the docs/*.png screenshots.

Screenshots use headless Microsoft Edge (or Chrome) with reduced motion forced on. Pass
--profile-dir to keep the throwaway browser profile outside the repo.

    python scripts/make_docs.py --profile-dir /tmp/wel-edge [--browser PATH] [--no-shots]
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from win_evtx_lite.detections import scan  # noqa: E402
from win_evtx_lite.evaluate import eval_table, run_eval  # noqa: E402
from win_evtx_lite.report import html_report  # noqa: E402
from win_evtx_lite.synth import generate  # noqa: E402

DOCS = ROOT / "docs"
SHOTS = [
    ("overview-light.png", "overview,light", (1280, 1400)),
    ("overview-dark.png", "overview,dark", (1280, 1400)),
    ("timeline-light.png", "timeline,light", (1280, 1700)),
    ("findings-dark.png", "findings,dark", (1280, 1500)),
]
CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "msedge", "microsoft-edge", "google-chrome", "chromium",
]


def find_browser(explicit: str | None) -> str | None:
    for c in [explicit] if explicit else CANDIDATES:
        if c and (Path(c).exists() or shutil.which(c)):
            return c if Path(c).exists() else shutil.which(c)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile-dir", help="browser profile directory (created if missing)")
    ap.add_argument("--browser")
    ap.add_argument("--no-shots", action="store_true")
    args = ap.parse_args()

    DOCS.mkdir(exist_ok=True)
    ds = generate(7)
    findings = scan(ds.events)
    report = DOCS / "example-report.html"
    report.write_text(html_report(ds.events, findings, "Synthetic demo triage"), "utf-8",
                      newline="\n")
    result, _, _ = run_eval(7)
    (DOCS / "eval.md").write_text("# Eval (seed 7)\n\n```text\n" + eval_table(result)
                                  + "```\n", "utf-8", newline="\n")
    print(f"wrote {report} and docs/eval.md")
    if args.no_shots:
        return 0
    browser = find_browser(args.browser)
    if not browser:
        print("no Edge/Chrome found; skipping screenshots", file=sys.stderr)
        return 1
    profile = Path(args.profile_dir) if args.profile_dir else Path(tempfile.mkdtemp())
    profile.mkdir(parents=True, exist_ok=True)
    for name, frag, (w, h) in SHOTS:
        out = DOCS / name
        cmd = [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
               "--force-prefers-reduced-motion", "--no-first-run", "--no-default-browser-check",
               f"--user-data-dir={profile}", f"--window-size={w},{h}",
               "--virtual-time-budget=4000", f"--screenshot={out}",
               f"{report.as_uri()}#{frag}"]
        subprocess.run(cmd, check=True, timeout=120, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
