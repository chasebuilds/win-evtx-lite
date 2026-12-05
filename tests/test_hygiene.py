"""Repository hygiene checks."""

from __future__ import annotations

import tomllib
from pathlib import Path

import win_evtx_lite

ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".json", ".jsonl", ".html", ".txt",
                 ".cfg", ".ini", ".xml", ".gitignore", ".gitattributes"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "build",
             "dist", "node_modules"}


def _text_files():
    for p in ROOT.rglob("*"):
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in p.parts):
            continue
        if p.is_file() and (p.suffix in TEXT_SUFFIXES or p.name in TEXT_SUFFIXES
                            or p.name == "LICENSE"):
            yield p


def test_no_em_dash_anywhere():
    bad_char = chr(0x2014)
    offenders = [str(p.relative_to(ROOT)) for p in _text_files()
                 if bad_char in p.read_text(encoding="utf-8", errors="replace")]
    assert offenders == []


def test_version_matches_pyproject():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["version"] == win_evtx_lite.__version__
    assert meta["project"]["dependencies"] == []


def test_ci_workflow_pins_and_permissions():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in text
    assert "actions/checkout@v7" in text and "actions/setup-python@v7" in text
    assert "windows-latest" in text and '"3.14"' in text and '"3.11"' in text


def test_readme_rule_example_is_valid():
    from win_evtx_lite.rules import load_rules_text

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    block = text.split("```toml\n", 1)[1].split("```", 1)[0]
    rules = load_rules_text(block, "toml")
    assert rules[0].id == "MY-001" and rules[0].condition_text == "rdp and dc and not jump"


def test_package_imports_only_stdlib():
    import ast
    import sys

    for p in (ROOT / "src" / "win_evtx_lite").glob("*.py"):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                mods = [node.module or ""]
            else:
                continue
            for m in mods:
                assert m.split(".")[0] in sys.stdlib_module_names, f"{p.name}: {m}"
