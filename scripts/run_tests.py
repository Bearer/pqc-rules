#!/usr/bin/env python3
"""Run every rule against the fixtures in tests/ and compare with the markers.

A fixture line that should be reported is preceded by a comment containing
`bearer:expected <rule id>`. The test fails on a missed marker, on any finding
that has no marker, and on a line that one rule reports twice.

Usage:
    python3 scripts/run_tests.py                 all languages the binary supports
    python3 scripts/run_tests.py python go       selected languages
    BEARER_BIN=/path/to/bearer python3 scripts/run_tests.py

Every language here runs on the open source Bearer CLI.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = re.compile(r"bearer:expected\s+([a-z0-9_]+)")


def expected(lang_dir: Path) -> set:
    found = set()
    for path in sorted(p for p in lang_dir.rglob("*") if p.is_file()):
        lines = path.read_text().splitlines()
        pending = []
        for number, line in enumerate(lines, start=1):
            ids = MARKER.findall(line)
            if ids:
                pending += ids
                continue
            for rule_id in pending:
                found.add((rule_id, str(path.relative_to(lang_dir)), number))
            pending = []
    return found


def scan(binary: str, lang: str) -> tuple:
    lang_dir = ROOT / "tests" / lang
    command = [
        binary, "scan", str(lang_dir),
        "--disable-default-rules",
        "--external-rule-dir", str(ROOT / "rules" / lang),
        "--format", "json", "--quiet", "--force",
        "--disable-version-check", "--skip-test=false", "--exit-code", "0",
    ]
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    output = result.stdout
    if "{" not in output:
        raise RuntimeError((result.stderr + output).strip())
    report = json.loads(output[output.index("{"):])
    actual, repeated = set(), set()
    for findings in report.values():
        for f in findings:
            relative = Path(f["full_filename"]).resolve().relative_to(lang_dir.resolve())
            item = (f["id"], str(relative), f["line_number"])
            if item in actual:
                repeated.add(item)
            actual.add(item)
    return actual, repeated


def main() -> int:
    binary = os.environ.get("BEARER_BIN") or shutil.which("bearer")
    if not binary:
        print("Bearer not found. Install it or set BEARER_BIN.", file=sys.stderr)
        return 2
    wanted = sys.argv[1:] or sorted(p.name for p in (ROOT / "rules").iterdir() if p.is_dir())
    failures = 0
    for lang in wanted:
        try:
            want = expected(ROOT / "tests" / lang)
            got, repeated = scan(binary, lang)
        except RuntimeError as error:
            print(f"FAIL {lang}: {error}")
            failures += 1
            continue
        missing, extra = sorted(want - got), sorted(got - want)
        rules = len(list((ROOT / "rules" / lang).glob("*.yml")))
        if missing or extra or repeated:
            failures += 1
            print(f"FAIL {lang}: {len(missing)} missing, {len(extra)} unexpected, {len(repeated)} reported twice")
            for item in missing:
                print("  missing    %s  %s:%d" % item)
            for item in extra:
                print("  unexpected %s  %s:%d" % item)
            for item in sorted(repeated):
                print("  twice      %s  %s:%d" % item)
        else:
            print(f"PASS {lang}: {rules} rules, {len(want)} expected findings, 0 missing, 0 unexpected")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
