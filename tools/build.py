#!/usr/bin/env python3
"""Generate rules/ and the rule reference from tools/spec/ and tools/families.py.

Usage:
    python3 tools/build.py            write rules/, docs/RULES.md and mapping.csv
    python3 tools/build.py go ruby    rebuild only rules/go and rules/ruby
    python3 tools/build.py --check    fail if the generated files are out of date

No third-party packages are needed.
"""

import csv
import io
import json
import re
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from families import FAMILIES, FRAMEWORKS  # noqa: E402

# Languages the open source Bearer CLI can scan. The others need the Cycode engine.
OPEN_SOURCE = {"go", "java", "javascript", "php", "python", "ruby"}
FENCE = {}
BANNED = {"—": "em dash", "–": "en dash", "\t": "tab"}


def indent(text: str, spaces: int) -> str:
    pad = " " * spaces
    return "\n".join(pad + line if line.strip() else "" for line in text.splitlines())


def code_block(code: str, fence: str) -> str:
    return indent(f"```{fence}\n{code.strip(chr(10))}\n```", 2)


def bullets(items, code, fence):
    out = []
    for i, item in enumerate(items):
        out.append(f"- {item}")
        if i == 0 and code and code.strip():
            out.append(code_block(code, fence))
        out.append("")
    return "\n".join(out).rstrip()


def compliance(family: dict) -> dict:
    """Framework name to the controls this family supports."""
    specific = family.get("frameworks", {})
    out = {}
    for key, name in FRAMEWORKS.items():
        controls = specific.get(key)
        if controls:
            out[key] = f"{name} ({', '.join(controls)})"
        elif key in ("owasp_top10", "iso_27001", "nis2"):
            out[key] = name
    return out


def compliance_line(family: dict) -> str:
    return "Also supports: " + "; ".join(compliance(family).values()) + "."


def render(lang: dict, family_key: str, spec: dict) -> tuple[str, dict]:
    family = FAMILIES[family_key]
    token = lang["language"]
    rule_id = f"{token}_pqc_{family_key}"
    fence = FENCE.get(token, token)
    title = f"{family['title']} ({lang['name']})"
    description = family["description"]
    if spec.get("detects"):
        description += f" This rule matches {spec['detects'].rstrip('.')}."

    do = bullets(family["do"], spec.get("good", ""), fence)
    dont = bullets(family["dont"], spec.get("bad", ""), fence)
    note = "\n\n".join(n.strip() for n in (family.get("note", ""), spec.get("note", "")) if n.strip())
    refs = list(family["references"]) + list(spec.get("references", []))
    ref_lines = "\n".join(f"- {r}" for r in refs)
    mapping = "\n".join(f"- {m}" for m in family["mapping"] + [compliance_line(family)])

    remediation = "\n\n".join(
        part
        for part in [
            "## Description",
            description,
            "## Remediations",
            do,
            dont,
            note,
            "## Standards mapping",
            mapping,
            "## References",
            ref_lines,
        ]
        if part
    )
    guidelines = "\n\n".join(
        part
        for part in [
            "### ✅ Do",
            "---",
            do,
            "### ❌ Don't",
            "---",
            dont,
            "### \U0001f4cb References",
            "---",
            ref_lines,
        ]
        if part
    )

    patterns = spec["rule"].strip("\n").replace("__ID__", rule_id)
    cwe = "\n".join(f"    - {c}" for c in family["cwe"])
    text = "\n".join(
        [
            f"# {title}",
            f"# Generated from tools/spec/{token}.py by tools/build.py. Edit the spec, not this file.",
            "type: risk",
            patterns,
            "languages:",
            f"  - {token}",
            f"severity: {family['severity']}",
            "metadata:",
            f"  id: {rule_id}",
            f"  description: {json.dumps(title)}",
            f"  display_name: {json.dumps(title)}",
            "  cwe_id:",
            cwe,
            "  deprecated: false",
            "  hidden: false",
            "  remediable: true",
            f"  long_description: {json.dumps(description, ensure_ascii=False)}",
            "  remediation_message: |-",
            indent(remediation, 4),
            "  guidelines: |-",
            indent(guidelines, 4),
            "",
        ]
    )
    row = {
        "rule_id": rule_id,
        "language": lang["name"],
        "family": family_key,
        "title": family["title"],
        "severity": family["severity"],
        "cwe": " ".join(f"CWE-{c}" for c in family["cwe"]),
        "nist_ir_8547": family["nist_table"],
        "replacement": family["replacement"],
        "cnsa_2_0": family["cnsa"],
        **compliance(family),
        "engine": "Bearer CLI (open source) and Cycode" if token in OPEN_SOURCE else "Cycode",
        "detects": spec.get("detects", ""),
    }
    return text, row


def check_text(name: str, text: str, problems: list) -> None:
    for char, label in BANNED.items():
        if char in text:
            problems.append(f"{name}: contains a {label}")


def check_rule(rule_id: str, text: str, problems: list) -> None:
    for aux in re.findall(r"^\s*-\s+id:\s*(\S+)", text, flags=re.M):
        if not aux.startswith(rule_id + "_"):
            problems.append(f"{rule_id}: auxiliary id {aux} must start with {rule_id}_")
    for used in re.findall(r"detection:\s*(\S+)", text):
        if used.startswith(rule_id) and not re.search(rf"-\s+id:\s*{re.escape(used)}\s*$", text, flags=re.M):
            problems.append(f"{rule_id}: detection {used} is not defined")
    if "__ID__" in text:
        problems.append(f"{rule_id}: unresolved __ID__ placeholder")


def rules_doc(rows: list) -> str:
    out = [
        "# Rule reference",
        "",
        "Generated by `tools/build.py`. One row per rule; the rule file is `rules/<language>/<rule id>.yml`.",
        "",
        "## Coverage",
        "",
        "A rule id is `<language token>_pqc_<family>`. An empty cell means the language has no API that the family could match.",
        "",
    ]
    languages = sorted({(r["language"], r["engine"]) for r in rows})
    present = {(r["language"], r["family"]) for r in rows}
    out.append("| Language | Engine | " + " | ".join(f"`{key}`" for key in FAMILIES) + " |")
    out.append("| --- | --- | " + " | ".join("---" for _ in FAMILIES) + " |")
    for language, engine in languages:
        cells = " | ".join("yes" if (language, key) in present else "" for key in FAMILIES)
        out.append(f"| {language} | {engine} | {cells} |")
    out.append("")
    for key, family in FAMILIES.items():
        members = [r for r in rows if r["family"] == key]
        if not members:
            continue
        out += [
            f"## {family['title']}",
            "",
            f"Severity: **{family['severity']}**. Priority: {family['priority']}.",
            "",
            family["description"],
            "",
            "| Rule | Language | Engine | What it matches |",
            "| --- | --- | --- | --- |",
        ]
        for r in members:
            out.append(f"| `{r['rule_id']}` | {r['language']} | {r['engine']} | {r['detects']} |")
        out += ["", "Standards mapping:", ""]
        out += [f"- {m}" for m in family["mapping"] + [compliance_line(family)]]
        out.append("")
    return "\n".join(out)


def main() -> int:
    check = "--check" in sys.argv
    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    outputs: dict[Path, str] = {}
    rows, problems = [], []

    for spec_file in sorted((ROOT / "tools/spec").glob("*.py")):
        if only and spec_file.stem not in only:
            continue
        module = runpy.run_path(str(spec_file))
        lang, rules = module["LANG"], module["RULES"]
        for family_key in FAMILIES:
            if family_key not in rules:
                continue
            text, row = render(lang, family_key, rules[family_key])
            check_text(row["rule_id"], text.replace("✅", "").replace("❌", "").replace("\U0001f4cb", ""), problems)
            check_rule(row["rule_id"], text, problems)
            tests = ROOT / "tests" / lang["language"] / row["rule_id"]
            marker = f"bearer:expected {row['rule_id']}"
            if not tests.is_dir() or not any(marker in p.read_text() for p in tests.iterdir() if p.is_file()):
                problems.append(f"{row['rule_id']}: no test file with a '{marker}' marker in {tests.relative_to(ROOT)}")
            outputs[ROOT / "rules" / lang["language"] / f"{row['rule_id']}.yml"] = text
            rows.append(row)
        unknown = set(rules) - set(FAMILIES)
        if unknown:
            problems.append(f"{spec_file.name}: unknown families {sorted(unknown)}")

    if not rows:
        problems.append("no rules found")
    elif not only:
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()), lineterminator="\n")
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda r: r["rule_id"]))
        outputs[ROOT / "mapping.csv"] = buffer.getvalue()
        outputs[ROOT / "docs" / "RULES.md"] = rules_doc(rows)

    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1

    stale = [p for p, text in outputs.items() if not p.exists() or p.read_text() != text]
    if check:
        for p in stale:
            print(f"out of date: {p.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale else 0

    expected = {p for p in outputs if p.parent.parent == ROOT / "rules"}
    for old in (ROOT / "rules").glob("*/*.yml"):
        if old not in expected and (not only or old.parent.name in only):
            old.unlink()
    for path, text in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    print(f"{len(rows)} rules in {len({r['language'] for r in rows})} languages")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
