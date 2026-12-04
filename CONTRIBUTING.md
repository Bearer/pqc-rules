# Contributing

Fixes for false positives, more libraries and more languages are welcome.

## How the rules are built

The files in `rules/` are generated. Do not edit them by hand.

- `tools/spec/<language>.py` holds the patterns and code examples for one language.
- `tools/families.py` holds the text shared by all languages for each kind of finding.
- `tools/build.py` writes `rules/`, `docs/RULES.md` and `mapping.csv`.

All rules are Bearer V1 rules (`patterns`, `filters`, `auxiliary`). Each file must work on its own, so no `imports`.

## Changing or adding a rule

1. Edit the spec file for the language.
2. Add fixture lines under `tests/<language>/<rule id>/`. Put a comment containing `bearer:expected <rule id>` on the
   line above every line that must be reported. Add nearby lines that must not be reported too.
3. Build and test:

```bash
python3 tools/build.py
```

```bash
python3 scripts/run_tests.py
```

The test fails on a missed line, on a finding with no marker and on a line reported twice. Set `BEARER_BIN` to test
with a specific Bearer binary. Both scripts need only Python 3.

## Writing style

Write for a developer who is not a cryptographer. Short sentences, plain words, and a code example for both the
problem and the fix. Only show a replacement API you have checked against the library's documentation.
