# Usage

## Command line

```bash
bearer scan /path/to/your/code --external-rule-dir /path/to/pqc-rules/rules --disable-default-rules
```

| Goal | Add to the command |
| --- | --- |
| Only the most urgent findings | `--severity high` |
| A report file | `--format sarif --output pqc.sarif` (also `json`, `html`) |
| Never fail the build, just report | `--exit-code 0` |
| Fail the build only on high severity | `--fail-on-severity high` |
| Include test code, which Bearer skips by default | `--skip-test=false` |
| Run one rule | `--only-rule go_pqc_key_agreement` |
| Skip a noisy rule | `--skip-rule go_pqc_key_generation` |
| Also run Bearer's general security rules | remove `--disable-default-rules` |

To hide a finding you have reviewed, run `bearer ignore add <fingerprint>`. The fingerprint is printed with each
finding.

## Docker

```bash
docker run --rm -v /path/to/your/code:/tmp/scan -v /path/to/pqc-rules/rules:/tmp/rules bearer/bearer:latest-amd64 scan /tmp/scan --external-rule-dir /tmp/rules --disable-default-rules
```

## CI

Start in report-only mode (`--exit-code 0`) so the first run gives you an inventory, not a red build. Once the high
severity findings are triaged, replace it with `--fail-on-severity high`.

```yaml
# GitHub Actions
jobs:
  pqc-readiness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: <owner>/<this repository>
          path: pqc-rules
      - name: Install Bearer
        run: curl -sfL https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh | sh -s -- -b /usr/local/bin
      - name: Scan
        run: >
          bearer scan . --external-rule-dir pqc-rules/rules --disable-default-rules
          --skip-path pqc-rules --format sarif --output pqc.sarif --exit-code 0
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pqc.sarif
```

## Cycode

Each file under `rules/` is a self-contained Bearer V1 rule with no imports, so it can be added as a custom SAST
policy as it is. To add them in bulk:

```bash
export CYCODE_CLIENT_ID=...
export CYCODE_CLIENT_SECRET=...
python3 scripts/cycode_upload.py --region us          # dry run, lists what would be created
python3 scripts/cycode_upload.py --region us --apply  # creates the missing policies
```

The script creates policies that do not exist yet and never changes existing ones. Pass language names to limit
it, for example `python3 scripts/cycode_upload.py go python`. Rule ids all start with `<language>_pqc_`.

## Limits

- The rules match algorithm names written in the code. If the algorithm comes from configuration or a variable,
  the call is not reported.
- Some calls do not show the key type. Where a rule cannot tell a classical key from a post-quantum one it stays
  silent, so a manual review can still find more.
- A few library function names are shared with unrelated code. [RULES.md](RULES.md) says exactly what each rule
  matches. If a rule is noisy in your codebase, skip it and open an issue.
