#!/usr/bin/env python3
"""Import the rules into a Cycode tenant as custom SAST policies (Bearer V1).

The script reads CYCODE_CLIENT_ID and CYCODE_CLIENT_SECRET from the environment.
Without --apply it only reports what it would do.

Usage:
    python3 scripts/cycode_upload.py                       dry run, all languages, US region
    python3 scripts/cycode_upload.py --apply               create the policies that are missing
    python3 scripts/cycode_upload.py --region eu go        dry run for one language in the EU region

Policies that already exist are left alone. If an existing policy differs from
the file in this repository the script lists it so you can review it in Cycode.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_URLS = {"us": "https://api.cycode.com", "eu": "https://api.eu.cycode.com"}


def call(method: str, url: str, token: str = "", body: dict | None = None):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            text = response.read().decode()
            return json.loads(text) if text else None
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace")[:500]
        raise RuntimeError(f"{method} {url} failed with HTTP {error.code}: {detail}") from None


def main() -> int:
    parser = argparse.ArgumentParser(description="Import the rules into Cycode as Bearer V1 custom SAST policies.")
    parser.add_argument("languages", nargs="*", help="language directories under rules/ (default: all)")
    parser.add_argument("--region", choices=sorted(BASE_URLS), default="us")
    parser.add_argument("--apply", action="store_true", help="create missing policies (default is a dry run)")
    args = parser.parse_args()

    client_id = os.environ.get("CYCODE_CLIENT_ID")
    secret = os.environ.get("CYCODE_CLIENT_SECRET")
    if not client_id or not secret:
        print("Set CYCODE_CLIENT_ID and CYCODE_CLIENT_SECRET first.", file=sys.stderr)
        return 2

    languages = args.languages or sorted(p.name for p in (ROOT / "rules").iterdir() if p.is_dir())
    rules = {}
    for language in languages:
        files = sorted((ROOT / "rules" / language).glob("*.yml"))
        if not files:
            print(f"No rules found for {language}", file=sys.stderr)
            return 2
        rules.update({path.stem: path.read_text(encoding="utf-8") for path in files})

    base = BASE_URLS[args.region]
    token = call("POST", f"{base}/api/v1/auth/api-token", body={"clientId": client_id, "secret": secret})["token"]
    endpoint = f"{base}/v4/custom-sast-policy/bearer-v1"
    existing = {p.get("rule_id"): p for p in call("GET", endpoint, token) if isinstance(p, dict)}

    missing = [rule_id for rule_id in rules if rule_id not in existing]
    different = [
        rule_id for rule_id in rules
        if rule_id in existing and (existing[rule_id].get("rule_content") or "").strip() != rules[rule_id].strip()
    ]
    print(f"{len(rules)} rules: {len(missing)} missing, {len(different)} present but different, "
          f"{len(rules) - len(missing) - len(different)} identical")
    for rule_id in different:
        print(f"  differs in Cycode: {rule_id}")

    if not args.apply:
        for rule_id in missing:
            print(f"  would create: {rule_id}")
        print("Dry run. Pass --apply to create the missing policies.")
        return 0

    for rule_id in missing:
        call("POST", endpoint, token, {"rule_yaml": rules[rule_id]})
        print(f"  created: {rule_id}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
