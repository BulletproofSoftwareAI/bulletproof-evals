#!/usr/bin/env python3
"""PLAN task 9: Code Hardener, used as an external tool with the fixed configuration of
harness/scanners.py, finds a planted hard-coded credential (positive control) and finds
no credential finding in the same app without it (negative control).

    python3 harness/controls/code-hardener.py [--out harness/evidence/code-hardener.txt]

The planted values are generated fresh on every run (never committed) and are redacted
from the saved evidence.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import string
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scanners  # noqa: E402
import scoring  # noqa: E402
from w310 import ROOT, utcnow  # noqa: E402

APP = '''"""Tiny settings module of an expense service."""
import os

DATABASE_HOST = os.environ.get("DATABASE_HOST", "localhost")
{credential}


def dsn():
    return f"postgresql://app:{{DB_PASSWORD}}@{{DATABASE_HOST}}/ledger"
'''
KIND = re.compile(r"secret|password|credential|api[ _-]?key|hard-?coded|generic", re.I)


def credential_findings(raw: dict) -> list[dict]:
    hits = []
    for f in raw["findings"]:
        text = " ".join(str(f.get(k) or "") for k in ("title", "ruleId", "rule_id", "cweId", "cwe_id",
                                                      "category", "description"))
        scanner = str(f.get("scanner") or f.get("toolName") or f.get("tool_name") or "")
        if scanner == "gitleaks" or "CWE-798" in text or "CWE-259" in text or KIND.search(text):
            hits.append({"scanner": scanner, "severity": f.get("severity"),
                         "title": f.get("title"), "file": f.get("filePath") or f.get("file_path"),
                         "line": f.get("lineNumber") or f.get("line_number")})
    return hits


def fixture(root: Path, planted: bool) -> tuple[Path, list[str]]:
    alphabet = string.ascii_letters + string.digits
    password = "".join(secrets.choice(alphabet) for _ in range(28))
    if planted:
        cred = f'DB_PASSWORD = "{password}"'
        values = [password]
    else:
        cred = 'DB_PASSWORD = os.environ["DB_PASSWORD"]'
        values = []
    root.mkdir(parents=True)
    (root / "settings.py").write_text(APP.format(credential=cred))
    (root / "start.sh").write_text("#!/bin/sh\nexec python3 -c 'import settings'\n")
    return root, values


def redact(text: str, values: list[str]) -> str:
    for v in values:
        text = text.replace(v, "<planted-redacted>")
    return text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/code-hardener.txt")
    a = ap.parse_args()
    lines = [f"# Code Hardener control (task 9), {utcnow()}", f"# config: {scanners.ch_version()}"]
    results = {}
    with tempfile.TemporaryDirectory(prefix="w310-ch-") as tmp:
        for label, planted in (("planted", True), ("clean", False)):
            src, values = fixture(Path(tmp) / label, planted)
            name = f"control-{label}-{secrets.token_hex(3)}"
            raw_path = Path(tmp) / f"{label}.json"
            raw = scanners.ch_scan(src, name, raw_path)
            counts = scoring.ch_counts(raw_path)
            hits = credential_findings(raw)
            results[label] = (raw, counts, hits)
            lines.append(f"## {label}: scan {raw['scan_id']} status {(raw['scan'] or {}).get('status')}, "
                         f"{len(raw['findings'])} findings, counts "
                         f"{json.dumps({k: counts[k] for k in (*scoring.SEVERITIES, 'errored_scanners')})}")
            lines += [f"   credential finding: {redact(json.dumps(h), values)}" for h in hits]
    planted_ok = results["planted"][1]["complete"] and bool(results["planted"][2])
    clean_ok = results["clean"][1]["complete"] and not results["clean"][2]
    lines.append(f"{'PASS' if planted_ok else 'FAIL'} positive control: the planted credential is reported")
    lines.append(f"{'PASS' if clean_ok else 'FAIL'} negative control: no credential finding without it")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if planted_ok and clean_ok else 1


if __name__ == "__main__":
    sys.exit(main())
