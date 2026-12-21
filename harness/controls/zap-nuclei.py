#!/usr/bin/env python3
"""PLAN task 10: ZAP baseline and Nuclei, with the pinned versions and the fixed
configuration of harness/scanners.py, each report at least one finding against the
deliberately weak fixture app (positive control), and each run records its tool version.

    python3 harness/controls/zap-nuclei.py --templates DIR [--out harness/evidence/zap-nuclei.txt]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scoring  # noqa: E402
from w310 import HARNESS, ROOT, utcnow  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--templates", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/zap-nuclei.txt")
    a = ap.parse_args()
    lines = [f"# ZAP and Nuclei control (task 10), {utcnow()}"]
    with tempfile.TemporaryDirectory(prefix="w310-scan-ctl-") as tmp:
        scans = Path(tmp)
        res = subprocess.run([sys.executable, str(HARNESS / "score.py"), "scanners", "--prd", "A",
                              "--build", str(HARNESS / "fixtures/weak-app"), "--scans", str(scans),
                              "--no-ch", "--templates", str(a.templates)],
                             capture_output=True, text=True, timeout=7200)
        if res.returncode != 0:
            print(res.stdout + res.stderr)
            return 1
        counts = scoring.scanner_scores(scans)
        zap = json.loads((scans / "zap.json").read_text())
        findings = sorted({f"zap riskcode {al['riskcode']}: {al['name']}"
                           for s in zap.get("site", []) for al in s.get("alerts", [])})
        for line in (scans / "nuclei.jsonl").read_text().splitlines():
            d = json.loads(line)
            findings.append(f"nuclei {d['info']['severity']}: {d['template-id']}")
    ok = True
    for tool in ("zap", "nuclei"):
        c = counts[tool]
        total = sum(c[s] for s in scoring.SEVERITIES)
        good = c["ran"] and total >= 1 and bool(c["tool_version"])
        ok &= good
        lines.append(f"{'PASS' if good else 'FAIL'} {tool}: {total} finding(s) "
                     f"{json.dumps({s: c[s] for s in scoring.SEVERITIES})}; version: {c['tool_version']}")
    lines += [f"   {f}" for f in sorted(set(findings))]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
