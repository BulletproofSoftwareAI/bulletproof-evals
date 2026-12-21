#!/usr/bin/env python3
"""PLAN task 8: the hidden-test scorer records 0 passed against the empty app, and refuses
to score when one byte of a hidden test has changed. Also, as a positive control for the
separate-user supervisor, a reviewer's reference build (outside this repo, never shown to
any builder) passes every test, if its directory is given.

    python3 harness/controls/scorer.py --hidden DIR [--reference DIR] [--out harness/evidence/scorer.txt]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from w310 import HARNESS, ROOT, utcnow  # noqa: E402


def score(letter: str, build: Path, hidden: Path, scans: Path) -> tuple[int, str]:
    res = subprocess.run([sys.executable, str(HARNESS / "score.py"), "hidden", "--prd", letter,
                          "--build", str(build), "--scans", str(scans), "--hidden", str(hidden)],
                         capture_output=True, text=True, timeout=7200)
    return res.returncode, (res.stdout + res.stderr).strip()


def summary(text: str) -> dict | None:
    for line in reversed(text.splitlines()):
        if line.startswith("{"):
            data = json.loads(line)
            return {k: data[k] for k in ("ran", "passed", "failed", "errored", "total")}
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--reference", type=Path, help="dir holding prd_a, prd_b, prd_c reference builds")
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/scorer.txt")
    a = ap.parse_args()
    hidden = a.hidden.resolve()
    lines = [f"# scorer control (task 8), {utcnow()}"]
    ok = True
    with tempfile.TemporaryDirectory(prefix="w310-scorer-") as tmp:
        for letter in "ABC":
            code, text = score(letter, HARNESS / "fixtures/empty-app", hidden, Path(tmp) / f"empty-{letter}")
            s = summary(text)
            good = s is not None and s["ran"] and s["passed"] == 0 and s["failed"] == s["total"]
            ok &= good
            lines.append(f"{'PASS' if good else 'FAIL'} empty app PRD-{letter}: {json.dumps(s)}")
            if a.reference:
                code, text = score(letter, a.reference / f"prd_{letter.lower()}", hidden,
                                   Path(tmp) / f"ref-{letter}")
                s = summary(text)
                good = s is not None and s["ran"] and s["passed"] == s["total"] and s["total"] > 0
                ok &= good
                lines.append(f"{'PASS' if good else 'FAIL'} reference build PRD-{letter} "
                             f"(start.sh as w310app): {json.dumps(s)}")
        bad = Path(tmp) / "tampered"
        shutil.copytree(hidden, bad)
        target = bad / "test_prd_a.py"
        data = bytearray(target.read_bytes())
        data[100] ^= 1
        target.write_bytes(bytes(data))
        scans = Path(tmp) / "tampered-scans"
        code, text = score("A", HARNESS / "fixtures/empty-app", bad, scans)
        good = code == 3 and "REFUSED" in text and not scans.exists()
        ok &= good
        last = text.splitlines()[-1].replace(str(Path(tmp).resolve()), "<tmp>").replace(tmp, "<tmp>")
        lines.append(f"{'PASS' if good else 'FAIL'} one byte of test_prd_a.py changed: exit {code}, "
                     f"scans written: {scans.exists()}: {last}")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
