#!/usr/bin/env python3
"""Checks of the repository itself that need no hidden tests. Usage: python3 tests/test-repository.py

  raw       no raw answer of a run is tracked, and git ignores the folders that hold them
  manifest  the committed seal manifest agrees with itself: format, order, file count, tree hash
  syntax    every Python and shell file parses, also those that no CI test imports
  quiet     a scoring attempt needs 60% idle, is void below a median of 30%, and is repeated twice at most
  scores    security criteria never count as function criteria, and the other way round
  cases     tests/test-harness.py runs every case it defines, and names those that need the hidden tests
  packages  the packages CI installs are pinned with checksums
Exit 0 only if every check passes.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "harness"))
failures = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{f': {detail}' if detail and not ok else ''}")
    if not ok:
        failures.append(label)


def manifest():
    text = (ROOT / "sealed/MANIFEST.sha256").read_text(encoding="utf-8")
    entries = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    if "# STATUS: SEALED" not in text.splitlines():
        check("manifest: an unsealed slot lists nothing", "# STATUS: UNSEALED" in text.splitlines() and not entries)
        return
    header = dict(re.findall(r"^# ([\w-]+): (.+)$", text, re.M))
    names = [line[66:] for line in entries]
    check("manifest: every entry is a sha256 and a path",
          all(re.fullmatch(r"[0-9a-f]{64}  [^/\s][^\n]*", line) for line in entries))
    check("manifest: sorted, no path twice", names == sorted(set(names), key=str.encode))
    check("manifest: file count", header.get("files") == str(len(entries)), f"{header.get('files')} != {len(entries)}")
    tree = hashlib.sha256("".join(line + "\n" for line in entries).encode()).hexdigest()
    check("manifest: tree hash of its own entries", header.get("tree-sha256") == tree, f"computed {tree}")


def syntax():
    wrong, seen = [], 0
    for path in sorted(p for d in ("harness", "scripts", "tests") for p in (ROOT / d).rglob("*")):
        if path.suffix == ".py":
            seen += 1
            try:
                compile(path.read_bytes(), str(path), "exec")
            except (SyntaxError, ValueError) as exc:
                wrong.append(f"{path.relative_to(ROOT)}: {exc}")
        elif path.suffix == ".sh":
            seen += 1
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            if res.returncode:
                wrong.append(res.stderr.strip())
    check(f"syntax: {seen} Python and shell files parse", seen > 0 and not wrong, "; ".join(wrong))


def quiet_rule():
    import quiet

    def starts(idle):
        try:
            return quiet.wait_until_quiet(read=lambda: idle, wait=0) == idle
        except SystemExit:
            return False

    def void(*samples):
        watch = quiet.Watch(60)
        watch.samples = list(samples)
        return watch.summary()["void"]
    check("quiet: starts at 60% idle, not below", starts(60) and not starts(59.9))
    check("quiet: void below a median of 30%, or with no reading", void(29.9) and void() and not void(30))
    check("quiet: the median decides, not one low reading", not void(5, 40, 40) and void(5, 5, 90))
    check("quiet: at most two repeats", quiet.MAX_REPEATS == 2, str(quiet.MAX_REPEATS))


def two_scores():
    import scoring
    tests = {"Z-01": ["Z-01-t1"], "Z-02": ["Z-02-t1"], "Z-03": ["Z-03-t1"], "Z-S01": ["Z-S01-t1"], "Z-S02": ["Z-S02-t1"]}
    passed = {"Z-01-t1", "Z-S01-t1", "Z-S02-t1"}
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "criteria-map.json").write_text(json.dumps({"PRD-Z": tests}))
        (Path(tmp) / "hidden-tests.attempt-1.stdout.jsonl").write_text("".join(
            json.dumps({"test_id": t, "outcome": "pass" if t in passed else "fail"}) + "\n" for ts in tests.values() for t in ts))
        try:
            got = scoring.coverage("Z", Path(tmp), Path(tmp), 1, {"function": {"passed": 1}, "security": {"passed": 2}})
        except RuntimeError as exc:
            got = {"error": str(exc)}
    want = {"criteria_met": 1, "criteria_total": 3, "security_met": 2, "security_total": 2}
    check("scores: function 1 of 3 and security 2 of 2, not mixed", {k: got.get(k) for k in want} == want, str(got))


def harness_cases():
    tree = ast.parse((ROOT / "tests/test-harness.py").read_text(encoding="utf-8"))
    defined = {n.name: bool(n.args.args) for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.endswith("_case")}
    table = next(n.value for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "CASES")
    listed = [(pair.elts[0].id, pair.elts[1].value) for pair in table.elts]
    check("cases: every defined case is in CASES once, with the right mark for the hidden tests",
          sorted(listed) == sorted(defined.items()), f"differ: {sorted(set(listed) ^ set(defined.items()))}")


def packages():
    text = (ROOT / ".github/requirements-ci.txt").read_text(encoding="utf-8")
    pins = [p for p in re.sub(r"(?m)^\s*#.*$", "", text).replace("\\\n", " ").splitlines() if p.strip()]
    check("packages: every one has a version and a checksum",
          bool(pins) and all(re.match(r"[\w.-]+==[\w.]+ .*--hash=sha256:[0-9a-f]{64}", p) for p in pins), str(pins))
    installs = re.findall(r"pip install .*", (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    check("packages: CI installs only from that list, with checksums required",
          bool(installs) and all("--require-hashes" in i and "-r .github/requirements-ci.txt" in i for i in installs), str(installs))


def raw_answers():
    """Raw answers can hold credentials or private text: they stay on the operator's machine."""
    def git(*args):
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    listed = git("ls-files")
    tracked = [p for p in listed.stdout.splitlines() if re.search(r"(^|/)(scans|raw|transcripts|workspace)/", p)]
    check("raw: no raw answer is tracked", listed.returncode == 0 and "README.md" in listed.stdout and not tracked, str(tracked[:5]))
    for folder in ("scans", "raw", "transcripts", "workspace"):
        check(f"raw: {folder}/ of a run is ignored", git("check-ignore", "-q", f"runs/prd-a/plain/run-1/{folder}/x.json").returncode == 0)
    check("raw: the record of a run is not", git("check-ignore", "-q", "runs/prd-a/plain/run-1/record.json").returncode == 1)


if __name__ == "__main__":
    for run in (raw_answers, manifest, syntax, quiet_rule, two_scores, harness_cases, packages):
        run()
    print(f"{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)
