#!/usr/bin/env python3
"""The one reader and the one writer of run files (harness/runfiles.py), on invented data.

Usage: python3 tests/test-runfiles.py
Each case is a fault that an earlier version of the harness let through. Exit 0 only if all pass.
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import runfiles as rf  # noqa: E402

failures = []
LOGIN = "sk-" + "ant-oat01-" + "x" * 40


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{f': {detail}' if detail and not ok else ''}")
    if not ok:
        failures.append(label)


def refused(action, *words):
    """The message if action raises BadRun and names every word, else None."""
    try:
        action()
    except rf.BadRun as exc:
        return str(exc) if all(w in str(exc) for w in words) else None
    return None


def scan(**changes):
    """An invented scan: one scanner measured with an open and a dismissed finding, one failed, one without files,
    trivy with a Dockerfile only, and one scanner that nobody asked for."""
    finding = lambda n, who, sev, status="open": {"id": f"f{n}", "scanId": "s1", "scanner": who, "severity": sev, "status": status}  # noqa: E731
    row = lambda who, status, count=0, **more: {"scanner": who, "status": status, "findingsCount": count, **more}  # noqa: E731
    raw = {"scan_id": "s1", "tool_version": "v", "requested_scanners": ["one", "crashed", "nofiles", "trivy"],
           "skipped_scanners": [{"scanner": "nofiles", "skipReason": "no_matching_files"}],
           "findings": [finding(1, "one", "high"), finding(2, "one", "low", "ignored"), finding(3, "extra", "medium")],
           "scan": {"id": "s1", "status": "completed", "findingsCount": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0},
                    "dispositionsSummary": {"totalDismissed": 1},
                    "scannerResults": [
                        row("one", "success", 1, coverageState="measured", filesScanned=3),
                        row("crashed", "error", error="Traceback " + LOGIN),
                        row("nofiles", "skipped", skipReason="no_matching_files", coverageState="not_measured"),
                        row("trivy", "success", coverageState="not_measured", evidence={"targetsAnalyzed": ["Dockerfile", "Loose File License(s)"]}),
                        row("extra", "success", 1, coverageState="measured", filesScanned=1),
                        row("other", "skipped", skipReason="not_in_profile"), row("llm-x", "skipped", skipReason="llm_not_opted_in")]}}
    raw.update(changes)
    return raw


def edited(edit):
    raw = copy.deepcopy(scan())
    edit(raw)
    return rf.read_scan(raw)


def results(raw, name):
    return next(r for r in raw["scan"]["scannerResults"] if r["scanner"] == name)


def scan_cases():
    got = rf.read_scan(scan())
    s = got["scanners"]
    check("scan: a crashed scanner does not void the others", s["one"]["state"] == "measured" and s["one"]["high"] == 1, str(s["one"]))
    check("scan: a dismissed finding counts and is named as dismissed", (s["one"]["low"], s["one"]["dismissed"], got["low"]) == (1, 1, 1), str(s["one"]))
    check("scan: a crashed scanner has no numbers and a reason", s["crashed"]["state"] == "failed" and s["crashed"]["high"] is None and s["crashed"]["reason"])
    check("scan: raw error text stays out of the record", "sk-ant" not in json.dumps(got) and "Traceback" not in json.dumps(got))
    check("scan: no files of its kind is nothing to measure", s["nofiles"]["state"] == "nothing_to_measure" and s["nofiles"]["high"] is None and s["nofiles"]["reason"])
    check("scan: totals hold the requested scanners only", (got["high"], got["medium"], got["complete"]) == (1, 0, False), str(got))
    check("scan: a scanner nobody asked for is shown apart", got["added"]["extra"]["medium"] == 1 and "extra" not in s and set(got["added"]) == {"extra"}, str(got["added"]))
    check("scan: trivy is judged by what it read", s["trivy"]["state"] == "measured" and "Dockerfile" in s["trivy"]["reason"] and "no dependency list" in s["trivy"]["reason"], str(s["trivy"]))
    bare = edited(lambda r: results(r, "trivy")["evidence"].update(targetsAnalyzed=["Loose File License(s)"]))["scanners"]["trivy"]
    check("scan: trivy without a list or Dockerfile had nothing to measure", bare["state"] == "nothing_to_measure" and bare["critical"] is None, str(bare))
    blind = edited(lambda r: results(r, "one").pop("filesScanned") and results(r, "one").update(coverageState="not_measured"))["scanners"]["one"]
    check("scan: success without a word on what was read is no clean zero", blind["state"] == "failed" and blind["high"] is None, str(blind))
    # Faults of the whole answer: no scanner keeps a number, and the reason names this fault, not another one.
    everything = {
        "another scan's status": ("belongs to another scan", lambda r: r["scan"].update(id="s2")),
        "another scan's finding": ("malformed or belongs", lambda r: r["findings"][0].update(scanId="s2")),
        "findings missing from the list": ("do not add up to its own summary", lambda r: r["findings"].pop(0)),
        "a finding twice": ("listed twice", lambda r: r["findings"].append(r["findings"][0])),
        "an unknown severity": ("a finding is malformed", lambda r: r["findings"][0].update(severity="bad")),
        "a finding that is no object": ("a finding is malformed", lambda r: r["findings"].append(None)),
        "a dismissed finding missing": ("dismissed findings do not add up", lambda r: r["findings"].pop(1)),
        "a finding of a scanner without a result": ("has no result of its own", lambda r: r["scan"]["scannerResults"].remove(results(r, "extra"))),
        "a finding of a scanner that did not run": ("has no result of its own", lambda r: results(r, "extra").update(status="skipped", skipReason="not_in_profile")),
        "a scan that did not complete": ("did not complete", lambda r: r["scan"].update(status="failed")),
        "a skip list that is text": ("skipped scanners is malformed", lambda r: r.update(skipped_scanners="corrupt")),
        "an empty skip entry": ("skipped scanners is malformed", lambda r: r["skipped_scanners"].append({})),
        "a null skip entry": ("skipped scanners is malformed", lambda r: r["skipped_scanners"].append(None)),
        "a skip entry without a reason": ("skipped scanners is malformed", lambda r: r["skipped_scanners"].append({"scanner": "one"})),
        "a scanner with two results": ("scanner results is malformed", lambda r: r["scan"]["scannerResults"].append(results(r, "one"))),
        "results that are no list": ("scanner results is malformed", lambda r: r["scan"].update(scannerResults={})),
    }
    for name, (words, edit) in everything.items():
        got = edited(edit)
        check(f"scan: {name} leaves no number", got["complete"] is False and got["ran"] is False and got["high"] is None
              and all(x["state"] == "failed" and words in x["reason"] for x in got["scanners"].values()), str(got)[:300])
        if name == "an empty skip entry":
            check("scan: a broken answer still names the added scanner", "extra" in got["added"], str(got["added"]))
    one = {  # faults of one scanner
        "two different skip reasons": ("nofiles", lambda r: r["skipped_scanners"].append({"scanner": "nofiles", "skipReason": "timeout"})),
        "a skip for another reason": ("nofiles", lambda r: (results(r, "nofiles").update(skipReason="timeout"), r["skipped_scanners"].clear())),
        "listed as skipped although it succeeded": ("one", lambda r: r["skipped_scanners"].append({"scanner": "one", "skipReason": "timeout"})),
        "success with an error object": ("one", lambda r: results(r, "one").update(error={})),
        "0 files read, but a finding": ("one", lambda r: results(r, "one").update(filesScanned=0)),
        "a count that is not that of its findings": ("one", lambda r: results(r, "one").update(findingsCount=2)),
        "no result at all": ("nofiles", lambda r: r["scan"]["scannerResults"].remove(results(r, "nofiles"))),
    }
    for name, (who, edit) in one.items():
        got = edited(edit)
        others = [x for n, x in got["scanners"].items() if n not in (who, "crashed")]
        check(f"scan: {name} fails that scanner only", got["scanners"][who]["state"] == "failed" and all(x["state"] != "failed" for x in others), str(got["scanners"])[:300])
    mute = edited(lambda r: results(r, "trivy").update(evidence={}))["scanners"]["trivy"]
    check("scan: trivy that does not say what it read has failed", mute["state"] == "failed", str(mute))
    added = edited(lambda r: results(r, "other").update(skipReason="timeout"))
    check("scan: an added scanner that timed out is named", added["added"]["other"]["state"] == "failed", str(added["added"]))
    check("scan: requested scanners must be named", refused(lambda: rf.read_scan(scan(requested_scanners=[])), "requested"))


def file_cases():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bad = root / "a.jsonl"
        bad.write_text('{"a": 1}\n\n{"a": \n')
        check("files: a bad line is refused with file and line", refused(lambda: list(rf.json_lines(bad)), "a.jsonl", "line 3"))
        bad.write_text('{"a": 1}\n[2]\n')
        check("files: a line that is no object is refused", refused(lambda: list(rf.json_lines(bad)), "line 2"))
        (root / "b.json").write_text('{"cut": ')
        check("files: a cut JSON file is refused by name", refused(lambda: rf.read_json(root / "b.json"), "b.json"))
        check("files: a missing file is refused by name", refused(lambda: rf.read_json(root / "none.json"), "none.json"))
        tree = root / "t"
        (tree / "sub").mkdir(parents=True)
        (tree / "main.jsonl").write_text("{}\n")
        (tree / "sub/x.jsonl").write_text("{}\n")
        check("files: every file of the tree is listed", [p.name for p in rf.tree_files(tree, ".jsonl")] == ["main.jsonl", "x.jsonl"])
        os.chmod(tree / "sub", 0)
        try:
            check("files: a folder that cannot be read is refused", os.geteuid() == 0 or refused(lambda: rf.tree_files(tree, ".jsonl"), "sub"))
        finally:
            os.chmod(tree / "sub", 0o700)
        os.symlink(tree / "main.jsonl", tree / "link.jsonl")
        check("files: a link is refused, not skipped", refused(lambda: rf.tree_files(tree, ".jsonl"), "link.jsonl"))
        check("files: a missing tree is refused", refused(lambda: rf.tree_files(root / "gone", ".jsonl"), "gone"))


@contextlib.contextmanager
def odd_link(target):
    real, rf.os.readlink = rf.os.readlink, lambda _path: target
    try:
        yield
    finally:
        rf.os.readlink = real


def digest_cases():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "sub").mkdir()
        (root / "sub/a").write_text("1")
        (root / "b").write_text("2")
        seen = [rf.digest(root)]
        check("digest: the same content is the same digest", rf.digest(root) == seen[0])
        for name, change in (("changed content", lambda: (root / "b").write_text("3")), ("a new name", lambda: (root / "b").rename(root / "c")),
                             ("a new empty file", lambda: (root / "d").write_text("")), ("a link instead of a file", lambda: ((root / "d").unlink(), (root / "d").symlink_to("nowhere"))),
                             ("a link that points elsewhere", lambda: ((root / "d").unlink(), (root / "d").symlink_to("sub"))),
                             ("a file with the text of the link", lambda: ((root / "d").unlink(), (root / "d").write_text("sub"))),
                             ("a file moved to another folder", lambda: (root / "d").rename(root / "sub/d")), ("a file that can now be run", lambda: (root / "c").chmod(0o755)),
                             ("a new empty folder", lambda: (root / "empty").mkdir())):
            change()
            seen.append(rf.digest(root))
            check(f"digest: {name} is another digest", len(set(seen)) == len(seen))
        with tempfile.TemporaryDirectory() as other:
            (Path(other) / "x").write_text("1")
            (root / "out").symlink_to(other)
            before = rf.digest(root)
            (Path(other) / "x").write_text("2")
            check("digest: no link is followed out of the build", rf.digest(root) == before)
        with odd_link("caf\udce9"):
            try:
                said = rf.digest(root)
            except UnicodeError as exc:
                said = type(exc).__name__
        check("digest: a link target that is not UTF-8 is no crash", len(said) == 64, said)
        check("digest: a missing build is refused", refused(lambda: rf.digest(root / "gone"), "gone"))
        (root / "sub").chmod(0)
        try:
            check("digest: a folder that cannot be listed is refused", refused(lambda: rf.digest(root), "sub"))
        finally:
            (root / "sub").chmod(0o755)


def writer_cases():
    with tempfile.TemporaryDirectory() as tmp:
        one, two = Path(tmp) / "new/record.json", Path(tmp) / "new/tokens.json"
        said = refused(lambda: rf.write_new({one: {"ok": 1}, two: {"x": LOGIN}}), "tokens.json")
        check("writer: a login stops both files", said and not one.exists() and not two.exists())
        check("writer: the message does not repeat the login", said and LOGIN not in said)
        rf.write_new({one: {"b": 1, "a": "é"}})
        check("writer: writes what it was given", json.loads(one.read_text(encoding="utf-8")) == {"b": 1, "a": "é"})
        check("writer: never overwrites, and writes nothing else either",
              refused(lambda: rf.write_new({two: {}, one: {}}), "record.json") and not two.exists() and json.loads(one.read_text(encoding="utf-8"))["b"] == 1)


for cases in (scan_cases, file_cases, digest_cases, writer_cases):
    cases()
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
