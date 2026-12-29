"""The three external scanners (PLAN tasks 9 and 10), each run with one fixed
configuration for every build, saving raw output that scoring.py counts.

  * Code Hardener (local platform, used as a tool) on the build's source.
  * ZAP baseline and Nuclei against the running app, on an internal Docker
    network with no route out.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from runfiles import BadRun, digest, keep_earlier
from w310 import (NUCLEI_IMAGE, NUCLEI_TEMPLATES_DIGEST, NUCLEI_TEMPLATES_TAG, NUCLEI_VERSION, ZAP_IMAGE,
                  ZAP_VERSION, docker, require_w310, remove_container, run)

# ---------------------------------------------------------------- Code Hardener
CH_API = os.environ.get("W310_CH_API", "http://localhost:7002/api/v1")
# The Code Hardener account every call uses (its dev-mode X-User-Id), set by the operator.
CH_USER = os.environ.get("W310_CH_USER", "")
# Source-side scanners only (ZAP and Nuclei run separately against the live app), the
# same list for every build: secrets, SAST, SCA and IaC.
# grype is left out: on this platform it "printed no report for the filesystem scan" (an
# errored core scanner, seen on the reference build); trivy covers dependency CVEs.
CH_SCANNERS = ["gitleaks", "trivy", "opengrep", "bandit", "eslint-security", "checkov"]
CH_PROFILE = "security"
# The host directory Code Hardener's scanner sees read-only as /host-code/bulletproof/_scan.
CH_SCAN_ROOT = Path(os.environ.get("W310_CH_SCAN_ROOT",
                                   str(Path.home() / "Code/bulletproof/_scan/w310")))
CH_URL_ROOT = "file:///host-code/bulletproof/_scan/w310"
# Left out of the scanned copy, for every build alike: dependency and cache directories at
# any depth, and the app's runtime data directory at the top level only. Source folders
# named data, build or dist below the top are scanned.
CH_SKIP_ANY = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
               ".mypy_cache", ".ruff_cache"}
CH_SKIP_TOP = {"data"}


def _ch(method: str, path: str, body: dict | None = None, timeout: int = 60) -> dict:
    if not CH_USER:
        raise RuntimeError("set W310_CH_USER to the Code Hardener account the scans run as")
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(CH_API + path, data=data, method=method)
    req.add_header("X-User-Id", CH_USER)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Code Hardener {method} {path} -> {exc.code}: "
                           f"{exc.read().decode(errors='replace')[:800]}") from exc


def ch_version() -> str:
    image = docker("inspect", "--format", "{{.Config.Image}}", "codehardener-scanner-1",
                   check=False).stdout.strip()
    if not image:
        raise RuntimeError("cannot read the Code Hardener scanner image (is the platform up?)")
    return f"Code Hardener {image}, profile {CH_PROFILE}, scanners {','.join(CH_SCANNERS)}"


def scan_name(name: str) -> str:
    """The name if it is one plain path component; it becomes a folder that is replaced, and a part of a URL."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise ValueError(f"not a plain name for a scan (letters, digits, '.', '_', '-'): {name!r}")
    return name


def stage_source(src: Path, name: str) -> Path:
    """Copy the build's tree (without dependency/state dirs) into a fresh one-commit git
    repository under CH_SCAN_ROOT, every file force-added so .gitignore hides nothing."""
    dest = CH_SCAN_ROOT / scan_name(name)
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    top = os.path.abspath(src)

    def ignore(directory, names):
        skip = [n for n in names if n in CH_SKIP_ANY]
        if os.path.abspath(directory) == top:
            skip += [n for n in names if n in CH_SKIP_TOP]
        return skip

    shutil.copytree(src, dest, symlinks=True, ignore=ignore)
    git = ["git", "-C", dest, "-c", "user.name=w310", "-c", "user.email=w310@localhost",
           "-c", "commit.gpgsign=false"]
    run([*git[:3], "init", "--quiet", "--initial-branch=main"])
    run([*git, "add", "--all", "--force"])
    run([*git, "commit", "--quiet", "--allow-empty", "-m", "w310 scan snapshot"])
    return dest


def ch_scan(src: Path, name: str, out: Path, *, timeout_s: int = 3600) -> dict:
    """Scan src with Code Hardener; save scans/code-hardener.json; return the raw dict."""
    stage_source(src, name)
    url = f"{CH_URL_ROOT}/{name}"
    project = _ch("POST", "/projects", {
        "name": f"w310-{name}", "description": "W3-10 benchmark build (bulletproof-evals)",
        "repositoryUrl": url, "defaultBranch": "main",
        # No LLM sees benchmark code: the scan stays deterministic and offline.
        "consent": "denied"})["data"]
    scan = _ch("POST", "/scans", {"projectId": project["id"], "scanType": CH_PROFILE,
                                   "branch": "main", "scanners": CH_SCANNERS})["data"]
    scan_id = scan["id"]
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = _ch("GET", f"/scans/{scan_id}")["data"]
        if status.get("status") in ("completed", "failed", "cancelled"):
            break
        time.sleep(10)
    # Saved as it came, whole: runfiles.py judges it. An answer that fails is saved as its error text.
    findings, page, pages = [], 1, 1
    try:
        while page <= pages:
            res = _ch("GET", f"/scans/{scan_id}/findings?status=all&limit=500&page={page}")
            batch = res.get("data") or []
            findings.extend(batch.get("findings") or [] if isinstance(batch, dict) else batch)
            meta = res.get("meta") or {}
            pages, page = meta.get("totalPages") or meta.get("pages") or 1, page + 1
    except (OSError, RuntimeError, ValueError) as exc:
        findings = f"findings unavailable: {exc}"
    try:
        skipped = (_ch("GET", f"/scans/{scan_id}/dispositions").get("data") or {}).get("skippedScanners")
    except (OSError, RuntimeError, ValueError) as exc:
        skipped = f"dispositions unavailable: {exc}"
    raw = {"tool_version": ch_version(), "project_id": project["id"], "scan_id": scan_id,
           "repository_url": url, "requested_scanners": CH_SCANNERS, "profile": CH_PROFILE,
           "scan": status, "skipped_scanners": skipped,
           "findings": findings}
    out.parent.mkdir(parents=True, exist_ok=True)
    keep_earlier(out)
    out.write_text(json.dumps(raw, indent=1, sort_keys=True) + "\n")
    return raw


# ---------------------------------------------------------------- ZAP and Nuclei
def require_templates(folder: Path) -> None:
    """Stop unless the folder is the pinned release of the templates, file for file: the record names that release."""
    if digest(folder) != NUCLEI_TEMPLATES_DIGEST:
        raise BadRun(f"{folder}: is not nuclei-templates {NUCLEI_TEMPLATES_TAG} as released; unpack its tarball into a new folder")


ZAP_LIMIT, NUCLEI_LIMIT = 1800, 3600  # seconds that one scan may take


def ran(name: str) -> list[float]:
    """When the program of this ended container began and ended, by Docker's clock."""
    times = docker("inspect", "--format", "{{.State.StartedAt}} {{.State.FinishedAt}}", require_w310(name)).stdout.split()
    return [datetime.fromisoformat(t[:19] + "+00:00").timestamp() + float("0" + t[19:].removesuffix("Z")) for t in times]


def zap_scan(network: str, target: str, out: Path) -> dict:
    """ZAP baseline (passive) scan; saves zap.json and zap.log beside out."""
    require_w310(network)
    keep_earlier(out, out.with_suffix(".log"))
    work = Path(tempfile.mkdtemp(prefix="w310-zap-"))
    os.chmod(work, 0o777)
    name = "w310-zap-" + os.urandom(4).hex()
    try:
        res = docker("run", "--name", name, "--network", network, "-v", f"{work}:/zap/wrk:rw",
                     ZAP_IMAGE, "zap-baseline.py", "-t", target, "-m", "1", "-I",
                     "-J", "zap.json", "-z", "-config check.onstart=false",
                     check=False, timeout=ZAP_LIMIT)
        report = work / "zap.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        (out.parent / "zap.log").write_text((res.stdout or "") + (res.stderr or ""))
        if not report.exists():
            raise RuntimeError(f"ZAP wrote no report (exit {res.returncode})")
        shutil.copyfile(report, out)
        return {"tool_version": ZAP_VERSION, "exit": res.returncode, "ran": ran(name)}
    finally:
        remove_container(name)
        shutil.rmtree(work, ignore_errors=True)


def nuclei_scan(network: str, target: str, templates: Path, out: Path) -> dict:
    """Nuclei with the pinned template release, http templates only, no update checks."""
    require_w310(network)
    keep_earlier(out, out.with_suffix(".log"))
    work = Path(tempfile.mkdtemp(prefix="w310-nuclei-"))
    os.chmod(work, 0o777)
    name = "w310-nuclei-" + os.urandom(4).hex()
    try:
        res = docker("run", "--name", name, "--network", network,
                     "-v", f"{templates}:/templates:ro", "-v", f"{work}:/out:rw",
                     NUCLEI_IMAGE, "-u", target, "-t", "/templates/http",
                     "-etags", "dos,fuzz,intrusive", "-duc", "-ni", "-nc", "-silent",
                     "-rl", "150", "-c", "25", "-timeout", "5", "-retries", "0",
                     "-jsonl", "-o", "/out/nuclei.jsonl",
                     check=False, timeout=NUCLEI_LIMIT)
        report = work / "nuclei.jsonl"
        out.parent.mkdir(parents=True, exist_ok=True)
        (out.parent / "nuclei.log").write_text((res.stderr or "")[-20000:])
        if res.returncode != 0 and not report.exists():
            raise RuntimeError(f"nuclei exited {res.returncode} and wrote no report")
        if report.exists():
            shutil.copyfile(report, out)
        else:
            out.write_text("")  # nuclei writes no file when nothing matched
        return {"tool_version": NUCLEI_VERSION, "exit": res.returncode, "ran": ran(name)}
    finally:
        remove_container(name)
        shutil.rmtree(work, ignore_errors=True)
