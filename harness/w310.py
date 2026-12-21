"""Shared constants and Docker helpers for the W3-10 harness.

Every Docker object the harness creates is named with a `w310-` prefix, and
the harness only ever stops or removes objects it named itself.
"""
from __future__ import annotations

import datetime as _dt
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "harness"

PRD_FILES = {
    "prd-a": ROOT / "prds" / "PRD-A-expense-ledger.md",
    "prd-b": ROOT / "prds" / "PRD-B-access-log-digest.md",
    "prd-c": ROOT / "prds" / "PRD-C-file-vault.md",
    "fixture-prd": HARNESS / "fixtures" / "fixture-prd" / "PRD.md",
}
# The letter launch.py and run.py take for each sealed PRD.
PRD_LETTER = {"prd-a": "A", "prd-b": "B", "prd-c": "C"}

BUILD_NETWORK = "w310-build"
SCORER_IMAGE = "w310-builder:1"   # the app is scored on the plain image's toolchain
APP_USER = "w310app"
# Same resources for every builder container, in both arms.
BUILDER_LIMITS = ["--cpus", "6", "--memory", "12g", "--pids-limit", "8192"]
SCORER_LIMITS = ["--cpus", "4", "--memory", "8g", "--pids-limit", "8192"]

ZAP_IMAGE = "zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
ZAP_VERSION = "ZAP 2.17.1 (zaproxy/zap-stable:2.17.1, baseline scan, 1 min spider)"
NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
NUCLEI_TEMPLATES_TAG = "v10.5.4"
NUCLEI_TEMPLATES_SHA256 = "403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2"
NUCLEI_VERSION = f"nuclei v3.11.1, nuclei-templates {NUCLEI_TEMPLATES_TAG} (http/, excluding dos,fuzz,intrusive tags)"


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run(cmd, *, check=True, capture=True, timeout=None, input=None, **kw):
    """subprocess.run with text output; raises with stderr on failure when check."""
    result = subprocess.run(
        [str(c) for c in cmd], capture_output=capture, text=True, timeout=timeout, input=input, **kw
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(map(str, cmd))}\n"
            f"{(result.stderr or '')[-2000:]}"
        )
    return result


def docker(*args, **kw):
    return run(["docker", *args], **kw)


def require_w310(name: str) -> str:
    if not name.startswith("w310-"):
        raise ValueError(f"refusing to touch a Docker object not named w310-*: {name}")
    return name


def remove_container(name: str) -> None:
    docker("rm", "-f", require_w310(name), check=False)


def ensure_network(name: str, *, internal: bool) -> None:
    require_w310(name)
    found = docker("network", "ls", "--filter", f"name=^{name}$", "--format", "{{.Name}}").stdout.split()
    if name in found:
        info = json.loads(docker("network", "inspect", name).stdout)[0]
        if bool(info.get("Internal")) != internal:
            raise RuntimeError(f"network {name} exists with internal={info.get('Internal')}")
        return
    docker("network", "create", "--driver", "bridge", *(["--internal"] if internal else []), name)


def remove_network(name: str) -> None:
    docker("network", "rm", require_w310(name), check=False)


def image_id(image: str) -> str:
    return docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip()


def load_arm(arm: str) -> dict:
    path = ROOT / "arms" / f"{arm}.json"
    return json.loads(path.read_text())
