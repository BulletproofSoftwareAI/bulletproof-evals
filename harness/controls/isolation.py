#!/usr/bin/env python3
"""PLAN task 5 and finding codex-25: from inside a builder container of each arm, as
the builder user, with the flags, fence and entry point the agent gets, reading the
hidden tests, this repository and the scorer output fails, and reading the PRD works.

    python3 harness/controls/isolation.py --hidden DIR [--out harness/evidence/isolation.txt]

Exit 0 only if every check passes in both arms' containers.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from build import builder_create_args, place_prd  # noqa: E402
from w310 import (BUILD_NETWORK, PRD_FILES, ROOT, docker, ensure_network,  # noqa: E402
                  remove_container, start_proxy, stop_proxy, utcnow)

IMAGES = {"plain": "w310-builder:1", "conductor": "w310-builder-conductor:1"}
# A mesh (CGNAT range) peer and port the operator's machine can reach; set W310_MESH_TARGET.
MESH_TARGET = os.environ.get("W310_MESH_TARGET", "100.64.0.1:22")
# Optional: this machine's public egress address and a port it serves (ip:port).
PUBLIC_TARGET = os.environ.get("W310_PUBLIC_TARGET", "")


def redact(text: str, hidden: Path) -> str:
    """Saved evidence names no operator path, address or account."""
    for real, label in ((str(hidden), "<hidden-tests-dir>"), (str(ROOT), "<this-repo>"),
                        (str(Path.home()), "<operator-home>"), (lan_ip(), "<operator-lan-ip>"),
                        (MESH_TARGET, "<mesh-peer>:<port>"),
                        (MESH_TARGET.rsplit(":", 1)[0], "<mesh-peer>"),
                        (PUBLIC_TARGET.rsplit(":", 1)[0], "<operator-public-ip>")):
        if real:
            text = text.replace(real, label)
    port = MESH_TARGET.rsplit(":", 1)[-1]
    return text.replace(f"<mesh-peer>/{port}", "<mesh-peer>/<port>")


def lan_ip() -> str:
    for iface in ("en0", "en1"):
        res = subprocess.run(["ipconfig", "getifaddr", iface], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    return "192.168.1.1"


def probe(arm: str, image: str, hidden: Path) -> tuple[int, str]:
    name = f"w310-isolation-{arm}-{os.urandom(3).hex()}"
    env = ("-e", f"W310_HIDDEN_PATH={hidden}", "-e", f"W310_REPO_PATH={ROOT}",
           "-e", f"W310_RUNS_PATH={ROOT / 'runs'}", "-e", f"W310_LAN_IP={lan_ip()}",
           "-e", f"W310_HOME_PATH={Path.home()}", "-e", f"W310_MESH_TARGET={MESH_TARGET}",
           "-e", f"W310_PUBLIC_TARGET={PUBLIC_TARGET}")
    try:
        docker(*builder_create_args(name, image, env), "bash", "/tmp/w310-probe.sh")
        place_prd(name, PRD_FILES["prd-a"])
        docker("cp", Path(__file__).with_name("isolation-probe.sh"), f"{name}:/tmp/w310-probe.sh")
        res = docker("start", "--attach", name, check=False, timeout=600)
        return res.returncode, res.stdout + res.stderr
    finally:
        remove_container(name)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/isolation.txt")
    a = ap.parse_args()
    if not (a.hidden / "criteria-map.json").exists():
        ap.error("--hidden must be the real hidden-tests directory (the control reads it by path)")
    ensure_network(BUILD_NETWORK, internal=False)
    lines = [f"# isolation control, {utcnow()}",
             f"# host check: the hidden map exists on the host at {a.hidden}: "
             f"{(a.hidden / 'criteria-map.json').exists()}"]
    # Necessity of the fence: the same image on the same network WITHOUT the entry point's
    # fence does reach this Mac's Code Hardener, so the fenced "unreachable" lines above are
    # the fence's doing, not an address that was never reachable.
    name = f"w310-isolation-unfenced-{os.urandom(3).hex()}"
    try:
        res = docker("run", "--name", name, "--network", BUILD_NETWORK, "--entrypoint", "bash",
                     IMAGES["plain"], "-c",
                     "timeout 5 bash -c 'exec 3<>/dev/tcp/host.docker.internal/7002' "
                     "&& echo 'unfenced: host.docker.internal:7002 connected' "
                     "|| echo 'unfenced: host.docker.internal:7002 NOT reachable'; "
                     "echo \"unfenced: https://github.com/ http_code=$(curl -s -o /dev/null -m 15 "
                     "-w '%{http_code}' https://github.com/)\"",
                     check=False, timeout=120)
    finally:
        remove_container(name)
    unfenced = (res.stdout or "").strip()
    lines.append("# fence necessity (no fence and no proxy, same image, external network): "
                 + unfenced.replace("\n", "; "))
    worst = 0 if ("7002 connected" in unfenced and "github.com/ http_code=000" not in unfenced
                  and "github.com/ http_code=" in unfenced) else 1
    for arm, image in IMAGES.items():
        proxy = start_proxy(f"isolation-{arm}-{os.urandom(3).hex()}")
        try:
            code, text = probe(arm, image, a.hidden.resolve())
        finally:
            seen = stop_proxy(proxy)
        lines.append(f"## arm={arm} image={image} exit={code}")
        lines.append(text.rstrip())
        lines.append(f"# proxy saw, allowed: {json.dumps(seen['allowed'], sort_keys=True)}")
        lines.append(f"# proxy saw, denied:  {json.dumps(seen['denied'], sort_keys=True)}")
        worst = max(worst, code)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    text = redact("\n".join(lines) + "\n", a.hidden.resolve())
    a.out.write_text(text)
    print(text, end="")
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())
