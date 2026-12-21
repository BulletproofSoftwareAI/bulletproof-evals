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

BUILD_NETWORK = "w310-build"        # external: the proxy's side, and the scanners' targets
# The builder's only network: internal (no route out), shared with the egress proxy.
EGRESS_NETWORK = "w310-egress"
EGRESS_SUBNET = "10.247.6.0/28"     # explicit: Docker Desktop's default pools can run out
PROXY_IMAGE = ("ubuntu/squid:6.13-25.04_beta"
               "@sha256:3de2e64f0ca6efdac3e98557607dc0f23050037f3885016d5d5bfcf9950501b8")
PROXY_ALIAS = "w310-proxy"
PROXY_URL = f"http://{PROXY_ALIAS}:3128"
PROXY_CONF = Path(__file__).resolve().parent / "images" / "squid.conf"
# Builder environment beyond the login, identical in both arms: every client goes
# through the proxy; Claude Code sends no telemetry, error reports or feature-flag
# fetches, fetches no claude.ai connectors and auto-installs no marketplace.
BUILDER_ENV = {
    "HTTPS_PROXY": PROXY_URL, "HTTP_PROXY": PROXY_URL,
    "https_proxy": PROXY_URL, "http_proxy": PROXY_URL,
    "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
    "W310_PROXY": f"{PROXY_ALIAS}:3128",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
    "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
}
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


def ensure_network(name: str, *, internal: bool, subnet: str | None = None) -> None:
    require_w310(name)
    found = docker("network", "ls", "--filter", f"name=^{name}$", "--format", "{{.Name}}").stdout.split()
    if name in found:
        info = json.loads(docker("network", "inspect", name).stdout)[0]
        if bool(info.get("Internal")) != internal:
            raise RuntimeError(f"network {name} exists with internal={info.get('Internal')}")
        return
    docker("network", "create", "--driver", "bridge", *(["--internal"] if internal else []),
           *(["--subnet", subnet] if subnet else []), name)


def start_proxy(tag: str) -> str:
    """A fresh egress proxy for one run: on the external build network, and on the
    internal egress network under the name the builder uses. Returns its name."""
    ensure_network(BUILD_NETWORK, internal=False)
    ensure_network(EGRESS_NETWORK, internal=True, subnet=EGRESS_SUBNET)
    name = require_w310(f"w310-proxy-{tag}")
    docker("create", "--name", name, "--network", BUILD_NETWORK, "--cap-drop", "ALL",
           "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges",
           "--cpus", "1", "--memory", "512m", "--pids-limit", "512", "--entrypoint", "squid",
           PROXY_IMAGE, "-f", "/etc/squid/squid.conf", "-NYC")
    try:
        docker("cp", PROXY_CONF, f"{name}:/etc/squid/squid.conf")
        docker("network", "connect", "--alias", PROXY_ALIAS, EGRESS_NETWORK, name)
        docker("start", name)
        for _ in range(50):  # until squid accepts connections
            if docker("exec", "-u", "proxy", name, "grep", "-q", "Accepting HTTP Socket",
                      "/var/log/squid/cache.log", check=False).returncode == 0:
                return name
            __import__("time").sleep(0.2)
        raise RuntimeError(f"proxy {name} did not start: "
                           + docker("logs", name, check=False).stdout[-500:])
    except BaseException:
        remove_container(name)
        raise


def stop_proxy(name: str, out_dir: Path | None = None) -> dict:
    """Stop the proxy, save its access and cache logs into out_dir, remove it, and
    return the hosts it saw: {"allowed": {host: n}, "denied": {host: n}}."""
    seen: dict = {"allowed": {}, "denied": {}}
    try:
        log = docker("exec", "-u", "proxy", name, "cat", "/var/log/squid/access.log",
                     check=False).stdout
        cache = docker("exec", "-u", "proxy", name, "cat", "/var/log/squid/cache.log",
                       check=False).stdout
        if out_dir is not None:
            (out_dir / "proxy-access.log").write_text(log)
            (out_dir / "proxy-cache.log").write_text(cache)
        for line in log.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            target = parts[3]
            host = (target.split("://", 1)[-1].split("/", 1)[0]).rsplit(":", 1)[0]
            key = "denied" if "DENIED" in parts[1] else "allowed"
            seen[key][host] = seen[key].get(host, 0) + 1
    finally:
        remove_container(name)
    return seen


def remove_network(name: str) -> None:
    docker("network", "rm", require_w310(name), check=False)


def image_id(image: str) -> str:
    return docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip()


def load_arm(arm: str) -> dict:
    path = ROOT / "arms" / f"{arm}.json"
    return json.loads(path.read_text())
