"""Shared constants and Docker helpers for the W3-10 harness.

Every Docker object the harness creates is named with a `w310-` prefix, and
the harness only ever stops or removes objects it named itself.
"""
from __future__ import annotations

import datetime as _dt
import json
import subprocess
import time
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
PROXY_IP = "10.247.6.2"             # fixed, so the builder needs no DNS at all
PROXY_URL = f"http://{PROXY_IP}:3128"
PROXY_CONF = Path(__file__).resolve().parent / "images" / "squid.conf"
# Builder environment beyond the login, identical in both arms: every client goes
# through the proxy, which also resolves names; Claude Code sends no telemetry, error
# reports or feature-flag fetches, fetches no claude.ai connectors, auto-installs no
# marketplace and has WebFetch off (WebSearch is removed by DISALLOWED_TOOLS).
BUILDER_ENV = {
    "HTTPS_PROXY": PROXY_URL, "HTTP_PROXY": PROXY_URL,
    "https_proxy": PROXY_URL, "http_proxy": PROXY_URL,
    "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
    "W310_PROXY": f"{PROXY_IP}:3128",
    "CLAUDE_CODE_PROXY_RESOLVES_HOSTS": "1",
    "CLAUDE_CODE_DISABLE_WEB_FETCH": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
    "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
}
# Claude Code tools removed in both arms: WebSearch runs inside the model API (no proxy
# can refuse it) and WebFetch would only fail at the proxy.
DISALLOWED_TOOLS = ["WebSearch", "WebFetch"]
SCORER_IMAGE = "w310-builder:1"   # the app is scored on the plain image's toolchain
APP_USER = "w310app"
# Same resources for every builder container, in both arms.
BUILDER_LIMITS = ["--cpus", "6", "--memory", "12g", "--pids-limit", "8192"]
SCORER_LIMITS = ["--cpus", "4", "--memory", "8g", "--pids-limit", "8192"]

# Code Hardener: source-side scanners only (ZAP and Nuclei run separately against the live app), the
# same list for every build: secrets, SAST, SCA and IaC.
# grype is left out: on this platform it "printed no report for the filesystem scan" (an
# errored core scanner, seen on the reference build); trivy covers dependency CVEs.
CH_SCANNERS = ["gitleaks", "trivy", "opengrep", "bandit", "eslint-security", "checkov"]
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


def start_proxy(tag: str, dns: str | None = None, conf: Path = PROXY_CONF) -> str:
    """A fresh egress proxy for one run: on the external build network, and at the
    fixed PROXY_IP on the internal egress network. Read-only root filesystem, no
    capabilities, runs as squid's own user. Only one proxy may exist at a time (the
    address is fixed, and each run's log must be its own). Returns its name."""
    ensure_network(BUILD_NETWORK, internal=False)
    ensure_network(EGRESS_NETWORK, internal=True, subnet=EGRESS_SUBNET)
    others = docker("ps", "-a", "--filter", "name=^w310-proxy-", "--format", "{{.Names}}").stdout.split()
    if others:
        raise RuntimeError(f"another egress proxy exists ({', '.join(others)}); one run at a "
                           f"time: wait for it, or docker rm -f it if its run is gone")
    name = require_w310(f"w310-proxy-{tag}")
    tmpfs = "uid=13,gid=13,mode=0750"  # squid's proxy user in the pinned image
    docker("create", "--name", name, "--network", BUILD_NETWORK, "--user", "13:13",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
           "--tmpfs", f"/var/log/squid:{tmpfs}", "--tmpfs", f"/var/spool/squid:{tmpfs}",
           "--tmpfs", "/run:mode=0755", "--tmpfs", "/tmp:mode=1777",
           "-v", f"{conf}:/etc/squid/squid.conf:ro",
           *(["--dns", dns] if dns else []),
           "--cpus", "1", "--memory", "512m", "--pids-limit", "512", "--entrypoint", "squid",
           PROXY_IMAGE, "-f", "/etc/squid/squid.conf", "-NYC")
    try:
        docker("network", "connect", "--ip", PROXY_IP, EGRESS_NETWORK, name)
        docker("start", name)
        for _ in range(50):  # until squid accepts connections
            if docker("exec", name, "grep", "-q", "Accepting HTTP Socket",
                      "/var/log/squid/cache.log", check=False).returncode == 0:
                return name
            time.sleep(0.2)
        raise RuntimeError(f"proxy {name} did not start: "
                           + docker("exec", name, "cat", "/var/log/squid/cache.log",
                                    check=False).stdout[-800:])
    except BaseException:
        remove_container(name)
        raise


def stop_proxy(name: str, out_dir: Path | None = None) -> dict:
    """Save the proxy's access and cache logs into out_dir (git-ignored), remove the
    proxy, and return a summary safe to commit: request counts per allow-listed host by
    outcome, and only counts (never names) for everything else, since a refused name is
    chosen by the builder and could carry data."""
    allowed_names = set()
    for line in PROXY_CONF.read_text().splitlines():
        if line.startswith("acl allowed_hosts dstdomain"):
            allowed_names.update(w for w in line.split()[3:] if not w.startswith("-"))
    seen: dict = {"allow_listed": {}, "other_refused": 0, "other_lines": 0}
    try:
        log = docker("exec", name, "cat", "/var/log/squid/access.log", check=False).stdout
        cache = docker("exec", name, "cat", "/var/log/squid/cache.log", check=False).stdout
        if out_dir is not None:
            try:
                (out_dir / "proxy-access.log").write_text(log)
                (out_dir / "proxy-cache.log").write_text(cache)
            except OSError as exc:
                print(f"could not save the proxy logs: {exc}", flush=True)
        for line in log.splitlines():
            parts = line.split()
            if len(parts) < 4 or "/" not in parts[1]:
                seen["other_lines"] += 1
                continue
            code, target = parts[1], parts[3]
            host = target.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0]
            outcome = ("refused" if code.startswith("TCP_DENIED") else
                       "ok" if code.rsplit("/", 1)[-1][:1] in ("2", "3") else "failed")
            if host in allowed_names:
                slot = seen["allow_listed"].setdefault(host, {})
                slot[outcome] = slot.get(outcome, 0) + 1
            elif outcome == "refused":
                seen["other_refused"] += 1
            else:
                seen["other_lines"] += 1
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
