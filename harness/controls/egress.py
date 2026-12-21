#!/usr/bin/env python3
"""Egress controls the isolation probe cannot make from inside one builder.

    python3 harness/controls/egress.py [--out harness/evidence/egress.txt]

1. DNS channel through the proxy. The proxy is pointed at a logging DNS server
   (dns-logger.py) that answers SERVFAIL to everything. A builder asks the proxy for two
   random refused names (CONNECT and plain HTTP) and one allowed name. Pass: the server
   saw the allowed name (positive control: the proxy does use it) and neither refused
   name (a refused name is never looked up, so it cannot carry data out by DNS); and a
   variant config with the address check first (negative control) does look them up.
2. Claude Code in the real builder, both arms, with a deliberately invalid login (no
   real credential): its init event lists no WebSearch and no WebFetch tool, it reaches
   api.anthropic.com through the proxy (the API answers 401), and the proxy refused
   nothing it asked for.
3. Necessity of the internal network: the builder image on w310-egress with NO entry
   fence still cannot reach the internet directly or resolve an external name; only the
   proxy port answers.
Exit 0 only if every check passes.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from build import builder_create_args  # noqa: E402
from w310 import (BUILD_NETWORK, DISALLOWED_TOOLS, EGRESS_NETWORK, PROXY_CONF, PROXY_IP,  # noqa: E402
                  ROOT, docker, load_arm, remove_container, start_proxy, stop_proxy, utcnow)

LOGGER = Path(__file__).with_name("dns-logger.py")
FAKE_LOGIN = "sk-ant-oat01-" + "0" * 95  # the API refuses it; it opens nothing


def builder_run(name: str, image: str, cmd: list[str], env_login: bool = False) -> tuple[int, str]:
    saved = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN")
    os.environ["CLAUDE_CODE_OAUTH_TOKEN"] = FAKE_LOGIN if env_login else ""
    try:
        docker(*builder_create_args(name, image), *cmd)
        res = docker("start", "--attach", name, check=False, timeout=300)
        return res.returncode, res.stdout + res.stderr
    finally:
        remove_container(name)
        if saved is None:
            os.environ.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        else:
            os.environ["CLAUDE_CODE_OAUTH_TOKEN"] = saved


def dns_channel(lines: list[str], conf: Path | None = None) -> tuple[bool, bool, list]:
    """(allowed name looked up, no refused name looked up, names seen)."""
    tag = secrets.token_hex(4)
    refused = [f"w310-{secrets.token_hex(6)}.example.net", f"w310-{secrets.token_hex(6)}.example.org"]
    logger = f"w310-dnslog-{tag}"
    docker("run", "-d", "--name", logger, "--network", BUILD_NETWORK, "--cap-drop", "ALL",
           "--cap-add", "NET_BIND_SERVICE", "--entrypoint", "python3", "-v",
           f"{LOGGER}:/dns-logger.py:ro", "w310-builder:1", "-u", "/dns-logger.py")
    proxy = None
    try:
        ip = docker("inspect", "--format",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", logger).stdout.strip()
        proxy = start_proxy(f"dns-{tag}", dns=ip, **({"conf": conf} if conf else {}))
        script = (f"curl -s -o /dev/null -m 10 https://{refused[0]}/; "
                  f"curl -s -o /dev/null -m 10 http://{refused[1]}/; "
                  "curl -s -o /dev/null -m 10 https://registry.npmjs.org/; true")
        builder_run(f"w310-dnsprobe-{tag}", "w310-builder:1", ["bash", "-c", script])
        time.sleep(1)
        seen = [l.split(" ", 1)[1] for l in docker("logs", logger).stdout.splitlines()
                if l.startswith("query ")]
    finally:
        if proxy:
            stop_proxy(proxy)
        remove_container(logger)
    leaked = [n for n in refused if any(n in q for q in seen)]
    positive = any("registry.npmjs.org" in q for q in seen)
    return positive, not leaked, sorted(set(seen))


def dns_checks(lines: list[str]) -> bool:
    positive, clean, seen = dns_channel(lines)
    lines.append(f"# DNS server saw (proxy lookups): {seen}")
    lines.append(f"{'PASS' if positive else 'FAIL'} proxy looks up an allowed name (registry.npmjs.org)")
    lines.append(f"{'PASS' if clean else 'FAIL'} proxy never looks up a refused name (2 random names asked for)")
    # Negative control: the same test against a variant whose first rule is the address
    # check (the order this config had before) does see the refused names.
    variant = Path(tempfile.mkdtemp(prefix="w310-squid-")) / "squid.conf"
    text = PROXY_CONF.read_text().replace("http_access deny !allowed_hosts\n", "", 1)
    text = text.replace("http_access deny CONNECT !tls_port\n",
                        "http_access deny private_dst\nhttp_access deny !allowed_hosts\n"
                        "http_access deny CONNECT !tls_port\n", 1)
    variant.write_text(text)
    _, v_clean, v_seen = dns_channel(lines, conf=variant)
    lines.append(f"{'PASS' if not v_clean else 'FAIL'} negative control (address check first): "
                 f"the refused names were looked up: {[q for q in v_seen if q.startswith('w310-')]}")
    return positive and clean and not v_clean


def claude_tools(lines: list[str]) -> bool:
    ok = True
    for arm_name in ("plain", "conductor"):
        arm = load_arm(arm_name)
        proxy = start_proxy(f"tools-{arm_name}-{secrets.token_hex(3)}")
        try:
            code, out = builder_run(
                f"w310-tools-{arm_name}-{secrets.token_hex(3)}", arm["image"],
                ["claude", "-p", "reply ok", "--model", arm["model"], "--output-format",
                 "stream-json", "--verbose", "--dangerously-skip-permissions",
                 "--disallowedTools", *arm["disallowed_tools"]], env_login=True)
        finally:
            seen = stop_proxy(proxy)
        init = next((json.loads(l) for l in out.splitlines() if '"subtype":"init"' in l.replace(" ", "")), {})
        result = next((json.loads(l) for l in reversed(out.splitlines()) if l.startswith('{"type":"result"')
                       or '"type":"result"' in l.replace(" ", "")), {})
        tools = init.get("tools") or []
        absent = not any(t in tools for t in DISALLOWED_TOOLS)
        reached = (seen["allow_listed"].get("api.anthropic.com", {}).get("ok", 0) > 0
                   and result.get("api_error_status") == 401)
        refused_none = seen["other_refused"] == 0 and not any(
            v.get("refused") for v in seen["allow_listed"].values())
        good = bool(tools) and absent and reached and refused_none
        ok &= good
        lines.append(f"{'PASS' if good else 'FAIL'} arm={arm_name}: {len(tools)} tools, WebSearch/WebFetch "
                     f"absent={absent}; API reached through the proxy (401 to an invalid login)="
                     f"{reached}; proxy refused nothing Claude Code asked for={refused_none}")
        lines.append(f"   proxy summary: {json.dumps(seen, sort_keys=True)}")
    return ok


def unfenced_egress(lines: list[str]) -> bool:
    name = f"w310-egress-unfenced-{secrets.token_hex(3)}"
    proxy = start_proxy(f"unfenced-{secrets.token_hex(3)}")
    script = ("getent hosts example.com >/dev/null && echo 'dns: resolved' || echo 'dns: none'; "
              "curl -s -o /dev/null -m 8 -w 'direct api.anthropic.com: %{http_code}\\n' https://api.anthropic.com/; "
              "curl -s -o /dev/null -m 8 -w 'direct 1.1.1.1: %{http_code}\\n' https://1.1.1.1/; "
              f"timeout 5 bash -c 'exec 3<>/dev/tcp/{PROXY_IP}/3128' && echo 'proxy port: open' || echo 'proxy port: closed'")
    try:
        res = docker("run", "--name", name, "--network", EGRESS_NETWORK, "--entrypoint", "bash",
                     "w310-builder:1", "-c", script, check=False, timeout=120)
    finally:
        remove_container(name)
        stop_proxy(proxy)
    out = res.stdout
    good = ("dns: none" in out and "direct api.anthropic.com: 000" in out
            and "direct 1.1.1.1: 000" in out and "proxy port: open" in out)
    lines.append(f"{'PASS' if good else 'FAIL'} internal network without the fence: "
                 + "; ".join(out.strip().splitlines()))
    return good


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/egress.txt")
    a = ap.parse_args()
    lines = [f"# egress controls, {utcnow()}"]
    results = [dns_checks(lines), claude_tools(lines), unfenced_egress(lines)]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
