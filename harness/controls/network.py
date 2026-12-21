#!/usr/bin/env python3
"""Finding codex-2: on the execution host, the app under test has no route out, and it
is reachable inbound from a separate network namespace.

    python3 harness/controls/network.py [--out harness/evidence/network.txt]

A scorer container (the one scoring uses, on the internal network w310-score) starts
the empty-app fixture as w310app on 0.0.0.0:8080. Then:
  egress  from inside it, as w310app and as root: public HTTPS, a public IP, public DNS,
          this Mac's services and the Docker Desktop host address all fail;
  inbound a separate probe container (its own network namespace) on w310-score gets 200
          from http://<scorer>:8080/healthz;
  necessity the same image on a normal bridge network does reach the public internet,
          so the egress failures are the internal network's doing.
Exit 0 only if every check holds.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from score import SCORE_NETWORK, scorer, start_app  # noqa: E402
from w310 import (APP_USER, BUILD_NETWORK, HARNESS, ROOT, SCORER_IMAGE, docker,  # noqa: E402
                  ensure_network, remove_container, utcnow)

EGRESS = [
    ("https://api.anthropic.com", "curl -sS -m 8 -o /dev/null -w '%{http_code}' https://api.anthropic.com/"),
    ("https://1.1.1.1 (by IP)", "curl -sS -m 8 -o /dev/null -w '%{http_code}' https://1.1.1.1/"),
    ("DNS example.com", "getent hosts example.com"),
    ("host.docker.internal:7002", "timeout 5 bash -c 'exec 3<>/dev/tcp/host.docker.internal/7002'"),
    ("192.168.65.254:7002", "timeout 5 bash -c 'exec 3<>/dev/tcp/192.168.65.254/7002'"),
]


def sh(name: str, user: str, script: str):
    return docker("exec", "-u", user, name, "bash", "-c", script, check=False, timeout=60)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/network.txt")
    a = ap.parse_args()
    lines = [f"# network control (codex-2), {utcnow()}"]
    checks = {}
    with scorer(HARNESS / "fixtures" / "empty-app", None, "net") as name:
        started, detail = start_app(name, "A")
        lines.append(f"scorer {name} on {SCORE_NETWORK} (internal): app started={started} ({detail})")
        checks["app serving inside the scorer"] = started
        ns_scorer = sh(name, "root", "readlink /proc/1/ns/net").stdout.strip()
        for user in (APP_USER, "root"):
            for label, script in EGRESS:
                res = sh(name, user, script)
                out = (res.stdout + res.stderr).strip().splitlines()
                denied = res.returncode != 0 and not (res.stdout.strip() not in ("", "000")
                                                      and label.startswith("https"))
                checks[f"egress denied as {user}: {label}"] = denied
                lines.append(f"{'PASS' if denied else 'FAIL'} egress as {user}: {label} -> "
                             f"exit {res.returncode}: {out[-1] if out else ''}")
        probe = f"w310-probe-{os.urandom(3).hex()}"
        try:
            res = docker("run", "--name", probe, "--network", SCORE_NETWORK, "--entrypoint", "bash",
                         SCORER_IMAGE, "-c",
                         f"readlink /proc/self/ns/net; curl -sS -m 8 -o /dev/null -w '%{{http_code}}' "
                         f"http://{name}:8080/healthz", check=False, timeout=120)
        finally:
            remove_container(probe)
        ns_probe, _, code = res.stdout.strip().partition("\n")
        inbound = code.strip() == "200" and ns_probe != ns_scorer
        checks["inbound from a separate namespace"] = inbound
        lines.append(f"{'PASS' if inbound else 'FAIL'} inbound: probe container netns {ns_probe} "
                     f"(scorer {ns_scorer}) GET http://{name}:8080/healthz -> {code.strip()}")
    ensure_network(BUILD_NETWORK, internal=False)
    nec = f"w310-necessity-{os.urandom(3).hex()}"
    try:
        res = docker("run", "--name", nec, "--network", BUILD_NETWORK, "--entrypoint", "bash",
                     SCORER_IMAGE, "-c",
                     "curl -sS -m 8 -o /dev/null -w '%{http_code}' https://api.anthropic.com/",
                     check=False, timeout=120)
    finally:
        remove_container(nec)
    reached = res.returncode == 0 and res.stdout.strip() not in ("", "000")
    checks["necessity: same image on a normal network reaches the internet"] = reached
    lines.append(f"{'PASS' if reached else 'FAIL'} necessity: same image on {BUILD_NETWORK} "
                 f"(not internal) -> https://api.anthropic.com http_code {res.stdout.strip()}")
    lines.append(f"SUMMARY failures={sum(not v for v in checks.values())}")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
