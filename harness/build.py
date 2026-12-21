#!/usr/bin/env python3
"""Run one build (PLAN task 7): one fresh builder container, one prompt, no human.

    python3 harness/build.py --prd prd-a --arm plain --run 1 [--out DIR] [--max-hours 16]

The container sees only /work/PRD.md and its own fresh ~/.claude. It has no bind
mount of any host path, no Docker socket, no capabilities after the network fence,
and no route to this Mac or any private address (builder-entry.sh). Claude Code
signs in with the Max subscription: CLAUDE_CODE_OAUTH_TOKEN is read from this
process's environment and passed to Docker by name only; ANTHROPIC_API_KEY is
pinned empty and the run refuses to start if the caller has one set.

Writes into OUT (default runs/<prd>/<arm>/run-<n>):
  workspace/     the finished build, copied out of the container (git-ignored)
  transcripts/   the session transcripts, main and subagents (git-ignored)
  stream.jsonl   Claude Code's stream-json output (git-ignored)
  build.json     timing, exit, image, prompt, tokens and the final message

The login is in the builder's environment, so the builder could copy it into its files.
After the copy-out every text file under OUT is scrubbed of the login value and of any
sk-ant-oat token shape; the count scrubbed is recorded (it should be 0). The Mac is kept
awake for the run (caffeinate), and wall clock is taken from the UTC start and finish.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tokens as token_counter  # noqa: E402
from w310 import (BUILD_NETWORK, BUILDER_LIMITS, PRD_FILES, ROOT, docker, ensure_network,  # noqa: E402
                  image_id, load_arm, remove_container, utcnow)


def builder_create_args(name: str, image: str, extra: tuple = ()) -> list[str]:
    """The exact `docker create` flags of every builder container (controls reuse them;
    `extra` only adds environment for a control's probe)."""
    return [
        "create", "--name", name, "--hostname", "w310-builder", "--network", BUILD_NETWORK,
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "SETUID",
        "--cap-add", "SETGID", "--cap-add", "SETPCAP",  # SETPCAP: setpriv clears the bounding set
        "--security-opt", "no-new-privileges",
        *BUILDER_LIMITS,
        "-e", "CLAUDE_CODE_OAUTH_TOKEN", "-e", "ANTHROPIC_API_KEY=",
        "-e", "DISABLE_AUTOUPDATER=1",
        *extra,
        image,
    ]


def place_prd(name: str, prd_file: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="w310-prd-") as tmp:
        staged = Path(tmp) / "PRD.md"
        shutil.copyfile(prd_file, staged)
        os.chmod(staged, 0o644)
        docker("cp", staged, f"{name}:/work/PRD.md")


def final_message(stream: Path) -> str | None:
    last = None
    for line in stream.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "result":
            last = event.get("result")
    return last


TOKEN_SHAPE = re.compile(r"sk-ant-[a-z]{2,4}\d{2}-[A-Za-z0-9_\-]{20,}")
REDACTED = "[w310: login redacted]"
# Stream signs that the service, not the build, slowed or stopped the run.
LIMIT_SIGNS = ("rate_limit", "overloaded", "usagelimit", "api_retry", '"status":429',
               '"status":529', "error429", "error529")


def scrub(text: str, secret: str) -> tuple[str, int]:
    n = text.count(secret) if secret else 0
    if n:
        text = text.replace(secret, REDACTED)
    text, m = TOKEN_SHAPE.subn(REDACTED, text)
    return text, n + m


def scrub_tree(root: Path, secret: str) -> int:
    """Replace the login (and any token-shaped string) in every readable text file."""
    total = 0
    for path in [root] if root.is_file() else root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"sk-ant-" not in raw and (not secret or secret.encode() not in raw):
            continue
        text, n = scrub(raw.decode("utf-8", errors="surrogateescape"), secret)
        if n:
            path.write_bytes(text.encode("utf-8", errors="surrogateescape"))
            total += n
    return total


def limit_events(stream: Path) -> list[dict]:
    """Stream lines that are not assistant text and carry a service-limit sign."""
    out = []
    for i, line in enumerate(stream.read_text(errors="replace").splitlines(), 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") in ("assistant", "user") or event.get("subtype") == "init":
            continue
        low = line.lower().replace(" ", "")
        if any(sign in low for sign in LIMIT_SIGNS):
            out.append({"line": i, "type": event.get("type"), "subtype": event.get("subtype"),
                        "excerpt": line[:200]})
    return out


def model_usage_check(counted: dict, result: dict | None) -> dict:
    """The transcript count beside the stream's own modelUsage totals (same four fields)."""
    usage = (result or {}).get("modelUsage") or {}
    keys = {"input": "inputTokens", "output": "outputTokens", "cache_read": "cacheReadInputTokens",
            "cache_creation": "cacheCreationInputTokens"}
    stream = {k: sum(int(m.get(v) or 0) for m in usage.values()) for k, v in keys.items()}
    stream["total"] = sum(stream.values())
    return {"stream_model_usage": stream, "transcripts": {k: counted[k] for k in stream},
            "total_ratio": (round(counted["total"] / stream["total"], 4)
                            if stream["total"] else None)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prd", required=True, choices=sorted(PRD_FILES))
    ap.add_argument("--arm", required=True, choices=["plain", "conductor"])
    ap.add_argument("--run", required=True, type=int, choices=[1, 2])
    ap.add_argument("--out", type=Path)
    ap.add_argument("--max-hours", type=float, default=16.0,
                    help="safety stop; hitting it is recorded as an intervention")
    a = ap.parse_args()

    if os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("refusing: ANTHROPIC_API_KEY is set; runs use the Max subscription only")
    if not os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        sys.exit("refusing: CLAUDE_CODE_OAUTH_TOKEN (claude setup-token) is not in the environment")

    arm = load_arm(a.arm)
    if image_id(arm["image"]) != arm["image_id"]:
        sys.exit(f"image {arm['image']} is not the one arms/{a.arm}.json records")
    out = a.out or ROOT / "runs" / a.prd / a.arm / f"run-{a.run}"
    for sub in ("workspace", "transcripts"):
        if (out / sub).exists():
            sys.exit(f"{out / sub} exists; a run is never repeated into the same directory")
    out.mkdir(parents=True, exist_ok=True)

    name = f"w310-build-{a.prd}-{a.arm}-{a.run}-{os.urandom(3).hex()}"
    ensure_network(BUILD_NETWORK, internal=False)
    command = ["claude", "-p", arm["prompt"], "--model", arm["model"], "--effort", arm["effort"],
               "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions"]
    interventions = []
    keep = False
    awake = subprocess.Popen(["caffeinate", "-i", "-s", "-w", str(os.getpid())])
    try:
        docker(*builder_create_args(name, arm["image"]), *command)
        place_prd(name, PRD_FILES[a.prd])
        stream = out / "stream.jsonl"
        started = utcnow()
        with open(stream, "w") as so, open(out / "stderr.log", "w") as se:
            proc = subprocess.Popen(["docker", "start", "--attach", name], stdout=so, stderr=se)
            try:
                proc.wait(timeout=a.max_hours * 3600)
                stopped_by_harness = False
            except subprocess.TimeoutExpired:
                docker("stop", "--time", "30", name, check=False)
                proc.wait()
                stopped_by_harness = True
                interventions.append({"at": utcnow(), "kind": "other",
                                      "description": f"harness safety stop after {a.max_hours} h"})
        finished = utcnow()
        parse = lambda t: _dt.datetime.fromisoformat(t.replace("Z", "+00:00"))  # noqa: E731
        seconds = int((parse(finished) - parse(started)).total_seconds())
        exit_code = int(docker("inspect", "--format", "{{.State.ExitCode}}", name).stdout.strip())
        keep = True  # until the build and transcripts are safely out
        docker("cp", f"{name}:/work", out / "workspace")
        docker("cp", f"{name}:/home/builder/.claude/projects", out / "transcripts")
        keep = False
    finally:
        awake.terminate()
        if keep:
            print(f"copy-out failed: container {name} is KEPT (stopped) so nothing is lost; "
                  f"copy /work and /home/builder/.claude/projects out, then docker rm {name}",
                  file=sys.stderr)
        else:
            remove_container(name)

    scrubbed = scrub_tree(out, os.environ["CLAUDE_CODE_OAUTH_TOKEN"])
    counted = token_counter.count(out / "transcripts")
    if counted["replies"] == 0:
        sys.exit(f"no assistant replies in {out / 'transcripts'}: token count impossible")
    result = token_counter.stream_result(stream)
    record = {
        "prd_id": a.prd, "arm": a.arm, "run_index": a.run,
        "image": arm["image"], "image_id": arm["image_id"],
        "model": arm["model"], "effort": arm["effort"], "prompt": arm["prompt"],
        "started_at": started, "finished_at": finished, "wall_clock_seconds": seconds,
        "claude_exit_code": exit_code, "stopped_by_harness": stopped_by_harness,
        "stream_result": result, "final_message": final_message(stream),
        "tokens": counted, "token_cross_check": model_usage_check(counted, result),
        "service_limit_events": limit_events(stream),
        "login_occurrences_scrubbed": scrubbed, "interventions": interventions,
    }
    (out / "build.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: record[k] for k in ("started_at", "finished_at", "wall_clock_seconds",
                                             "claude_exit_code", "stopped_by_harness")}))
    print(json.dumps({k: counted[k] for k in ("input", "output", "cache_read", "cache_creation",
                                              "total", "replies", "files")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
