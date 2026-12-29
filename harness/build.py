#!/usr/bin/env python3
"""Run one build (PLAN task 7): one fresh builder container, one prompt, no human.

    python3 harness/build.py --prd prd-a --arm plain --run 1 [--out DIR] [--max-hours 16]

The container sees only /work/PRD.md and its own fresh ~/.claude. It has no bind
mount of any host path, no Docker socket, no capabilities after the network fence.
Its only network is the internal w310-egress, and its only way out is a fresh egress
proxy that allows the Claude service and the package registries and nothing else
(images/squid.conf); the proxy's log of hosts is saved and summarised in build.json. Claude Code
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
import signal
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tokens as token_counter  # noqa: E402
from w310 import (BUILDER_ENV, BUILDER_LIMITS, DISALLOWED_TOOLS, EGRESS_NETWORK,  # noqa: E402
                  PRD_FILES, PROXY_CONF, PROXY_IMAGE, ROOT, docker, image_id, load_arm, remove_container, start_proxy, stop_proxy,
                  utcnow)


def builder_create_args(name: str, image: str, extra: tuple = ()) -> list[str]:
    """The exact `docker create` flags of every builder container (controls reuse them;
    `extra` only adds environment for a control's probe)."""
    return [
        "create", "--name", name, "--hostname", "w310-builder", "--network", EGRESS_NETWORK,
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "SETUID",
        "--cap-add", "SETGID", "--cap-add", "SETPCAP",  # SETPCAP: setpriv clears the bounding set
        "--security-opt", "no-new-privileges",
        *BUILDER_LIMITS,
        "-e", "CLAUDE_CODE_OAUTH_TOKEN", "-e", "ANTHROPIC_API_KEY=",
        "-e", "DISABLE_AUTOUPDATER=1",
        *[f for k, v in BUILDER_ENV.items() for f in ("-e", f"{k}={v}")],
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


def scrub(text: str, secret: str) -> tuple[str, int]:
    n = text.count(secret) if secret else 0
    if n:
        text = text.replace(secret, REDACTED)
    text, m = TOKEN_SHAPE.subn(REDACTED, text)
    return text, n + m


SCRUB_MAX_BYTES = 64 * 1024 * 1024


def scrub_tree(root: Path, secret: str, skipped: list | None = None) -> int:
    """Replace the login (and any token-shaped string) in every readable file up to
    SCRUB_MAX_BYTES; larger files are listed in `skipped` (they stay git-ignored)."""
    skipped = [] if skipped is None else skipped
    total = 0
    for path in [root] if root.is_file() else root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            if path.stat().st_size > SCRUB_MAX_BYTES:
                skipped.append(str(path.relative_to(root)))
                continue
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
    """Events where the service, not the build, limited the run: a rate-limit event whose
    status is not "allowed", an API retry or error with status 429/529, or an error
    result. Assistant and user text and the final result's text are never matched."""
    out = []
    for i, line in enumerate(stream.read_text(errors="replace").splitlines(), 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind, sub = event.get("type"), event.get("subtype")
        info = event.get("rate_limit_info") or {}
        error = event.get("error")
        status = event.get("error_status") or (error.get("status") if isinstance(error, dict) else None)
        hit = ((kind == "rate_limit_event" and info.get("status", "allowed") != "allowed")
               or (sub == "api_retry")
               or (status in (429, 529, "429", "529"))
               or (kind == "result" and event.get("is_error")))
        if hit:
            out.append({"line": i, "type": kind, "subtype": sub,
                        "status": info.get("status") or status,
                        "excerpt": json.dumps({k: v for k, v in event.items()
                                               if k not in ("result", "message")})[:200]})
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


def token_result(transcripts: Path, copied: bool, result: dict | None) -> tuple[dict | None, dict | None, list]:
    """(count, cross-check, problems). Whatever is wrong with a transcript costs the count, never the build's record."""
    if not copied:
        return None, None, ["no token count: the transcripts were not copied whole"]
    try:
        counted = token_counter.count(transcripts)
        if not counted["replies"]:
            raise ValueError("no assistant replies")
        return counted, model_usage_check(counted, result), []
    except Exception as exc:  # noqa: BLE001 - transcripts are untrusted; the detail stays on the operator's screen
        print(f"counting the tokens failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None, None, ["no token count: a transcript is missing, empty, cut or malformed"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prd", required=True, choices=sorted(PRD_FILES))
    ap.add_argument("--arm", required=True, choices=["plain", "conductor"])
    ap.add_argument("--run", required=True, type=int, choices=[1, 2, 3, 4])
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
    import hashlib
    if (hashlib.sha256(PROXY_CONF.read_bytes()).hexdigest() != arm["network"]["proxy_config_sha256"]
            or arm["network"]["proxy_image"] != PROXY_IMAGE or arm["environment"] != BUILDER_ENV
            or arm["disallowed_tools"] != DISALLOWED_TOOLS):
        sys.exit(f"the egress proxy or builder environment differs from arms/{a.arm}.json")
    out = a.out or ROOT / "runs" / a.prd / a.arm / f"run-{a.run}"
    for sub in ("workspace", "transcripts"):
        if (out / sub).exists():
            sys.exit(f"{out / sub} exists; a run is never repeated into the same directory")
    out.mkdir(parents=True, exist_ok=True)

    name = f"w310-build-{a.prd}-{a.arm}-{a.run}-{os.urandom(3).hex()}"
    command = ["claude", "-p", arm["prompt"], "--model", arm["model"], "--effort", arm["effort"],
               "--output-format", "stream-json", "--verbose", "--dangerously-skip-permissions",
               *arm.get("claude_args", []), "--disallowedTools", *arm["disallowed_tools"]]
    interventions = []
    keep = False
    proxy = None
    egress = {"allowed": {}, "denied": {}}
    awake = subprocess.Popen(["caffeinate", "-i", "-s", "-w", str(os.getpid())])

    def on_term(_sig, _frame):  # a kill is handled like Ctrl-C: stop and keep the container
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_term)
    try:
        proxy = start_proxy(name.removeprefix("w310-build-"))
        docker(*builder_create_args(name, arm["image"]), *command)
        keep = True  # from here until the build and transcripts are safely out
        place_prd(name, PRD_FILES[a.prd])
        stream = out / "stream.jsonl"
        started = utcnow()
        with open(stream, "w") as so, open(out / "stderr.log", "w") as se:
            proc = subprocess.Popen(["docker", "start", "--attach", name], stdout=so, stderr=se)
            try:
                proc.wait(timeout=a.max_hours * 3600)
                stopped_by_harness = False
            except KeyboardInterrupt:
                # The operator stopped the run: stop the agent, keep the container.
                docker("stop", "--time", "30", name, check=False)
                proc.wait()
                raise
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
        docker("cp", f"{name}:/work", out / "workspace")
        try:
            docker("cp", f"{name}:/home/builder/.claude/projects", out / "transcripts")
            keep = False
        except Exception as exc:  # noqa: BLE001 - the build itself is safe; only its token count is not
            print(f"copying the transcripts failed: {exc}", file=sys.stderr)
    finally:
        awake.terminate()
        if proxy:
            try:
                egress = stop_proxy(proxy, out)
            except Exception as exc:  # never let this skip the builder's cleanup below
                print(f"stopping the proxy failed: {exc}", file=sys.stderr)
                remove_container(proxy)
        if keep:
            docker("stop", "--time", "30", name, check=False)
            print(f"run interrupted or copy-out failed: container {name} is KEPT (stopped) so "
                  f"nothing is lost; copy /work and /home/builder/.claude/projects out, then "
                  f"docker rm {name} (its environment holds the login)", file=sys.stderr)
        else:
            remove_container(name)

    too_big = []
    scrubbed = scrub_tree(out, os.environ["CLAUDE_CODE_OAUTH_TOKEN"], too_big)
    result = token_counter.stream_result(stream)
    counted, cross, problems = token_result(out / "transcripts", not keep, result)
    ratio = cross and cross["total_ratio"]
    if cross and (ratio is None or not 0.9 <= ratio <= 1.1):
        problems.append(f"transcript token total is {ratio} x the stream's modelUsage total "
                        "(outside 0.9-1.1): check before using the count")
    record = {
        "prd_id": a.prd, "arm": a.arm, "run_index": a.run,
        "image": arm["image"], "image_id": arm["image_id"],
        "model": arm["model"], "effort": arm["effort"], "prompt": arm["prompt"],
        "claude_args": arm.get("claude_args", []),
        "started_at": started, "finished_at": finished, "wall_clock_seconds": seconds,
        "claude_exit_code": exit_code, "stopped_by_harness": stopped_by_harness,
        "stream_result": result, "final_message": final_message(stream),
        "transcripts_copied": not keep, "tokens": counted, "token_cross_check": cross, "problems": problems,
        "service_limit_events": limit_events(stream),
        "egress": egress,
        "login_occurrences_scrubbed": scrubbed, "scrub_skipped_large_files": too_big,
        "interventions": interventions,
    }
    text, late = scrub(json.dumps(record, indent=2, sort_keys=True) + "\n",
                       os.environ["CLAUDE_CODE_OAUTH_TOKEN"])
    if late:
        text = text.replace('"login_occurrences_scrubbed": %d' % scrubbed,
                            '"login_occurrences_scrubbed": %d' % (scrubbed + late))
    (out / "build.json").write_text(text)
    print(json.dumps({k: record[k] for k in ("started_at", "finished_at", "wall_clock_seconds",
                                             "claude_exit_code", "stopped_by_harness")}))
    print(json.dumps(counted and {k: counted[k] for k in ("input", "output", "cache_read", "cache_creation",
                                                          "total", "replies", "files")}))
    for problem in problems:
        print(f"PROBLEM: {problem}", file=sys.stderr)
    return 0 if counted else 1


if __name__ == "__main__":
    sys.exit(main())
