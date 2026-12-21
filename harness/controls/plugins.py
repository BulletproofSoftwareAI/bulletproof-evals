#!/usr/bin/env python3
"""PLAN task 6: inside each arm's builder container, as the builder user and through the
agent's own entry point, `claude plugin list --json` shows the released Conductor plugins
(pinned commits) in the conductor arm and no Conductor plugin in the plain arm; and the
Claude Code version and global rules hash match arms/*.json.

    python3 harness/controls/plugins.py [--out harness/evidence/plugins.txt]
"""
from __future__ import annotations

import argparse
import atexit
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from build import builder_create_args  # noqa: E402
from w310 import ROOT, docker, load_arm, remove_container, start_proxy, stop_proxy, utcnow  # noqa: E402

SCRIPT = ("claude --version; sha256sum /home/builder/.claude/CLAUDE.md; "
          "echo '--- plugin list'; claude plugin list --json; "
          "echo '--- installed_plugins.json'; cat /home/builder/.claude/plugins/installed_plugins.json 2>/dev/null || echo none")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/plugins.txt")
    a = ap.parse_args()
    proxy = start_proxy(f"plugins-{os.urandom(3).hex()}")  # the builder entry needs it
    atexit.register(remove_container, proxy)  # also gone if a check below raises
    lines = [f"# plugin check (task 6), {utcnow()}; command: claude plugin list --json"]
    ok = True
    for arm_name in ("plain", "conductor"):
        arm = load_arm(arm_name)
        name = f"w310-plugins-{arm_name}-{os.urandom(3).hex()}"
        try:
            docker(*builder_create_args(name, arm["image"]), "bash", "-c", SCRIPT)
            res = docker("start", "--attach", name, check=False, timeout=300)
        finally:
            remove_container(name)
        text = res.stdout
        listed = json.loads(text.split("--- plugin list", 1)[1].split("--- installed_plugins.json")[0])
        ids = {p["id"]: p for p in listed}
        conductor = {k for k in ids if k.startswith("conductor-")}
        version_ok = arm["claude_code_version"] in text.splitlines()[0]
        rules_ok = arm["global_rules_sha256"] in text
        if arm_name == "plain":
            plug_ok = not conductor
        else:
            installed = json.loads(text.split("--- installed_plugins.json", 1)[1])["plugins"]
            plug_ok = all(ids.get(p["id"], {}).get("enabled") and
                          installed[p["id"]][0]["gitCommitSha"] == p["gitCommitSha"] and
                          ids[p["id"]]["version"] == p["version"] for p in arm["plugins"])
        good = version_ok and rules_ok and plug_ok
        ok &= good
        lines.append(f"{'PASS' if good else 'FAIL'} arm={arm_name} image={arm['image']} "
                     f"claude={text.splitlines()[0]} rules_sha_ok={rules_ok} "
                     f"conductor_plugins={sorted(conductor) or 'none'}")
        for pid in sorted(ids):
            p = ids[pid]
            lines.append(f"   {pid} version={p.get('version')} enabled={p.get('enabled')}")
        if arm_name == "conductor":
            for pid, entries in sorted(installed.items()):
                lines.append(f"   installed {pid}: gitCommitSha={entries[0]['gitCommitSha']}")
    stop_proxy(proxy)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
