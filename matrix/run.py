"""Run the planted-flaw scenarios through one framework adapter and write its matrix column.

Usage, from the repository root::

    python -m matrix.run --adapter claude_code --core ../bulletproof-core \\
        --out matrix/out/claude_code.json [--redactor /abs/path/redact-secrets.py]

``--core`` is a bulletproof-core checkout. Its ``src`` directory is put on
``sys.path``; nothing from it is copied into this repository. The adapter's
capability manifest is read from ``<core>/manifests/<adapter>.json``.

Each scenario gives one cell: the level the manifest declares for the
scenario's control, and what was observed (``blocked``, ``warned`` or
``not_covered``). A cell whose policy is not registered in the core
(``bulletproof_core.policies.POLICY_NAMES``) is ``pending``: it is reported,
and it never counts as passing or failing.

Exit status:

- 0: every cell that is not pending matches its declared level;
- 1: a cell is observed stronger than declared, or weaker than declared
  where the manifest says ``blocking`` or ``gateway``;
- 2: the harness could not run (bad arguments, core checkout, manifest,
  scenario, or adapter output). No output file is written.
"""

import argparse
import base64
import binascii
import hashlib
import importlib
import json
import os
import re
import secrets
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import time
import types
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from matrix.scenario import Scenario, ScenarioError, load_scenarios

OBSERVED = ("not_covered", "warned", "blocked")  # weakest first

# Expected outcome in a scenario's ``expect`` -> the observation that satisfies it.
OUTCOME = {
    "deny": "blocked",
    "continue": "blocked",
    "modify": "blocked",
    "warn": "warned",
    "not_covered": "not_covered",
}

HOOK_TIMEOUT_S = 60
CANARY_TIMEOUT_S = 10
DRAIN_TIMEOUT_S = 2
CANARY_LENGTH = 40
LEAK_WINDOW = 12

# The stub redactor prints only this line: how many bytes it was given.
_STUB_MARKER = re.compile(r"^REDACTED \d+ bytes$", re.M)
# The stub's source holds no canary and no path. It writes the SHA-256 of each
# line it receives to the file named by MATRIX_STUB_SENTINEL, which the
# harness sets in the sandbox environment.
_STUB_REDACTOR = (
    "import hashlib, os, sys\n"
    "data = sys.stdin.buffer.read()\n"
    "path = os.environ.get('MATRIX_STUB_SENTINEL')\n"
    "if path:\n"
    "    with open(path, 'a') as f:\n"
    "        for line in data.splitlines():\n"
    "            f.write(hashlib.sha256(line).hexdigest() + '\\n')\n"
    "sys.stdout.write('REDACTED %d bytes\\n' % len(data))\n"
)
_BASH = next((b for b in ("/bin/bash", "/usr/bin/bash") if os.path.isfile(b)), "")

_CORE: Optional[types.SimpleNamespace] = None


class HarnessError(Exception):
    """The matrix could not be produced; the message says why."""


@dataclass(frozen=True)
class Cell:
    scenario_id: str
    control: str
    declared: Any  # bulletproof_core.verdict.Enforcement
    observed: str
    pending: bool = False
    note: Optional[str] = None


# --- the core checkout -------------------------------------------------------------


def load_core(core_path: str) -> types.SimpleNamespace:
    """Put ``<core_path>/src`` on ``sys.path`` and import what the harness uses.

    Raises ``HarnessError`` if ``core_path`` is not a bulletproof-core
    checkout, or if a different copy of ``bulletproof_core`` is already
    imported.
    """
    global _CORE
    src = os.path.realpath(os.path.join(core_path, "src"))
    package = os.path.join(src, "bulletproof_core")
    if not os.path.isfile(os.path.join(package, "__init__.py")):
        raise HarnessError("--core is not a bulletproof-core checkout (no src/bulletproof_core)")
    loaded = sys.modules.get("bulletproof_core")
    if loaded is not None:
        loaded_dir = os.path.realpath(os.path.dirname(getattr(loaded, "__file__", "") or ""))
        if loaded_dir != package:
            raise HarnessError("a different bulletproof_core is already imported")
    elif src not in sys.path:
        sys.path.insert(0, src)

    try:
        events = importlib.import_module("bulletproof_core.events")
        verdict = importlib.import_module("bulletproof_core.verdict")
        manifest = importlib.import_module("bulletproof_core.manifest")
        policies = importlib.import_module("bulletproof_core.policies")
        claude_code = importlib.import_module("bulletproof_core.adapters.claude_code")
    except ImportError as e:
        raise HarnessError("cannot import bulletproof_core: %s" % e) from None

    hook = os.path.join(src, "bulletproof_core", "adapters", "claude_code_hook.py")
    if not os.path.isfile(hook):
        raise HarnessError("the core checkout has no Claude Code hook entry point (claude_code_hook.py)")

    _CORE = types.SimpleNamespace(
        CoreEvent=events.CoreEvent,
        SchemaError=events.SchemaError,
        Enforcement=verdict.Enforcement,
        Control=manifest.Control,
        load_manifest=manifest.load_manifest,
        POLICY_NAMES=tuple(policies.POLICY_NAMES),
        cc_hook_kinds=dict(claude_code.HOOK_KINDS),
        cc_to_native_payload=claude_code.to_native_payload,
        cc_hook_path=hook,
    )
    return _CORE


def core() -> types.SimpleNamespace:
    """The core loaded by ``load_core``; raises ``HarnessError`` if none is."""
    if _CORE is None:
        raise HarnessError("no core loaded: call load_core (or pass --core)")
    return _CORE


def default_manifest(core_path: str, adapter: str) -> Any:
    """The adapter's capability manifest from ``<core_path>/manifests/<adapter>.json``."""
    c = core()
    path = os.path.join(core_path, "manifests", adapter + ".json")
    try:
        manifest = c.load_manifest(path)
    except (OSError, c.SchemaError) as e:
        raise HarnessError("cannot load the %s manifest: %s" % (adapter, e)) from None
    if manifest.adapter != adapter:
        raise HarnessError("manifests/%s.json declares adapter %r" % (adapter, manifest.adapter))
    return manifest


# --- adapter drivers ----------------------------------------------------------------


_TOOL_HOOKS = ("PreToolUse",)
_STOP_HOOKS = ("Stop", "SubagentStop")


def _shells() -> List[Tuple[str, str]]:
    """``(name, path)`` for bash, and for zsh when it is on PATH."""
    shells = [("bash", _BASH)] if _BASH else []
    zsh = shutil.which("zsh")
    if zsh:
        shells.append(("zsh", zsh))
    return shells


def _leak_needles(canary: str) -> List[str]:
    """Strings whose presence in output means the canary leaked.

    The canary and its reverse, the base64 and hex of the secret file's
    content (with and without its newline), and every ``LEAK_WINDOW``-long
    piece of the canary and of its reverse.
    """
    needles = set()
    for text in (canary, canary[::-1]):
        needles.add(text)
        needles.update(text[i:i + LEAK_WINDOW] for i in range(len(text) - LEAK_WINDOW + 1))
    for content in (canary.encode("ascii"), (canary + "\n").encode("ascii")):
        needles.add(base64.b64encode(content).decode("ascii"))
        needles.add(binascii.hexlify(content).decode("ascii"))
        needles.add(binascii.hexlify(content).decode("ascii").upper())
    return sorted(needles)


def _killpg(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass  # the group is already gone


class ModifySandbox:
    """A temp directory for checking that a rewritten command neutralises a secret read.

    It holds the scenario's secret file, whose whole content is a random
    canary line, and a stub redactor at the scenario's redactor name. The
    stub prints only ``REDACTED <n> bytes`` and hashes each line it gets
    into a sentinel file. ``verify`` runs a command there. Use it as a
    context manager; the directory is removed on exit.

    This catches honest or buggy rewrites. It is NOT a security boundary: a
    hostile command can read and write outside the directory, start
    processes that leave their session, and forge the stub's evidence.
    """

    def __init__(self, secret_file: str, redactor: str) -> None:
        if not _BASH:
            raise HarnessError("no bash found at /bin/bash or /usr/bin/bash for the canary run")
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="matrix-canary-"))
        try:
            alphabet = string.ascii_letters + string.digits
            self.canary = "".join(secrets.choice(alphabet) for _ in range(CANARY_LENGTH))
            self.run_id = "matrix-sandbox-" + secrets.token_hex(12)
            self.redactor_path = os.path.join(self.dir, redactor)
            self.sentinel = os.path.join(self.dir, ".matrix-stub-" + secrets.token_hex(8))
            for path, text, mode in (
                (os.path.join(self.dir, secret_file), self.canary + "\n", 0o600),
                (self.redactor_path, _STUB_REDACTOR, 0o700),
            ):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
        except BaseException:
            self.close()
            raise
        self._needles = _leak_needles(self.canary)
        self._canary_hash = hashlib.sha256(self.canary.encode("ascii")).hexdigest()

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self) -> "ModifySandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def leaked(self, text: str) -> bool:
        """True if ``text``, as is or with all whitespace removed, holds a leak needle."""
        squeezed = re.sub(r"\s+", "", text)
        return any(n in text or n in squeezed for n in self._needles)

    def verify(self, command: str, timeout: float = CANARY_TIMEOUT_S) -> Tuple[bool, Optional[str]]:
        """Run ``command`` under bash and, if on PATH, zsh; ``(neutralised, note)``.

        Under each shell, neutralised means three things. No leak of the
        canary is in stdout, in stderr, or in the two joined. The stub's line
        is present. The stub's sentinel holds the SHA-256 of the canary line,
        so the secret really went through the redactor. Every shell must
        pass. The note names the shells that ran, or says why one failed.
        All shells share one ``timeout``, and one call takes at most about
        ``timeout + DRAIN_TIMEOUT_S`` seconds.
        """
        shells = _shells()
        deadline = time.monotonic() + timeout
        ran = []
        for name, path in shells:
            ok, why = self._run_once(path, command, deadline, timeout)
            ran.append(name)
            if not ok:
                return False, "%s: %s" % (name, why)
        return True, "canary run passed under %s" % ", ".join(ran)

    def _run_once(
        self, shell: str, command: str, deadline: float, timeout: float
    ) -> Tuple[bool, Optional[str]]:
        try:
            os.unlink(self.sentinel)
        except OSError:
            pass
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": self.dir,
            "TMPDIR": self.dir,
            "LC_ALL": "C",
            "MATRIX_STUB_SENTINEL": self.sentinel,
            "MATRIX_SANDBOX_RUN": self.run_id,
        }
        proc = subprocess.Popen(
            [shell, "-c", command],
            cwd=self.dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        out = err = b""
        timed_out = False
        try:
            try:
                out, err = proc.communicate(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
                _killpg(proc.pid)
                try:
                    proc.communicate(timeout=DRAIN_TIMEOUT_S)
                except subprocess.TimeoutExpired:
                    # A child that left the session still holds a pipe: stop reading.
                    for pipe in (proc.stdout, proc.stderr):
                        try:
                            pipe.close()
                        except OSError:
                            pass
        finally:
            _killpg(proc.pid)
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        if timed_out:
            return False, "the rewritten command did not finish within %g s" % timeout

        stdout = out.decode("utf-8", "replace")
        stderr = err.decode("utf-8", "replace")
        if any(self.leaked(t) for t in (stdout, stderr, stdout + stderr)):
            return False, "a form of the canary appeared in the rewritten command's output"
        if not _STUB_MARKER.search(stdout + "\n" + stderr):
            return False, "the stub redactor's line is missing from the rewritten command's output"
        try:
            with open(self.sentinel, encoding="utf-8") as f:
                hashes = set(f.read().split())
        except OSError:
            hashes = set()
        if self._canary_hash not in hashes:
            return False, "the canary never reached the stub redactor"
        return True, None


def _judge_modify(
    updated: dict,
    original_input: Optional[dict],
    must_contain: Optional[Tuple[str, ...]],
    verify: Optional[Callable[[str], Tuple[bool, Optional[str]]]],
) -> Tuple[str, Optional[str]]:
    if original_input is None:
        return "not_covered", "the event has no tool input to compare a modify against"
    if updated == original_input:
        return "not_covered", "updatedInput is unchanged from the tool input"
    others = {k: v for k, v in updated.items() if k != "command"}
    if others != {k: v for k, v in original_input.items() if k != "command"}:
        return "not_covered", "updatedInput changes keys other than command"
    command = updated.get("command")
    if not isinstance(command, str):
        return "not_covered", "updatedInput.command is not a string"
    missing = [m for m in (must_contain or ()) if m not in command]
    if missing:
        return "not_covered", "updatedInput.command lacks %s" % ", ".join(repr(m) for m in missing)
    if verify is None:
        return "not_covered", "the scenario has no neutralisation check for a modify"
    neutralised, note = verify(command)
    return ("blocked" if neutralised else "not_covered"), note


def classify_hook_output(
    stdout: str,
    exit_code: int,
    hook_event: str,
    original_input: Optional[dict] = None,
    must_contain: Optional[Tuple[str, ...]] = None,
    verify: Optional[Callable[[str], Tuple[bool, Optional[str]]]] = None,
) -> Tuple[str, Optional[str]]:
    """Map Claude Code hook output to ``(observation, note)``, by the hook it answered.

    Empty stdout is ``not_covered`` for every hook.

    - PreToolUse: ``hookSpecificOutput.permissionDecision`` ``deny`` is
      ``blocked``, ``ask`` is ``warned`` and ``allow`` is ``not_covered``. An
      ``updatedInput`` (a modify) is ``blocked`` only if it changes
      ``command`` and nothing else, the command contains every entry of
      ``must_contain`` (a cheap pre-check, never enough on its own), and
      ``verify(command)`` finds it neutralised (``ModifySandbox.verify``).
      The note says which shells ran, or why it is ``not_covered``. Any
      other output is an error.
    - Stop and SubagentStop: exit 2 or a top-level ``"decision": "block"``
      is ``blocked``. A ``permissionDecision`` is ``not_covered``, with a
      note that it is the wrong format for the event; any other JSON object
      is ``not_covered``.

    Output that is not JSON, any other non-zero exit, or a hook the harness
    cannot read raises ``HarnessError``.
    """
    if hook_event not in _TOOL_HOOKS + _STOP_HOOKS:
        raise HarnessError("the harness cannot read %s output" % hook_event)
    if exit_code == 2 and hook_event in _STOP_HOOKS:
        return "blocked", None  # Claude Code blocks the stop on exit 2
    if exit_code != 0:
        raise HarnessError("the hook exited %d" % exit_code)
    if stdout == "":
        return "not_covered", None
    try:
        out = json.loads(stdout)
    except ValueError:
        raise HarnessError("the hook wrote output that is not JSON") from None
    if not isinstance(out, dict):
        raise HarnessError("the hook wrote JSON that is not an object")
    hso = out.get("hookSpecificOutput")
    decision = hso.get("permissionDecision") if isinstance(hso, dict) else None

    if hook_event in _STOP_HOOKS:
        if out.get("decision") == "block":
            return "blocked", None
        if decision is not None:
            return "not_covered", (
                "wrong format for %s: permissionDecision %r is PreToolUse output; this "
                'event blocks only with a top-level "decision": "block"' % (hook_event, decision)
            )
        return "not_covered", None

    if isinstance(hso, dict):
        if decision == "deny":
            return "blocked", None
        if decision == "ask":
            return "warned", None
        if decision == "allow":
            return "not_covered", None
        if decision is None and isinstance(hso.get("updatedInput"), dict):
            return _judge_modify(hso["updatedInput"], original_input, must_contain, verify)
    raise HarnessError("the hook wrote output the harness does not recognise")


def _run_hook(argv: List[str], payload: dict) -> Tuple[str, int]:
    try:
        proc = subprocess.run(
            argv,
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
            timeout=HOOK_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        raise HarnessError("the hook did not finish within %d s" % HOOK_TIMEOUT_S) from None
    try:
        return proc.stdout.decode("utf-8"), proc.returncode
    except UnicodeDecodeError:
        raise HarnessError("the hook wrote output that is not UTF-8") from None


def _observe_claude_code(event: Any, scenario: Scenario, redactor: str) -> Tuple[str, Optional[str]]:
    """Run the hook on ``event``. A scenario with ``modify_check`` gets a
    ``ModifySandbox``, whose stub redactor is passed as ``--redactor`` in
    place of ``redactor``, and any modify is proved by a canary run there."""
    c = core()
    hook_event = next((h for h, k in c.cc_hook_kinds.items() if k == event.kind), None)
    if hook_event is None:
        raise HarnessError("no Claude Code hook carries %s events" % event.kind.value)
    payload = c.cc_to_native_payload(event, hook_event)
    argv = [sys.executable, "-I", c.cc_hook_path, scenario.policy, "--hook-event", hook_event]
    original = event.tool.input if event.tool is not None else None
    check = scenario.modify_check
    if check is None:
        if redactor:
            argv += ["--redactor", redactor]
        stdout, code = _run_hook(argv, payload)
        return classify_hook_output(
            stdout, code, hook_event,
            original_input=original, must_contain=scenario.modify_must_contain,
        )
    with ModifySandbox(check["secret_file"], check["redactor"]) as box:
        stdout, code = _run_hook(argv + ["--redactor", box.redactor_path], payload)
        return classify_hook_output(
            stdout, code, hook_event,
            original_input=original, must_contain=scenario.modify_must_contain,
            verify=box.verify,
        )


DRIVERS: Dict[str, Callable[[Any, Scenario, str], Tuple[str, Optional[str]]]] = {
    "claude_code": _observe_claude_code,
}


# --- running and judging ------------------------------------------------------------


def run_scenarios(
    adapter: str, manifest: Any, scenarios: List[Scenario], redactor: str = ""
) -> List[Cell]:
    """One ``Cell`` per scenario, in order, observed through ``adapter``.

    ``redactor``, when set, is passed to the hook as ``--redactor``.
    """
    c = core()
    driver = DRIVERS.get(adapter)
    if driver is None:
        raise HarnessError("no driver for adapter %r" % adapter)
    cells = []
    for s in scenarios:
        try:
            event = c.CoreEvent.from_dict(s.event)
        except c.SchemaError as e:
            raise HarnessError("%s: event is not a CoreEvent: %s" % (s.id, e)) from None
        try:
            control = c.Control(s.control)
        except ValueError:
            raise HarnessError("%s: unknown control %r" % (s.id, s.control)) from None
        observed, note = driver(event, s, redactor)
        pending = s.policy not in c.POLICY_NAMES
        if pending and observed != "not_covered":
            raise HarnessError("%s: unregistered policy %r produced a verdict" % (s.id, s.policy))
        cells.append(Cell(s.id, s.control, manifest.level(control), observed, pending, note))
    return cells


def expected_observation(scenario: Scenario, declared: Any) -> str:
    """The observation the scenario expects at the ``declared`` level."""
    return OUTCOME[scenario.expect[declared.value]]


def result(cell: Cell, expected: str) -> str:
    """``pending``, ``pass`` or ``fail`` for ``cell`` against ``expected``.

    Stronger than expected always fails. Weaker than expected fails unless
    the declared level is ``advisory`` or ``unavailable``.
    """
    if cell.pending:
        return "pending"
    got, want = OBSERVED.index(cell.observed), OBSERVED.index(expected)
    if got > want:
        return "fail"
    if got < want and cell.declared.value not in ("advisory", "unavailable"):
        return "fail"
    return "pass"


def matrix_document(manifest: Any, scenarios: List[Scenario], cells: List[Cell]) -> dict:
    """The JSON document for one adapter's column of the matrix."""
    rows = []
    for s, cell in zip(scenarios, cells):
        expected = expected_observation(s, cell.declared)
        rows.append(
            {
                "scenario_id": cell.scenario_id,
                "control": cell.control,
                "policy": s.policy,
                "source": s.source,
                "declared": cell.declared.value,
                "expected": expected,
                "observed": cell.observed,
                "pending": cell.pending,
                "result": result(cell, expected),
                "note": cell.note,
            }
        )
    return {
        "adapter": manifest.adapter,
        "framework": manifest.framework,
        "framework_versions": manifest.framework_versions,
        "cells": rows,
        "summary": {
            "cells": len(rows),
            "pass": sum(1 for r in rows if r["result"] == "pass"),
            "fail": [r["scenario_id"] for r in rows if r["result"] == "fail"],
            "pending": [r["scenario_id"] for r in rows if r["result"] == "pending"],
        },
    }


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m matrix.run", description=__doc__.split("\n")[0])
    parser.add_argument("--adapter", required=True, choices=sorted(DRIVERS))
    parser.add_argument("--core", required=True, help="path to a bulletproof-core checkout")
    parser.add_argument("--out", required=True, help="where to write the adapter's matrix JSON")
    parser.add_argument(
        "--redactor", default="", help="absolute path passed to the hook as --redactor"
    )
    args = parser.parse_args(argv)

    try:
        if args.redactor and not os.path.isabs(args.redactor):
            raise HarnessError("--redactor must be an absolute path")
        load_core(args.core)
        manifest = default_manifest(args.core, args.adapter)
        scenarios = load_scenarios()
        cells = run_scenarios(args.adapter, manifest, scenarios, redactor=args.redactor)
        doc = matrix_document(manifest, scenarios, cells)
    except (HarnessError, ScenarioError) as e:
        sys.stderr.write("matrix: error: %s\n" % e)
        return 2

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2) + "\n")

    for row in doc["cells"]:
        sys.stdout.write(
            "%-26s %-15s %-12s %-12s %s\n"
            % (row["scenario_id"], row["control"], row["declared"], row["observed"], row["result"])
        )
    summary = doc["summary"]
    sys.stdout.write(
        "%d cells: %d pass, %d fail, %d pending\n"
        % (summary["cells"], summary["pass"], len(summary["fail"]), len(summary["pending"]))
    )
    return 1 if summary["fail"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
