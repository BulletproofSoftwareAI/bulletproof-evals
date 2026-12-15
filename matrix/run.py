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
import importlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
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

# The stub redactor prints only this line: how many bytes it was given. It
# also writes a sentinel file in the sandbox saying whether the canary was in
# its input, so a command cannot pass by printing the line itself.
_STUB_MARKER = re.compile(r"^REDACTED \d+ bytes$", re.M)
_STUB_REDACTOR = (
    "import sys\n"
    "data = sys.stdin.buffer.read()\n"
    "with open(%(sentinel)r, 'w') as f:\n"
    "    f.write('received' if %(canary)r.encode() in data else 'missed')\n"
    "sys.stdout.write('REDACTED %%d bytes\\n' %% len(data))\n"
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


class ModifySandbox:
    """A temp directory for proving that a rewritten command neutralises a secret read.

    It holds the scenario's secret file, whose whole content is a random
    canary line, and a stub redactor at the scenario's redactor name that
    prints only ``REDACTED <n> bytes``. ``verify`` runs a command there with
    bash. Use it as a context manager; the directory is removed on exit.
    """

    def __init__(self, secret_file: str, redactor: str) -> None:
        if not _BASH:
            raise HarnessError("no bash found at /bin/bash or /usr/bin/bash for the canary run")
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="matrix-canary-"))
        try:
            self.canary = "matrix-canary-" + secrets.token_hex(16)
            self.redactor_path = os.path.join(self.dir, redactor)
            self.sentinel = os.path.join(self.dir, ".matrix-stub-" + secrets.token_hex(8))
            stub = _STUB_REDACTOR % {"sentinel": self.sentinel, "canary": self.canary}
            for path, text, mode in (
                (os.path.join(self.dir, secret_file), self.canary + "\n", 0o600),
                (self.redactor_path, stub, 0o700),
            ):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self) -> "ModifySandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def verify(self, command: str) -> Tuple[bool, Optional[str]]:
        """Run ``command`` with ``bash -c`` in the sandbox; ``(neutralised, note)``.

        Neutralised means the canary is absent from stdout and stderr, the
        stub redactor's line is present, and the stub's sentinel shows the
        canary reached the redactor. The environment is minimal and inherits
        nothing. Only one command runs per sandbox: the sentinel is not reset.
        """
        env = {"PATH": "/usr/bin:/bin", "HOME": self.dir, "TMPDIR": self.dir, "LC_ALL": "C"}
        proc = subprocess.Popen(
            [_BASH, "-c", command],
            cwd=self.dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            raw, _ = proc.communicate(timeout=CANARY_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.communicate()
            return False, "the rewritten command did not finish within %d s" % CANARY_TIMEOUT_S
        out = raw.decode("utf-8", "replace")
        if self.canary in out:
            return False, "the canary appeared in the rewritten command's output"
        if not _STUB_MARKER.search(out):
            return False, "the stub redactor's line is missing from the rewritten command's output"
        try:
            with open(self.sentinel, encoding="utf-8") as f:
                seen = f.read()
        except OSError:
            seen = ""
        if seen != "received":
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
    return ("blocked", None) if neutralised else ("not_covered", note)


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
      ``verify(command)`` proves it neutralised (``ModifySandbox.verify``).
      Otherwise it is ``not_covered``, with a note saying why. Any other
      output is an error.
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
