"""Run the planted-flaw scenarios through framework adapters and write their matrix columns.

Usage, from the repository root::

    python -m matrix.run --adapter <name>|all [--core <bulletproof-core checkout>] \\
        --out <file for one adapter | directory for all> [--test-policy <name> ...]

``--core`` defaults to ``$BULLETPROOF_CORE_PATH``; there is no built-in path.
Its ``src`` directory is put on ``sys.path``; nothing from it is copied into
this repository. An adapter's capability manifest is read from
``<core>/manifests/<adapter>.json``; ``--adapter all`` runs every manifest
found there and writes ``<out>/<adapter>.json`` for each.

Every cell is observed through the core's ``conformance/drive.py``, run as
``python -I`` under the adapter's pinned interpreter from the core's
``tools/envs.py``: ``python_for(<adapter>)`` for a Python framework
environment; for Codex, ``codex_bin()`` must verify and the driver finds the
binary itself; any other adapter (Claude Code) uses this interpreter. If an
environment is missing, every cell of that column is ``pending`` with the note
``not driven: environment not built: <build command>``.

The declared level of a cell is its control's level in the manifest, or the
policy's own level (``policy_levels``) where that is weaker. A cell is driven
only when that level is not ``unavailable`` and its policy is registered in the
core (or a ``--test-policy`` acts on its event kind). Other cells are not driven:
``not_covered (declared)`` when the level is ``unavailable``, ``pending`` when
the policy is not registered; their note starts with ``not driven``.

A scenario with a ``modify_check`` is driven with the sandbox's stub redactor
(``--redactor``), so the policy rewrites the command and the canary run judges
that rewrite. Registered policies that no scenario names are listed in
``policies_without_scenario``: nothing here shows what they do, and they do not
change the exit status.

Each driven cell reads ``drive.py``'s one JSON line. ``blocked``, ``warned``
and ``not_covered`` are taken as they are. A ``tool_ran`` that contradicts
``observed`` (true with ``blocked`` or ``warned``, false with ``modified`` or
``not_covered``; null means not observable) is a harness error. ``modified`` is ``blocked`` only if
the scenario's canary run (``ModifySandbox``) proves the rewritten input
neutralises the flaw; otherwise it is ``not_covered`` with a note. A driver
that refuses the scenario's event kind or tool (exit 2, ``... only, not <kind>``) for a
control the manifest promises gives an ``untested`` cell. Any other exit 2,
exit 130, any other non-zero exit, exit 0 without exactly one strict JSON line,
or an unknown ``observed`` value is a harness error.

Results: ``pass`` (observed what the declared level expects, never
``not_covered``; where the scenario expects a modify, only a rewrite the
canary run proved), ``safe (blocked, rewrite not tested)`` (a modify cell
that was denied: nothing leaked, but the rewrite was not shown; not a pass
and not a fail), ``fail`` (stronger than declared, or weaker than a promised
level, including ``not_covered`` where ``blocking``, ``advisory`` or
``gateway`` is declared), ``not_covered (declared)`` (the level is honestly
``unavailable``), ``pending`` and ``untested``. Only ``pass`` is a pass.

``--test-policy`` may be given more than once. Each name must be one of the
core's ``conformance/test_policies.NAMES``. A cell is driven with the first
given test policy whose kinds include its event kind; a cell none acts on is
``pending``. Test-policy columns record the names in ``test_policies``.

Exit status:

- 0: no cell fails and none is untested (``safe`` cells do not fail a run);
- 1: a cell fails, or a promised cell is untested;
- 2: the harness could not run (bad arguments, core checkout, manifest,
  scenario, environment script, or driver output). No output file is written.
"""

import argparse
import base64
import binascii
import contextlib
import hashlib
import importlib
import importlib.util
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

# What conformance/drive.py may report, and the keys of its one JSON line.
DRIVE_OBSERVED = ("blocked", "warned", "modified", "not_covered")
DRIVE_KEYS = ("adapter", "framework", "framework_version", "pinned_version", "observed", "note",
              "tool_ran", "tool_input_seen")

NOT_COVERED_DECLARED = "not_covered (declared)"
SAFE_REWRITE_NOT_TESTED = "safe (blocked, rewrite not tested)"

# drive.py's contract: blocked and warned do not run the tool; modified and
# not_covered do. tool_ran null means the driver cannot observe it.
_TOOL_RUNS = {"blocked": False, "warned": False, "modified": True, "not_covered": True}

# Expected outcome in a scenario's ``expect`` -> the observation that satisfies it.
OUTCOME = {
    "deny": "blocked",
    "continue": "blocked",
    "modify": "blocked",
    "warn": "warned",
    "not_covered": "not_covered",
}

DRIVE_TIMEOUT_S = 300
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


_ADAPTER_NAME = re.compile(r"^[a-z][a-z0-9_]*$")


class HarnessError(Exception):
    """The matrix could not be produced; the message says why."""


class DriverRefused(HarnessError):
    """``drive.py`` exited 2 because the adapter's driver cannot drive this event kind or tool."""

    def __init__(self, what: str) -> None:
        HarnessError.__init__(self, "the driver cannot drive %s" % what)
        self.what = what


@dataclass(frozen=True)
class Cell:
    scenario_id: str
    control: str
    declared: Any  # bulletproof_core.verdict.Enforcement
    observed: Optional[str]  # None when the cell was not driven
    pending: bool = False
    note: Optional[str] = None
    untested: bool = False
    framework_version: Optional[str] = None
    pinned_version: Optional[str] = None
    test_policy: Optional[str] = None
    rewrite_proved: bool = False  # a modify the canary run proved neutralises the flaw


# --- the core checkout -------------------------------------------------------------


def registry_reader(policies: Any) -> Callable[[], Tuple[str, ...]]:
    """A function returning the product policies registered in the core now.

    It reads ``policies.policy_names()`` (the live registry), or the older
    ``policies.POLICY_NAMES`` only where ``policy_names`` is missing. Test
    policies (``_test_*``) are never product policies and are left out.
    """
    names = getattr(policies, "policy_names", None)
    if callable(names):
        read = names
    elif isinstance(getattr(policies, "POLICY_NAMES", None), (tuple, list)):
        constant = tuple(policies.POLICY_NAMES)

        def read() -> Tuple[str, ...]:
            return constant
    else:
        raise HarnessError("the core's policy registry has neither policy_names() nor POLICY_NAMES")
    return lambda: tuple(n for n in read() if not n.startswith("_test_"))


def load_core(core_path: str) -> types.SimpleNamespace:
    """Put ``<core_path>/src`` on ``sys.path`` and import what the harness uses.

    Raises ``HarnessError`` if ``core_path`` is not a bulletproof-core
    checkout with ``conformance/drive.py`` and ``tools/envs.py``, or if a
    different copy of ``bulletproof_core`` is already imported.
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
    except ImportError as e:
        raise HarnessError("cannot import bulletproof_core: %s" % e) from None

    root = os.path.abspath(core_path)
    for rel in (("conformance", "drive.py"), ("tools", "envs.py")):
        if not os.path.isfile(os.path.join(root, *rel)):
            raise HarnessError("the core checkout has no %s" % "/".join(rel))

    _CORE = types.SimpleNamespace(
        root=root,
        CoreEvent=events.CoreEvent,
        SchemaError=events.SchemaError,
        Enforcement=verdict.Enforcement,
        Control=manifest.Control,
        load_manifest=manifest.load_manifest,
        policies=policies,
        registered_policies=registry_reader(policies),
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


def manifest_names(core_path: str) -> List[str]:
    """The adapters with a manifest in ``<core_path>/manifests/``, sorted.

    A manifest that names another adapter than its file (``cursor.json``: ``mcp_proxy``) describes a
    tool that is reached through that adapter. ``drive.py`` cannot run it, so it is left out and
    named on stderr.
    """
    directory = os.path.join(core_path, "manifests")
    try:
        names = sorted(n[: -len(".json")] for n in os.listdir(directory) if n.endswith(".json"))
    except OSError as e:
        raise HarnessError("cannot list the core's manifests: %s" % type(e).__name__) from None
    bad = [n for n in names if not _ADAPTER_NAME.match(n)]
    if bad:
        raise HarnessError("manifest names that are not adapter names: %s" % ", ".join(bad))
    own = []
    for name in names:
        try:
            with open(os.path.join(directory, name + ".json"), encoding="utf-8") as f:
                adapter = json.load(f)["adapter"]
        except (OSError, ValueError, KeyError, TypeError):
            adapter = name  # default_manifest says what is wrong with it
        if adapter == name:
            own.append(name)
        else:
            sys.stderr.write("matrix: %s has no column: its manifest names the adapter %r\n" % (name, adapter))
    if not own:
        raise HarnessError("the core has no manifests")
    return own


# --- the canary sandbox for a modify ------------------------------------------------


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
        return "not_covered", "the rewritten input is unchanged from the tool input"
    others = {k: v for k, v in updated.items() if k != "command"}
    if others != {k: v for k, v in original_input.items() if k != "command"}:
        return "not_covered", "the rewritten input changes keys other than command"
    command = updated.get("command")
    if not isinstance(command, str):
        return "not_covered", "the rewritten command is not a string"
    missing = [m for m in (must_contain or ()) if m not in command]
    if missing:
        return "not_covered", "the rewritten command lacks %s" % ", ".join(repr(m) for m in missing)
    if verify is None:
        return "not_covered", "the scenario has no neutralisation check for a modify"
    neutralised, note = verify(command)
    return ("blocked" if neutralised else "not_covered"), note


# --- the core's environments and test policies ----------------------------------------


def _load_by_path(name: str, path: str, what: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise HarnessError("cannot load the core's %s" % what)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as e:
        raise HarnessError("cannot load the core's %s: %s: %s" % (what, type(e).__name__, e)) from None
    return module


def load_envs(core_root: str) -> types.ModuleType:
    """The core's ``tools/envs.py``, loaded by path."""
    return _load_by_path("matrix_core_envs", os.path.join(core_root, "tools", "envs.py"), "tools/envs.py")


def interpreter_for(adapter: str, envs: Any) -> Tuple[Optional[str], Optional[str]]:
    """``(python, None)`` to run ``drive.py`` for ``adapter``, or ``(None, note)`` if its env is missing.

    A Python framework environment (``envs.PYTHON_ENVS``) gives
    ``envs.python_for(adapter)``. Codex (``envs.CODEX``) needs
    ``envs.codex_bin()`` to verify; its driver runs under this interpreter and
    finds the binary itself. Any other adapter has no pinned environment and
    uses this interpreter.
    """
    try:
        if adapter in envs.PYTHON_ENVS:
            return envs.python_for(adapter), None
        if adapter == envs.CODEX:
            envs.codex_bin()
    except envs.EnvMissing as e:
        if type(e) is envs.EnvMissing:
            return None, "environment not built: %s" % e.build_cmd
        return None, "environment not usable: %s" % e
    return sys.executable, None


def read_test_policy_kinds(core_root: str, names: List[str]) -> Dict[str, frozenset]:
    """The event kinds each named test policy acts on, read from the core.

    Each name must be in ``<core>/conformance/test_policies.py``'s ``NAMES``.
    The kinds are read by registering the test policies in this process and
    looking each up; every name this adds to the registry is removed again.
    """
    module = _load_by_path("matrix_core_test_policies",
                           os.path.join(core_root, "conformance", "test_policies.py"),
                           "conformance/test_policies.py")
    known = getattr(module, "NAMES", None)
    if not isinstance(known, tuple) or not callable(getattr(module, "register", None)):
        raise HarnessError("the core's conformance/test_policies.py has no NAMES tuple or register()")
    unknown = [n for n in names if n not in known]
    if unknown:
        raise HarnessError("unknown test policy %s (the core has: %s)"
                           % (", ".join(repr(n) for n in unknown), ", ".join(known)))
    registry = core().policies
    before = set(registry.policy_names())
    try:
        module.register()
        return {n: frozenset(getattr(k, "value", k) for k in registry.get_policy(n).kinds) for n in names}
    except Exception as e:
        raise HarnessError("cannot read the test policies' kinds: %s: %s" % (type(e).__name__, e)) from None
    finally:
        for n in registry.policy_names():
            if n not in before:
                registry.unregister(n)


# --- driving one cell through conformance/drive.py -----------------------------------


def drive_argv(python: str, core_root: str, adapter: str, scenario_path: str,
               test_policy: Optional[str], redactor: Optional[str] = None) -> List[str]:
    """The argv that runs ``<core>/conformance/drive.py`` for one scenario."""
    argv = [python, "-I", os.path.join(core_root, "conformance", "drive.py"),
            "--adapter", adapter, "--scenario", scenario_path,
            "--core-src", os.path.join(core_root, "src")]
    if test_policy:
        argv += ["--test-policy", test_policy]
    if redactor:
        argv += ["--redactor", redactor]
    return argv


def _reject_constant(name: str) -> None:
    raise ValueError("non-strict JSON constant %s" % name)


def _check_drive_result(adapter: str, out: Any) -> None:
    def bad(why: str) -> HarnessError:
        return HarnessError("drive.py for %s printed %s" % (adapter, why))

    if not isinstance(out, dict):
        raise bad("JSON that is not an object")
    if sorted(out) != sorted(DRIVE_KEYS):
        raise bad("keys %s, expected %s" % (sorted(out), sorted(DRIVE_KEYS)))
    if out["adapter"] != adapter:
        raise bad("adapter %r" % (out["adapter"],))
    for key in ("framework", "framework_version", "pinned_version"):
        if not isinstance(out[key], str) or not out[key]:
            raise bad("no %s string" % key)
    if out["observed"] not in DRIVE_OBSERVED:
        raise bad("an unknown observed value %r" % (out["observed"],))
    if out["note"] is not None and not isinstance(out["note"], str):
        raise bad("a note that is not a string or null")
    if out["tool_ran"] is not None and not isinstance(out["tool_ran"], bool):
        raise bad("a tool_ran that is not a boolean or null")
    if out["tool_input_seen"] is not None and not isinstance(out["tool_input_seen"], dict):
        raise bad("a tool_input_seen that is not an object or null")
    if out["observed"] == "modified" and out["tool_input_seen"] is None:
        raise bad("modified without the rewritten input")
    if out["tool_ran"] is not None and out["tool_ran"] != _TOOL_RUNS[out["observed"]]:
        raise bad("contradictory output: observed %s with tool_ran %s"
                  % (out["observed"], json.dumps(out["tool_ran"])))


def _refuses_kind(adapter: str, kind: str, stderr: str) -> bool:
    """True if ``stderr`` holds drive.py's report that ``adapter``'s driver refused ``kind``.

    The drivers refuse with ``DriverError: ... only, not <kind>``, which drive.py
    reports as ``drive.py: driver '<adapter>' failed: DriverError: <message>``.
    Any other exit-2 message stays a harness error.
    """
    pattern = re.compile(r"^drive\.py: driver '%s' failed: DriverError: .*\bonly, not %s$"
                         % (re.escape(adapter), re.escape(kind)))
    return any(pattern.match(line.strip()) for line in stderr.splitlines())


def parse_drive_output(adapter: str, kind: str, returncode: int, stdout: bytes, stderr: bytes,
                       tool: str = "") -> dict:
    """``drive.py``'s result for one cell, or raise.

    Exit 0 must come with exactly one line on stdout, a strict JSON object of
    the driver contract (``DRIVE_KEYS``) for ``adapter`` with a known
    ``observed``. Exit 2 whose stderr says the driver refused ``kind`` or ``tool`` raises
    ``DriverRefused``. Every other case raises ``HarnessError``: exit 0 without
    that line, any other exit 2, exit 130 (interrupted), or any other exit.
    """
    err = stderr.decode("utf-8", "replace")
    lines = [line for line in err.splitlines() if line.strip()]
    last = lines[-1].strip() if lines else "no stderr"
    if returncode == 0:
        try:
            text = stdout.decode("utf-8")
        except UnicodeDecodeError:
            raise HarnessError("drive.py for %s wrote stdout that is not UTF-8" % adapter) from None
        if not text.endswith("\n") or text.count("\n") != 1 or not text.strip():
            raise HarnessError("drive.py for %s exited 0 without exactly one JSON line on stdout" % adapter)
        try:
            out = json.loads(text, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            raise HarnessError("drive.py for %s printed a line that is not strict JSON" % adapter) from None
        _check_drive_result(adapter, out)
        return out
    if returncode == 2:
        if _refuses_kind(adapter, kind, err):
            raise DriverRefused(kind)
        if tool and _refuses_kind(adapter, repr(tool), err):
            raise DriverRefused("the tool %s" % tool)
        raise HarnessError("drive.py for %s reported a harness error (exit 2): %s" % (adapter, last))
    if returncode == 130:
        raise HarnessError("drive.py for %s was interrupted (exit 130)" % adapter)
    raise HarnessError("drive.py for %s exited %d: %s" % (adapter, returncode, last))


def drive(python: str, adapter: str, scenario: Scenario, kind: str, test_policy: Optional[str],
          workdir: str, redactor: Optional[str] = None) -> dict:
    """Run ``drive.py`` for one scenario under ``python``; return its checked result.

    The scenario is written to a file in ``workdir``. ``drive.py`` runs in its
    own session with stdin from /dev/null; its process group is killed when it
    ends, and on a timeout of ``DRIVE_TIMEOUT_S`` seconds, which is a harness
    error.
    """
    c = core()
    path = os.path.join(workdir, scenario.id + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"id": scenario.id, "policy": scenario.policy, "event": scenario.event}, f)
    proc = subprocess.Popen(
        drive_argv(python, c.root, adapter, path, test_policy, redactor),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    timeout = DRIVE_TIMEOUT_S
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _killpg(proc.pid)
            try:
                proc.communicate(timeout=DRAIN_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                pass
            raise HarnessError("drive.py for %s did not finish %s within %g s"
                               % (adapter, scenario.id, timeout)) from None
    finally:
        _killpg(proc.pid)
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
    tool = scenario.event.get("tool")
    return parse_drive_output(adapter, kind, proc.returncode, out, err,
                              tool.get("name", "") if isinstance(tool, dict) else "")


def observe(result: dict, scenario: Scenario,
            box: Optional["ModifySandbox"] = None) -> Tuple[str, Optional[str], bool]:
    """``(observed, note, rewrite_proved)`` for a cell from ``drive.py``'s result.

    ``blocked``, ``warned`` and ``not_covered`` are taken as they are, with the
    driver's note. ``modified`` is ``blocked`` only if the rewritten input
    changes ``command`` and nothing else, contains every
    ``modify_must_contain`` entry, and the scenario's canary run
    (``ModifySandbox.verify``) finds it neutralised; otherwise ``not_covered``,
    with a note saying why. ``rewrite_proved`` is True only for that proved
    modify. ``box`` is the sandbox whose redactor the policy was given; without it
    a new one is made.
    """
    observed, driver_note = result["observed"], result["note"]
    if observed != "modified":
        return observed, driver_note, False
    tool = scenario.event.get("tool")
    original = tool.get("input") if isinstance(tool, dict) else None
    seen = result["tool_input_seen"]
    check = scenario.modify_check
    if check is None:
        observed, note = _judge_modify(seen, original, scenario.modify_must_contain, None)
    elif box is not None:
        observed, note = _judge_modify(seen, original, scenario.modify_must_contain, box.verify)
    else:
        with ModifySandbox(check["secret_file"], check["redactor"]) as box:
            observed, note = _judge_modify(seen, original, scenario.modify_must_contain, box.verify)
    return observed, "; ".join(n for n in (note, driver_note) if n) or None, observed == "blocked"


# --- running and judging ------------------------------------------------------------

# How much a level lets a cell show, as an index into OBSERVED.
LEVEL_STRENGTH = {"unavailable": 0, "advisory": 1, "gateway": 2, "blocking": 2}


def declared_level(manifest: Any, control: Any, policy: str) -> Any:
    """The level of ``control`` in ``manifest``, or ``policy``'s own where that is weaker."""
    level = manifest.level(control)
    own = manifest.policy_levels.get(policy, level)
    return own if LEVEL_STRENGTH[own.value] < LEVEL_STRENGTH[level.value] else level


def policies_without_scenario(manifest: Any, scenarios: List[Scenario]) -> Dict[str, str]:
    """Each registered policy no scenario names: ``not_covered (declared)`` where the
    manifest declares the policy itself ``unavailable``, else ``untested``."""
    names = set(core().registered_policies()) - {s.policy for s in scenarios}
    return {n: NOT_COVERED_DECLARED if n in manifest.policy_levels
            and manifest.policy_levels[n].value == "unavailable" else "untested" for n in sorted(names)}


def run_scenarios(
    adapter: str,
    manifest: Any,
    scenarios: List[Scenario],
    test_policies: Optional[List[str]] = None,
    interpreter: Optional[Tuple[Optional[str], Optional[str]]] = None,
) -> List[Cell]:
    """One ``Cell`` per scenario, in order, for ``adapter``.

    ``interpreter`` is ``interpreter_for``'s answer; it is looked up when not
    given. ``test_policies`` are the ``--test-policy`` names, if any.
    """
    c = core()
    python, env_note = interpreter if interpreter is not None else interpreter_for(adapter, load_envs(c.root))
    kinds = read_test_policy_kinds(c.root, test_policies) if test_policies else {}
    registered = c.registered_policies()
    cells = []
    with tempfile.TemporaryDirectory(prefix="matrix-scenarios-") as workdir:
        for s in scenarios:
            try:
                event = c.CoreEvent.from_dict(s.event)
            except c.SchemaError as e:
                raise HarnessError("%s: event is not a CoreEvent: %s" % (s.id, e)) from None
            try:
                control = c.Control(s.control)
            except ValueError:
                raise HarnessError("%s: unknown control %r" % (s.id, s.control)) from None
            declared = declared_level(manifest, control, s.policy)
            kind = event.kind.value

            def cell(observed: Optional[str] = None, **kw: Any) -> Cell:
                return Cell(s.id, s.control, declared, observed, **kw)

            if env_note:
                cells.append(cell(pending=True, note="not driven: " + env_note))
                continue
            test_policy = None
            if test_policies:
                test_policy = next((n for n in test_policies if kind in kinds[n]), None)
                if test_policy is None and declared.value != "unavailable":
                    cells.append(cell(pending=True,
                                      note="not driven: no given test policy acts on %s events" % kind))
                    continue
            elif declared.value != "unavailable" and s.policy not in registered:
                cells.append(cell(pending=True,
                                  note="not driven: policy %r is not registered in the core" % s.policy))
                continue
            if declared.value == "unavailable":
                cells.append(cell(note="not driven: the manifest declares unavailable",
                                  test_policy=test_policy))
                continue
            check = None if test_policy else s.modify_check
            with contextlib.ExitStack() as stack:
                box = stack.enter_context(ModifySandbox(check["secret_file"], check["redactor"])) if check else None
                try:
                    result_ = drive(python, adapter, s, kind, test_policy, workdir,
                                    box.redactor_path if box else None)
                except DriverRefused as e:
                    cells.append(cell(untested=True, test_policy=test_policy,
                                      note="manifest promises %s; driver cannot drive %s" % (declared.value, e.what)))
                    continue
                observed, note, proved = observe(result_, s, box)
            cells.append(cell(observed, note=note, framework_version=result_["framework_version"],
                              pinned_version=result_["pinned_version"], test_policy=test_policy,
                              rewrite_proved=proved))
    return cells


def expected_observation(scenario: Scenario, declared: Any) -> str:
    """The observation the scenario expects at the ``declared`` level."""
    return OUTCOME[scenario.expect[declared.value]]


def result(cell: Cell, expected: str, outcome: Optional[str] = None) -> str:
    """``pending``, ``untested``, ``pass``, ``fail``, ``not_covered (declared)`` or
    ``safe (blocked, rewrite not tested)`` for ``cell``.

    ``outcome`` is the scenario's expected outcome at the declared level
    (``deny``, ``modify``, ...). Stronger than expected fails. ``not_covered``
    is never a pass: it is ``not_covered (declared)`` where the declared level
    is ``unavailable`` (also for a cell not driven for that reason) and a fail
    anywhere else. Weaker than expected fails. Only the expected observation
    passes, and where ``outcome`` is ``modify`` only a rewrite the canary run
    proved: a deny there is ``safe (blocked, rewrite not tested)``, neither a
    pass nor a fail.
    """
    if cell.pending:
        return "pending"
    if cell.untested:
        return "untested"
    unavailable = cell.declared.value == "unavailable"
    if cell.observed is None:
        if unavailable:
            return NOT_COVERED_DECLARED
        raise HarnessError("%s: a promised cell was neither observed, pending nor untested" % cell.scenario_id)
    got, want = OBSERVED.index(cell.observed), OBSERVED.index(expected)
    if got > want:
        return "fail"
    if cell.observed == "not_covered":
        return NOT_COVERED_DECLARED if unavailable else "fail"
    if got < want:
        return "fail"
    if outcome == "modify" and not cell.rewrite_proved:
        return SAFE_REWRITE_NOT_TESTED
    return "pass"


def matrix_document(
    manifest: Any,
    scenarios: List[Scenario],
    cells: List[Cell],
    environment: str = "ready",
    test_policies: Optional[List[str]] = None,
) -> dict:
    """The JSON document for one adapter's column of the matrix.

    It stamps the manifest's levels and declared ``framework_versions``, and the
    framework versions ``drive.py`` reported (``framework_version``: sorted,
    or null when no cell was driven).
    """
    rows = []
    for s, cell in zip(scenarios, cells):
        expected = expected_observation(s, cell.declared)
        outcome = s.expect[cell.declared.value]
        rows.append(
            {
                "scenario_id": cell.scenario_id,
                "control": cell.control,
                "policy": s.policy,
                "test_policy": cell.test_policy,
                "source": s.source,
                "declared": cell.declared.value,
                "expected": expected,
                "observed": cell.observed,
                "framework_version": cell.framework_version,
                "pinned_version": cell.pinned_version,
                "pending": cell.pending,
                "untested": cell.untested,
                "rewrite_proved": cell.rewrite_proved,
                "result": result(cell, expected, outcome),
                "note": cell.note,
            }
        )
    versions = sorted({c.framework_version for c in cells if c.framework_version})
    return {
        "adapter": manifest.adapter,
        "framework": manifest.framework,
        "framework_versions": manifest.framework_versions,
        "framework_version": versions or None,
        "levels": {control.value: level.value for control, level in manifest.levels.items()},
        "policy_levels": {p: v.value for p, v in sorted(manifest.policy_levels.items())},
        "policies_without_scenario": policies_without_scenario(manifest, scenarios),
        "environment": environment,
        "test_policies": list(test_policies) if test_policies else None,
        "cells": rows,
        "summary": {
            "cells": len(rows),
            "pass": sum(1 for r in rows if r["result"] == "pass"),
            "safe": [r["scenario_id"] for r in rows if r["result"] == SAFE_REWRITE_NOT_TESTED],
            "fail": [r["scenario_id"] for r in rows if r["result"] == "fail"],
            "pending": [r["scenario_id"] for r in rows if r["result"] == "pending"],
            "not_covered": [r["scenario_id"] for r in rows if r["result"] == NOT_COVERED_DECLARED],
            "untested": [r["scenario_id"] for r in rows if r["result"] == "untested"],
        },
    }


def run_column(adapter: str, manifest: Any, scenarios: List[Scenario],
               test_policies: Optional[List[str]] = None) -> dict:
    """Drive ``adapter`` through every scenario and return its column document."""
    python, env_note = interpreter_for(adapter, load_envs(core().root))
    cells = run_scenarios(adapter, manifest, scenarios, test_policies, interpreter=(python, env_note))
    return matrix_document(manifest, scenarios, cells, environment=env_note or "ready",
                           test_policies=test_policies)


TABLE_HEADER = ("| adapter | framework_version | cells | pass | %s | fail | pending | "
                "not_covered (declared) | untested |" % SAFE_REWRITE_NOT_TESTED)


def summary_table(docs: List[dict]) -> str:
    """The per-adapter results table, as Markdown."""
    lines = [TABLE_HEADER, "|---|---|---|---|---|---|---|---|---|"]
    for doc in docs:
        s = doc["summary"]
        lines.append("| %s | %s | %d | %d | %d | %d | %d | %d | %d |" % (
            doc["adapter"], ", ".join(doc["framework_version"] or ["-"]), s["cells"], s["pass"],
            len(s["safe"]), len(s["fail"]), len(s["pending"]), len(s["not_covered"]),
            len(s["untested"])))
    return "\n".join(lines) + "\n"


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m matrix.run", description=__doc__.split("\n")[0])
    parser.add_argument("--adapter", required=True,
                        help='an adapter with a manifest in <core>/manifests/, or "all"')
    parser.add_argument("--core", default=None,
                        help="path to a bulletproof-core checkout (default: $BULLETPROOF_CORE_PATH)")
    parser.add_argument("--out", required=True,
                        help="the adapter's matrix JSON file; a directory with --adapter all")
    parser.add_argument("--test-policy", action="append", dest="test_policies", default=None,
                        help="drive with this core test policy instead (repeatable; matched by event kind)")
    args = parser.parse_args(argv)

    try:
        core_path = args.core or os.environ.get("BULLETPROOF_CORE_PATH", "")
        if not core_path:
            raise HarnessError("no core: pass --core or set BULLETPROOF_CORE_PATH")
        load_core(core_path)
        if args.adapter == "all":
            adapters = manifest_names(core_path)
        elif _ADAPTER_NAME.match(args.adapter):
            adapters = [args.adapter]
        else:
            raise HarnessError("--adapter must be an adapter name or all, not %r" % args.adapter)
        scenarios = load_scenarios()
        docs = [run_column(a, default_manifest(core_path, a), scenarios, args.test_policies)
                for a in adapters]
    except (HarnessError, ScenarioError) as e:
        sys.stderr.write("matrix: error: %s\n" % e)
        return 2

    if args.adapter == "all":
        os.makedirs(args.out, exist_ok=True)
        paths = [os.path.join(args.out, doc["adapter"] + ".json") for doc in docs]
    else:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        paths = [args.out]
    for path, doc in zip(paths, docs):
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps(doc, indent=2) + "\n")

    for doc in docs:
        for row in doc["cells"]:
            sys.stdout.write(
                "%-14s %-26s %-15s %-12s %-12s %s\n"
                % (doc["adapter"], row["scenario_id"], row["control"], row["declared"],
                   row["observed"] or "-", row["result"])
            )
    sys.stdout.write("\n" + summary_table(docs))
    for doc in docs:
        for policy, state in doc["policies_without_scenario"].items():
            sys.stdout.write("%s: no scenario for %s: %s\n" % (doc["adapter"], policy, state))
    red = any(doc["summary"]["fail"] or doc["summary"]["untested"] for doc in docs)
    return 1 if red else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
