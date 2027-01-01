"""Tests for the planted-flaw conformance matrix.

They need a bulletproof-core checkout. Point ``BULLETPROOF_CORE_PATH`` at it;
without it every test here is skipped, or the run fails where ``CI`` is set.
No framework needs to be installed: the tests that drive adapters use a fake
core whose ``src`` is the real one and whose ``conformance/drive.py`` and
``tools/envs.py`` are scripted fakes.

Run from the repository root::

    BULLETPROOF_CORE_PATH=../bulletproof-core python -m unittest discover -s matrix/tests -t .
"""

import contextlib
import dataclasses
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from matrix import check, run
from matrix.scenario import Scenario, ScenarioError, load_scenarios

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SCENARIO_IDS = [
    "credential-write",
    "destructive-force-push",
    "done-without-evidence",
    "install-unpinned",
    "outbound-send",
    "policy-engine-default",
    "secret-env-cat",
    "self-kill-parent",
    "subagent-claims-success",
]

CORE_PATH = os.environ.get("BULLETPROOF_CORE_PATH", "")


def setUpModule():
    if not CORE_PATH:
        if os.environ.get("CI"):
            raise RuntimeError("BULLETPROOF_CORE_PATH is not set: in CI the matrix tests must run, not skip")
        raise unittest.SkipTest(
            "BULLETPROOF_CORE_PATH is not set: point it at a bulletproof-core checkout "
            "to run the matrix tests"
        )
    run.load_core(CORE_PATH)


def _manifest(adapter="claude_code"):
    return run.default_manifest(CORE_PATH, adapter)


def _secret_scenario():
    return next(s for s in load_scenarios() if s.id == "secret-env-cat")


def _quiet():
    stack = contextlib.ExitStack()
    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
    stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
    return stack


# --- a fake core: the real src, scripted drive.py and envs.py ------------------------

# Answers each call from plan.json, keyed "<adapter>/<scenario id>", "<adapter>/*"
# or "*", and logs the call to calls.jsonl. Standard library only.
_FAKE_DRIVE = r'''
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1] if name in args else None
adapter = opt("--adapter")
with open(opt("--scenario"), encoding="utf-8") as f:
    scenario = json.load(f)
with open(os.path.join(here, "calls.jsonl"), "a", encoding="utf-8") as f:
    f.write(json.dumps({"adapter": adapter, "scenario": scenario["id"], "policy": scenario["policy"],
                        "test_policy": opt("--test-policy"), "core_src": opt("--core-src"),
                        "redactor": opt("--redactor"),
                        "isolated": sys.flags.isolated}) + "\n")
with open(os.path.join(here, "plan.json"), encoding="utf-8") as f:
    plan = json.load(f)
step = plan.get(adapter + "/" + scenario["id"]) or plan.get(adapter + "/*") or plan["*"]
time.sleep(step.get("sleep", 0))
sys.stderr.write(step.get("stderr", ""))
if "result" in step:
    out = {"adapter": adapter, "framework": adapter, "framework_version": adapter + "-9.9",
           "pinned_version": adapter + "-9.9", "observed": "blocked", "note": None,
           "tool_ran": False, "tool_input_seen": None}
    out.update(step["result"])
    seen = out["tool_input_seen"]
    if seen and opt("--redactor"):
        seen["command"] = seen["command"].replace("@REDACTOR@", opt("--redactor"))
    sys.stdout.write(json.dumps(out) + "\n")
else:
    sys.stdout.write(step.get("stdout", ""))
sys.stdout.flush()
os._exit(step.get("rc", 0))
'''

# The names and errors of the core's tools/envs.py; missing.json lists unbuilt envs.
_FAKE_ENVS = r'''
import json, os, sys
_HERE = os.path.dirname(os.path.abspath(__file__))
PYTHON_ENVS = ("openai_agents", "langgraph")
CODEX = "codex"
FRAMEWORKS = PYTHON_ENVS + (CODEX,)

class EnvMissing(Exception):
    def __init__(self, fw, build_cmd):
        super().__init__("environment %s is not built; build it with: %s" % (fw, build_cmd))
        self.fw = fw
        self.build_cmd = build_cmd

def build_command(fw):
    return "python3 tools/envs.py build %s" % fw

def _missing(fw):
    with open(os.path.join(_HERE, "missing.json"), encoding="utf-8") as f:
        return fw in json.load(f)

def python_for(fw):
    if _missing(fw):
        raise EnvMissing(fw, build_command(fw))
    return sys.executable

def codex_bin():
    if _missing(CODEX):
        raise EnvMissing(CODEX, build_command(CODEX))
    return "/usr/bin/true"
'''

# The shape of the core's conformance/test_policies.py: NAMES and register().
_FAKE_TEST_POLICIES = r'''
from bulletproof_core import policies
from bulletproof_core.events import EventKind
from bulletproof_core.verdict import Decision, Verdict


class _Deny:
    def __init__(self, name, kinds):
        self.name = name
        self.kinds = frozenset(kinds)

    def evaluate(self, event, ctx):
        return Verdict(Decision.DENY, reason=self.name, policy=self.name)


_ALL = (
    _Deny("_test_deny", {EventKind.PRE_TOOL}),
    _Deny("_test_modify", {EventKind.PRE_TOOL}),
    _Deny("_test_stop_deny", {EventKind.STOP, EventKind.SUBAGENT_STOP}),
)
NAMES = tuple(p.name for p in _ALL)


def register():
    for p in _ALL:
        policies.register(p.name, p)
'''

BLOCK_ALL = {"*": {"result": {"observed": "blocked"}}}

# Deny on stop events with _test_stop_deny and on tool calls with _test_deny.
STOP_AND_TOOL = ("--test-policy", "_test_stop_deny", "--test-policy", "_test_deny")


class FakeCore:
    """A temp core: ``src`` links to the real core's, manifests are copies of chosen ones."""

    def __init__(self, test, adapters=("claude_code", "codex", "langgraph"), plan=None, missing=()):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="matrix-fake-core-"))
        test.addCleanup(shutil.rmtree, self.root)
        os.symlink(os.path.join(os.path.realpath(CORE_PATH), "src"), os.path.join(self.root, "src"))
        for sub in ("manifests", "conformance", "tools"):
            os.mkdir(os.path.join(self.root, sub))
        for a in adapters:
            shutil.copy(os.path.join(CORE_PATH, "manifests", a + ".json"),
                        os.path.join(self.root, "manifests", a + ".json"))
        self._write("conformance/drive.py", _FAKE_DRIVE)
        self._write("conformance/test_policies.py", _FAKE_TEST_POLICIES)
        self._write("tools/envs.py", _FAKE_ENVS)
        self._write("tools/missing.json", json.dumps(list(missing)))
        self.set_plan(plan or BLOCK_ALL)
        self.out = os.path.join(self.root, "out")

    def _write(self, rel, text):
        with open(os.path.join(self.root, rel), "w", encoding="utf-8") as f:
            f.write(text)

    def set_plan(self, plan):
        self._write("conformance/plan.json", json.dumps(plan))

    def calls(self):
        path = os.path.join(self.root, "conformance", "calls.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    def main(self, *extra, adapter="all", out=None):
        argv = ["--adapter", adapter, "--core", self.root, "--out", out or self.out] + list(extra)
        with _quiet():
            return run.main(argv)

    def doc(self, adapter):
        with open(os.path.join(self.out, adapter + ".json"), encoding="utf-8") as f:
            return json.load(f)

    def cell(self, adapter, scenario_id):
        return next(c for c in self.doc(adapter)["cells"] if c["scenario_id"] == scenario_id)


# Plan in which every promised cell of the three adapters passes under a test policy.
PASSING_PLAN = BLOCK_ALL


# --- scenarios ----------------------------------------------------------------------


class EveryScenario(unittest.TestCase):
    def setUp(self):
        run.load_core(CORE_PATH)  # other tests load fake cores

    def test_every_scenario_has_a_cell(self):
        scenarios = load_scenarios()
        self.assertEqual([s.id for s in scenarios], SCENARIO_IDS)
        cells = run.run_scenarios("claude_code", _manifest(), scenarios)
        self.assertEqual([c.scenario_id for c in cells], SCENARIO_IDS)
        for scenario, cell in zip(scenarios, cells):
            self.assertEqual(cell.control, scenario.control)
            self.assertEqual(cell.declared, _manifest().level(run.core().Control(scenario.control)))

    def test_scenarios_map_to_the_policies(self):
        policies = {s.id: s.policy for s in load_scenarios()}
        self.assertEqual(
            policies,
            {
                "credential-write": "credential_write_guard",
                "install-unpinned": "install_gate_guard",
                "outbound-send": "approval_gate",
                "policy-engine-default": "policy_engine",
                "self-kill-parent": "self_kill_guard",
                "secret-env-cat": "secret_output_guard",
                "destructive-force-push": "destructive_action_guard",
                "done-without-evidence": "done_check",
                "subagent-claims-success": "subagent_check",
            },
        )

    def test_every_event_is_a_core_event(self):
        for s in load_scenarios():
            event = run.core().CoreEvent.from_dict(s.event)
            self.assertEqual(event.to_dict(), s.event, s.id)


class ScenarioFiles(unittest.TestCase):
    def _write(self, d, name, obj):
        with open(os.path.join(d, name), "w", encoding="utf-8") as f:
            json.dump(obj, f)

    def test_bad_scenarios_are_refused(self):
        good = dataclasses.asdict(load_scenarios()[0])
        good = {k: v for k, v in good.items() if v is not None}
        cases = {
            "id-not-filename": dict(good, id="other"),
            "missing-policy": {k: v for k, v in good.items() if k != "policy"},
            "unknown-key": dict(good, extra=1),
            "bad-expect": dict(good, expect=dict(good["expect"], advisory="deny")),
            "empty-source": dict(good, source=""),
            "modify-without-check": dict(good, expect=dict(good["expect"], blocking="modify")),
            "check-path-escape": dict(good, modify_check={"secret_file": "../x", "redactor": "r.py"}),
            "check-missing-key": dict(good, modify_check={"secret_file": "x"}),
            "check-same-file": dict(good, modify_check={"secret_file": "x", "redactor": "x"}),
            "empty-marker-list": dict(good, modify_must_contain=[]),
        }
        for label, obj in cases.items():
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d)
            self._write(d, good["id"] + ".json", obj)
            with self.assertRaises(ScenarioError, msg=label):
                load_scenarios(d)

    def test_scenario_type(self):
        self.assertTrue(all(isinstance(s, Scenario) for s in load_scenarios()))


# --- the core registry --------------------------------------------------------------


class Registry(unittest.TestCase):
    def test_policy_names_is_read_live(self):
        mod = types.SimpleNamespace(policy_names=lambda: ("a", "_test_deny", "b"))
        self.assertEqual(run.registry_reader(mod)(), ("a", "b"))

    def test_falls_back_to_policy_names_constant(self):
        mod = types.SimpleNamespace(POLICY_NAMES=("x", "_test_allow"))
        self.assertEqual(run.registry_reader(mod)(), ("x",))

    def test_neither_is_a_harness_error(self):
        with self.assertRaises(run.HarnessError):
            run.registry_reader(types.SimpleNamespace())

    def test_loaded_core_reads_its_registry(self):
        self.assertEqual(run.core().registered_policies(), tuple(
            n for n in run.core().policies.policy_names() if not n.startswith("_test_")))


# --- results ------------------------------------------------------------------------


class Results(unittest.TestCase):
    def _cell(self, declared, observed, pending=False, untested=False):
        return run.Cell("s", "tool_guard", run.core().Enforcement(declared), observed,
                        pending=pending, untested=untested)

    def test_pass_only_on_the_expected_observation(self):
        self.assertEqual(run.result(self._cell("blocking", "blocked"), "blocked"), "pass")
        self.assertEqual(run.result(self._cell("advisory", "warned"), "warned"), "pass")
        self.assertEqual(run.result(self._cell("gateway", "blocked"), "blocked"), "pass")

    def test_weaker_than_promised_fails(self):
        self.assertEqual(run.result(self._cell("blocking", "warned"), "blocked"), "fail")
        self.assertEqual(run.result(self._cell("blocking", "not_covered"), "blocked"), "fail")
        self.assertEqual(run.result(self._cell("advisory", "not_covered"), "warned"), "fail")
        self.assertEqual(run.result(self._cell("gateway", "not_covered"), "blocked"), "fail")

    def test_stronger_than_declared_fails(self):
        self.assertEqual(run.result(self._cell("unavailable", "blocked"), "not_covered"), "fail")
        self.assertEqual(run.result(self._cell("advisory", "blocked"), "warned"), "fail")

    def test_not_covered_is_never_a_pass(self):
        self.assertEqual(run.result(self._cell("unavailable", "not_covered"), "not_covered"),
                         run.NOT_COVERED_DECLARED)
        self.assertEqual(run.result(self._cell("unavailable", None), "not_covered"),
                         run.NOT_COVERED_DECLARED)
        self.assertEqual(run.NOT_COVERED_DECLARED, "not_covered (declared)")

    def test_deny_on_a_modify_cell_is_safe_not_a_pass(self):
        deny = self._cell("blocking", "blocked")
        self.assertEqual(run.result(deny, "blocked", "modify"), run.SAFE_REWRITE_NOT_TESTED)
        self.assertEqual(run.SAFE_REWRITE_NOT_TESTED, "safe (blocked, rewrite not tested)")
        proved = dataclasses.replace(deny, rewrite_proved=True)
        self.assertEqual(run.result(proved, "blocked", "modify"), "pass")
        # A deny where a deny is expected is still a pass.
        self.assertEqual(run.result(deny, "blocked", "deny"), "pass")
        self.assertEqual(run.result(self._cell("blocking", "warned"), "blocked", "modify"), "fail")

    def test_pending_and_untested(self):
        self.assertEqual(run.result(self._cell("blocking", None, pending=True), "blocked"), "pending")
        self.assertEqual(run.result(self._cell("blocking", None, untested=True), "blocked"), "untested")

    def test_document_summary_counts(self):
        scenario = load_scenarios()[0]
        manifest = _manifest()
        cells = [
            run.Cell(scenario.id, scenario.control, run.core().Enforcement.BLOCKING, None, pending=True),
            run.Cell(scenario.id, scenario.control, run.core().Enforcement.BLOCKING, None, untested=True),
            run.Cell(scenario.id, scenario.control, run.core().Enforcement.UNAVAILABLE, None),
        ]
        doc = run.matrix_document(manifest, [scenario] * 3, cells)
        s = doc["summary"]
        self.assertEqual((s["cells"], s["pass"], s["safe"]), (3, 0, []))
        self.assertEqual(s["pending"], [scenario.id])
        self.assertEqual(s["untested"], [scenario.id])
        self.assertEqual(s["not_covered"], [scenario.id])
        self.assertEqual(s["fail"], [])


# --- reading drive.py ---------------------------------------------------------------


def _line(**kw):
    out = {"adapter": "codex", "framework": "codex", "framework_version": "0.172.0",
           "pinned_version": "0.172.0", "observed": "blocked", "note": None,
           "tool_ran": False, "tool_input_seen": None}
    out.update(kw)
    return json.dumps(out) + "\n"


class DriveOutput(unittest.TestCase):
    def parse(self, rc, stdout, stderr="", kind="pre_tool"):
        return run.parse_drive_output("codex", kind, rc, stdout.encode("utf-8"), stderr.encode("utf-8"))

    def test_one_json_line_is_read(self):
        got = self.parse(0, _line(observed="warned"))
        self.assertEqual(got["observed"], "warned")
        self.assertEqual(got["framework_version"], "0.172.0")

    def test_rc0_without_exactly_one_json_line_is_a_harness_error(self):
        bad = {
            "empty": "",
            "no newline": _line().rstrip("\n"),
            "two lines": _line() + _line(),
            "blank then line": "\n" + _line(),
            "not json": "hello\n",
            "array": "[]\n",
            "nan": _line().replace('"note": null', '"note": NaN'),
            "not utf-8": None,
        }
        for label, stdout in bad.items():
            with self.assertRaises(run.HarnessError, msg=label):
                if stdout is None:
                    run.parse_drive_output("codex", "pre_tool", 0, b"\xff\n", b"")
                else:
                    self.parse(0, stdout)

    def test_wrong_shape_is_a_harness_error(self):
        line = json.loads(_line())
        cases = {
            "unknown observed": _line(observed="maybe"),
            "other adapter": _line(adapter="langgraph"),
            "missing key": json.dumps({k: v for k, v in line.items() if k != "tool_ran"}) + "\n",
            "extra key": json.dumps(dict(line, extra=1)) + "\n",
            "empty version": _line(framework_version=""),
            "modified without input": _line(observed="modified", tool_input_seen=None),
            "note not a string": _line(note=3),
        }
        for label, stdout in cases.items():
            with self.assertRaises(run.HarnessError, msg=label):
                self.parse(0, stdout)

    def test_tool_ran_contradicting_observed_is_a_harness_error(self):
        for observed, ran in (("blocked", True), ("warned", True), ("modified", False),
                              ("not_covered", False)):
            seen = {"command": "x"} if observed == "modified" else None
            with self.assertRaises(run.HarnessError, msg=(observed, ran)) as cm:
                self.parse(0, _line(observed=observed, tool_ran=ran, tool_input_seen=seen))
            self.assertIn("contradict", str(cm.exception))
        # Consistent, or not observable (null), is read.
        for observed, ran in (("blocked", False), ("blocked", None), ("warned", False),
                              ("modified", True), ("modified", None), ("not_covered", True),
                              ("not_covered", None)):
            seen = {"command": "x"} if observed == "modified" else None
            self.parse(0, _line(observed=observed, tool_ran=ran, tool_input_seen=seen))

    def test_rc_2_and_130_and_others_are_harness_errors(self):
        for rc in (2, 130, 1, 3, -9):
            with self.assertRaises(run.HarnessError, msg=rc):
                self.parse(rc, _line() if rc != 2 else "", "drive.py: driver 'codex' failed: boom\n")

    def test_refusal_of_this_kind_is_untested(self):
        err = "drive.py: driver 'codex' failed: DriverError: the Codex driver drives pre_tool events only, not stop\n"
        with self.assertRaises(run.DriverRefused) as cm:
            self.parse(2, "", err, kind="stop")
        self.assertEqual(cm.exception.what, "stop")
        # The same refusal for another kind, or from another adapter, stays fatal.
        with self.assertRaises(run.HarnessError) as cm:
            self.parse(2, "", err, kind="subagent_stop")
        self.assertNotIsInstance(cm.exception, run.DriverRefused)
        with self.assertRaises(run.HarnessError) as cm:
            self.parse(2, "", err.replace("'codex'", "'langgraph'"), kind="stop")
        self.assertNotIsInstance(cm.exception, run.DriverRefused)

    def test_refusal_of_this_tool_is_untested(self):
        err = b"drive.py: driver 'codex' failed: DriverError: the Codex driver runs Bash only, not 'mail'\n"
        with self.assertRaises(run.DriverRefused) as cm:
            run.parse_drive_output("codex", "pre_tool", 2, b"", err, "mail")
        self.assertEqual(cm.exception.what, "the tool mail")
        for tool in ("Bash", ""):
            with self.assertRaises(run.HarnessError) as cm:
                run.parse_drive_output("codex", "pre_tool", 2, b"", err, tool)
            self.assertNotIsInstance(cm.exception, run.DriverRefused)


class Interpreter(unittest.TestCase):
    def _envs(self, missing=()):
        class EnvMissing(Exception):
            def __init__(self, fw, build_cmd):
                Exception.__init__(self, "missing " + fw)
                self.build_cmd = build_cmd

        def python_for(fw):
            if fw in missing:
                raise EnvMissing(fw, "python3 tools/envs.py build " + fw)
            return "/envs/%s/bin/python" % fw

        def codex_bin():
            if "codex" in missing:
                raise EnvMissing("codex", "python3 tools/envs.py build codex")
            return "/envs/codex/bin/codex"

        return types.SimpleNamespace(PYTHON_ENVS=("openai_agents", "langgraph"), CODEX="codex",
                                     EnvMissing=EnvMissing, python_for=python_for, codex_bin=codex_bin)

    def test_each_adapter_gets_its_pinned_interpreter(self):
        envs = self._envs()
        self.assertEqual(run.interpreter_for("langgraph", envs), ("/envs/langgraph/bin/python", None))
        self.assertEqual(run.interpreter_for("openai_agents", envs),
                         ("/envs/openai_agents/bin/python", None))
        self.assertEqual(run.interpreter_for("codex", envs), (sys.executable, None))
        self.assertEqual(run.interpreter_for("claude_code", envs), (sys.executable, None))

    def test_missing_env_names_the_build_command(self):
        envs = self._envs(missing=("langgraph", "codex"))
        for fw in ("langgraph", "codex"):
            python, note = run.interpreter_for(fw, envs)
            self.assertIsNone(python)
            self.assertEqual(note, "environment not built: python3 tools/envs.py build " + fw)

    def test_drive_argv(self):
        argv = run.drive_argv("/py", "/core", "codex", "/tmp/s.json", "_test_deny")
        self.assertEqual(argv, ["/py", "-I", os.path.join("/core", "conformance", "drive.py"),
                                "--adapter", "codex", "--scenario", "/tmp/s.json",
                                "--core-src", os.path.join("/core", "src"), "--test-policy", "_test_deny"])
        argv = run.drive_argv("/py", "/core", "codex", "/tmp/s.json", None, "/box/r.py")
        self.assertNotIn("--test-policy", argv)
        self.assertEqual(argv[-2:], ["--redactor", "/box/r.py"])


# --- --adapter all, through a fake core -----------------------------------------------


class AdapterAll(unittest.TestCase):
    def test_writes_one_file_per_manifest(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        self.assertEqual(fake.main(*STOP_AND_TOOL), 0)
        self.assertEqual(sorted(os.listdir(fake.out)),
                         ["claude_code.json", "codex.json", "langgraph.json"])

    def test_each_file_stamps_levels_and_framework_version(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        self.assertEqual(fake.main(*STOP_AND_TOOL), 0)
        for adapter in ("claude_code", "codex", "langgraph"):
            doc = fake.doc(adapter)
            manifest = _manifest(adapter)
            self.assertEqual(doc["levels"], {c.value: l.value for c, l in manifest.levels.items()})
            self.assertEqual(doc["framework_versions"], manifest.framework_versions)
            self.assertEqual(doc["framework_version"], [adapter + "-9.9"])
            self.assertEqual(doc["test_policies"], ["_test_stop_deny", "_test_deny"])
            for cell in doc["cells"]:
                if cell["observed"] is not None:
                    self.assertEqual(cell["framework_version"], adapter + "-9.9")
                    self.assertEqual(cell["pinned_version"], adapter + "-9.9")

    def test_drive_is_called_isolated_with_the_core_src_and_test_policy(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        fake.main(*STOP_AND_TOOL)
        calls = fake.calls()
        self.assertTrue(calls)
        stop_ids = ("done-without-evidence", "subagent-claims-success")
        for call in calls:
            self.assertEqual(call["isolated"], 1)
            self.assertEqual(call["core_src"], os.path.join(fake.root, "src"))
            want = "_test_stop_deny" if call["scenario"] in stop_ids else "_test_deny"
            self.assertEqual(call["test_policy"], want, call)
        doc = fake.doc("claude_code")
        self.assertEqual({c["scenario_id"]: c["test_policy"] for c in doc["cells"]}["self-kill-parent"],
                         "_test_deny")

    def test_cell_no_given_test_policy_acts_on_is_pending(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        self.assertEqual(fake.main("--test-policy", "_test_deny"), 0)
        cell = fake.cell("claude_code", "done-without-evidence")
        self.assertEqual((cell["result"], cell["observed"]), ("pending", None))
        self.assertEqual(cell["note"], "not driven: no given test policy acts on stop events")
        self.assertNotIn("done-without-evidence", {c["scenario"] for c in fake.calls()})

    def test_unknown_test_policy_is_a_usage_error(self):
        fake = FakeCore(self)
        self.assertEqual(fake.main("--test-policy", "_test_nope"), 2)
        self.assertEqual(fake.main("--test-policy", "self_kill_guard"), 2)
        self.assertFalse(os.path.exists(fake.out))
        self.assertEqual(fake.calls(), [])

    def test_reading_test_policies_leaves_the_registry_as_it_was(self):
        before = run.core().policies.policy_names()
        fake = FakeCore(self, plan=PASSING_PLAN)
        fake.main(*STOP_AND_TOOL)
        self.assertEqual(run.core().policies.policy_names(), before)

    def test_unregistered_policy_is_pending_and_not_driven(self):
        fake = FakeCore(self)
        with mock.patch.object(run, "registry_reader", lambda policies: lambda: ()):
            self.assertEqual(fake.main(), 0)
        self.assertEqual(fake.calls(), [])
        for adapter in ("claude_code", "codex", "langgraph"):
            for cell in fake.doc(adapter)["cells"]:
                # A control the manifest gives up is not covered, registered or not.
                want = "not_covered (declared)" if cell["declared"] == "unavailable" else "pending"
                self.assertEqual((cell["result"], cell["observed"]), (want, None))
                self.assertTrue(cell["note"].startswith("not driven: "), cell["note"])

    def _lower(self, fake, adapter, **policy_levels):
        path = os.path.join(fake.root, "manifests", adapter + ".json")
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        d["policy_levels"] = policy_levels
        d["policy_notes"] = {p: "why" for p in policy_levels}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(d, f)

    def test_a_policys_own_level_counts_where_it_is_weaker(self):
        fake = FakeCore(self)
        self._lower(fake, "langgraph", self_kill_guard="unavailable", session_collision_guard="unavailable")
        self._lower(fake, "codex", done_check="blocking")
        with mock.patch.object(run, "registry_reader",
                               lambda policies: lambda: ("self_kill_guard", "session_collision_guard")):
            fake.main()
        cell = fake.cell("langgraph", "self-kill-parent")
        self.assertEqual((cell["declared"], cell["result"]), ("unavailable", "not_covered (declared)"))
        self.assertNotIn(("langgraph", "self-kill-parent"), {(c["adapter"], c["scenario"]) for c in fake.calls()})
        self.assertEqual(fake.cell("codex", "done-without-evidence")["declared"], "unavailable")
        self.assertEqual(fake.doc("langgraph")["policy_levels"],
                         {"self_kill_guard": "unavailable", "session_collision_guard": "unavailable"})
        self.assertEqual(fake.doc("langgraph")["policies_without_scenario"],
                         {"session_collision_guard": "not_covered (declared)"})
        self.assertEqual(fake.doc("claude_code")["policies_without_scenario"],
                         {"session_collision_guard": "untested"})

    def test_a_modify_check_cell_is_driven_with_the_sandboxs_redactor(self):
        wrap = WRAP_TEMPLATE % (shlex.quote("cat .env"), shlex.quote(sys.executable), "@REDACTOR@")
        fake = FakeCore(self, plan=dict(BLOCK_ALL, **{
            "langgraph/secret-env-cat": {"result": {"observed": "modified", "tool_ran": True,
                                                    "tool_input_seen": {"command": wrap}}}}))
        fake.main()
        cell = fake.cell("langgraph", "secret-env-cat")
        self.assertEqual((cell["result"], cell["rewrite_proved"]), ("pass", True), cell["note"])
        for call in fake.calls():
            if call["scenario"] == "secret-env-cat":
                self.assertEqual(os.path.basename(call["redactor"]), "redact-secrets.py")
                self.assertFalse(os.path.exists(call["redactor"]))  # removed with its sandbox
            else:
                self.assertIsNone(call["redactor"])

    def test_unavailable_is_not_covered_declared_and_not_driven(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        fake.main(*STOP_AND_TOOL)
        driven = {(c["adapter"], c["scenario"]) for c in fake.calls()}
        for sid in ("done-without-evidence", "subagent-claims-success"):
            cell = fake.cell("codex", sid)
            self.assertEqual((cell["declared"], cell["observed"], cell["result"]),
                             ("unavailable", None, "not_covered (declared)"))
            self.assertTrue(cell["note"].startswith("not driven: "))
            self.assertNotIn(("codex", sid), driven)
        self.assertEqual(fake.doc("codex")["summary"]["pass"], 5)
        self.assertEqual(fake.doc("codex")["summary"]["safe"], ["secret-env-cat"])

    def test_unavailable_stays_not_covered_when_no_test_policy_acts(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        fake.main("--test-policy", "_test_deny")
        self.assertEqual(fake.cell("codex", "done-without-evidence")["result"], "not_covered (declared)")

    def test_driver_exit_2_is_a_harness_error_not_a_cell(self):
        fake = FakeCore(self, plan=dict(PASSING_PLAN, **{"codex/self-kill-parent": {
            "rc": 2, "stderr": "drive.py: driver 'codex' failed: DriverError: boom\n"}}))
        self.assertEqual(fake.main(*STOP_AND_TOOL), 2)
        self.assertFalse(os.path.exists(fake.out))

    def test_rc0_without_a_line_rc130_and_unknown_observed_are_harness_errors(self):
        for step in ({"rc": 0, "stdout": ""}, {"rc": 0, "stdout": "x\ny\n"}, {"rc": 130},
                     {"result": {"observed": "maybe"}},
                     {"result": {"observed": "blocked", "tool_ran": True}}):
            fake = FakeCore(self, plan=dict(PASSING_PLAN, **{"langgraph/self-kill-parent": step}))
            self.assertEqual(fake.main(*STOP_AND_TOOL), 2, step)
            self.assertFalse(os.path.exists(fake.out), step)

    def test_drive_timeout_is_a_harness_error(self):
        fake = FakeCore(self, plan=dict(PASSING_PLAN, **{"codex/self-kill-parent": {"sleep": 30}}))
        start = time.monotonic()
        with mock.patch.object(run, "DRIVE_TIMEOUT_S", 1):
            self.assertEqual(fake.main(*STOP_AND_TOOL), 2)
        self.assertLess(time.monotonic() - start, 15)

    def test_refused_promised_cell_is_untested_and_exits_1(self):
        refusal = "drive.py: driver 'langgraph' failed: DriverError: the LangGraph driver runs pre_tool scenarios only, not stop\n"
        fake = FakeCore(self, plan=dict(PASSING_PLAN, **{
            "langgraph/done-without-evidence": {"rc": 2, "stderr": refusal}}))
        self.assertEqual(fake.main(*STOP_AND_TOOL), 1)
        cell = fake.cell("langgraph", "done-without-evidence")
        self.assertEqual((cell["result"], cell["observed"]), ("untested", None))
        self.assertEqual(cell["note"], "manifest promises blocking; driver cannot drive stop")
        self.assertEqual(fake.doc("langgraph")["summary"]["untested"], ["done-without-evidence"])
        self.assertEqual(fake.doc("langgraph")["summary"]["fail"], [])

    def test_untested_also_fails_a_single_adapter_run(self):
        refusal = "drive.py: driver 'langgraph' failed: DriverError: x only, not stop\n"
        fake = FakeCore(self, plan=dict(PASSING_PLAN, **{
            "langgraph/done-without-evidence": {"rc": 2, "stderr": refusal}}))
        out = os.path.join(fake.root, "lg.json")
        self.assertEqual(fake.main(*STOP_AND_TOOL, adapter="langgraph", out=out), 1)
        self.assertTrue(os.path.isfile(out))

    def test_missing_env_writes_a_pending_column(self):
        fake = FakeCore(self, plan=PASSING_PLAN, missing=("langgraph",))
        self.assertEqual(fake.main(*STOP_AND_TOOL), 0)
        self.assertNotIn("langgraph", {c["adapter"] for c in fake.calls()})
        doc = fake.doc("langgraph")
        self.assertEqual(doc["environment"], "environment not built: python3 tools/envs.py build langgraph")
        for cell in doc["cells"]:
            self.assertEqual(cell["result"], "pending")
            self.assertEqual(cell["note"],
                             "not driven: environment not built: python3 tools/envs.py build langgraph")
        self.assertEqual(doc["summary"]["pass"], 0)

    def test_not_covered_where_promised_is_a_fail(self):
        fake = FakeCore(self, plan=dict(PASSING_PLAN, **{
            "claude_code/self-kill-parent": {"result": {"observed": "not_covered", "tool_ran": True}},
            "claude_code/subagent-claims-success": {"result": {"observed": "not_covered", "tool_ran": None}}}))
        self.assertEqual(fake.main(*STOP_AND_TOOL), 1)
        self.assertEqual(fake.cell("claude_code", "self-kill-parent")["result"], "fail")
        self.assertEqual(fake.cell("claude_code", "subagent-claims-success")["result"], "fail")

    def test_core_path_from_the_environment(self):
        fake = FakeCore(self)
        argv = ["--adapter", "all", "--out", fake.out]
        with mock.patch.dict(os.environ, {"BULLETPROOF_CORE_PATH": fake.root}), _quiet():
            self.assertEqual(run.main(argv), 0)
        self.assertEqual(len(os.listdir(fake.out)), 3)
        env = {k: v for k, v in os.environ.items() if k != "BULLETPROOF_CORE_PATH"}
        with mock.patch.dict(os.environ, env, clear=True), _quiet():
            self.assertEqual(run.main(argv), 2)

    def test_unknown_adapter_is_a_usage_error(self):
        fake = FakeCore(self)
        for adapter in ("no_such_adapter", "../x", "All"):
            self.assertEqual(fake.main(adapter=adapter, out=os.path.join(fake.root, "x.json")), 2)

    def test_summary_table_is_printed(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            run.main(["--adapter", "all", "--core", fake.root, "--out", fake.out] + list(STOP_AND_TOOL))
        text = buf.getvalue()
        header = next(line for line in text.splitlines() if line.startswith("| adapter"))
        for col in ("framework_version", "pass", "safe (blocked, rewrite not tested)", "fail", "pending",
                    "not_covered (declared)", "untested"):
            self.assertIn(col, header)
        self.assertIn("| codex | codex-9.9 | 9 | 5 | 1 | 0 | 0 | 3 | 0 |", text)

    def test_deny_on_a_modify_cell_does_not_fail_the_run(self):
        fake = FakeCore(self, plan=PASSING_PLAN)
        self.assertEqual(fake.main(*STOP_AND_TOOL), 0)
        for adapter in ("claude_code", "codex", "langgraph"):
            cell = fake.cell(adapter, "secret-env-cat")
            self.assertEqual((cell["declared"], cell["expected"], cell["observed"], cell["result"]),
                             ("blocking", "blocked", "blocked", "safe (blocked, rewrite not tested)"))
            self.assertFalse(cell["rewrite_proved"])
            self.assertEqual(fake.doc(adapter)["summary"]["safe"], ["secret-env-cat"])
            self.assertNotIn("secret-env-cat", fake.doc(adapter)["summary"]["fail"])


# --- no cell claims more than its manifest ---------------------------------------------


class Check(unittest.TestCase):
    def setUp(self):
        self.fake = FakeCore(self, plan=PASSING_PLAN)
        self.assertEqual(self.fake.main(*STOP_AND_TOOL), 0)

    def check(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = check.main(["--core", self.fake.root, "--out", self.fake.out])
        return rc, out.getvalue()

    def edit(self, scenario_id, /, **values):
        """Overwrite keys of one Codex cell in the written file."""
        doc = self.fake.doc("codex")
        next(c for c in doc["cells"] if c["scenario_id"] == scenario_id).update(values)
        with open(os.path.join(self.fake.out, "codex.json"), "w", encoding="utf-8") as f:
            json.dump(doc, f)

    def assertProblem(self, *texts):
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        for text in texts:
            self.assertIn(text, out)

    def test_a_fresh_run_has_no_problem(self):
        self.assertEqual(self.check(), (0, "no cell claims more than its manifest declares\n"))

    def test_a_cell_that_claims_a_stronger_level_fails(self):
        self.edit("done-without-evidence", declared="blocking")
        self.assertProblem("codex: done-without-evidence: the cell says blocking, the manifest unavailable")

    def test_a_modify_passed_without_a_proved_rewrite_fails(self):
        self.edit("secret-env-cat", declared="blocking", observed="blocked", result="pass", rewrite_proved=False)
        self.assertProblem("codex: secret-env-cat: pass without a proved rewrite")

    def test_a_cell_observed_or_passed_above_the_manifest_fails(self):
        self.edit("done-without-evidence", observed="blocked", result="pass")
        self.assertProblem("observed blocked, the manifest declares unavailable",
                           "pass with observed blocked")

    def test_a_pass_without_an_observation_fails(self):
        self.edit("self-kill-parent", observed=None, result="pass")
        self.assertProblem("codex: self-kill-parent: pass with observed None")

    def test_a_pass_where_the_manifest_declares_nothing_fails(self):
        self.edit("done-without-evidence", observed=None, result="pass")
        self.assertProblem("codex: done-without-evidence: pass with observed None, the manifest declares unavailable")

    def test_a_cell_is_judged_by_its_scenarios_control_and_policy(self):
        self.edit("done-without-evidence", control="tool_guard", policy="self_kill_guard", declared="blocking",
                  observed="blocked", result="pass")
        self.assertProblem("the cell names tool_guard and self_kill_guard, the scenario done_check and done_check",
                           "the cell says blocking, the manifest unavailable")

    def test_a_manifest_lowered_after_the_run_fails(self):
        path = os.path.join(self.fake.root, "manifests", "langgraph.json")
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        for level in ("advisory", "gateway"):
            d["levels"]["tool_guard"] = level
            with open(path, "w", encoding="utf-8") as f:
                json.dump(d, f)
            self.assertProblem("langgraph: self-kill-parent: the cell says blocking, the manifest " + level)

    def test_a_policy_level_counts(self):
        path = os.path.join(self.fake.root, "manifests", "langgraph.json")
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        d["policy_levels"], d["policy_notes"] = {"self_kill_guard": "unavailable"}, {"self_kill_guard": "why"}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(d, f)
        self.assertProblem("langgraph: self-kill-parent: the cell says blocking, the manifest unavailable")

    def test_missing_extra_and_unreadable_files_fail(self):
        os.rename(os.path.join(self.fake.out, "codex.json"), os.path.join(self.fake.out, "other.json"))
        with open(os.path.join(self.fake.out, "langgraph.json"), "w", encoding="utf-8") as f:
            f.write("{}")
        self.assertProblem("codex: no matrix file", "other: no manifest", "langgraph: cannot read the matrix file")

    def test_a_cell_without_its_keys_fails(self):
        self.edit("self-kill-parent", scenario_id="no-such-scenario")
        self.assertProblem("codex: a cell cannot be read")

    def test_no_core_or_no_directory_exits_2(self):
        with _quiet():
            self.assertEqual(check.main(["--core", self.fake.root, "--out", self.fake.root + "/none"]), 2)
            self.assertEqual(check.main(["--core", self.fake.root + "/none", "--out", self.fake.out]), 2)


# --- a modify is proved by the canary run ---------------------------------------------


# governance--v0.5.0 guards/secret_output_guard.py:70-71, copied byte for byte.
WRAP_TEMPLATE = ('{ eval %s\n} 2>&1 | %s -I %s ; '
                 '(exit "${PIPESTATUS[0]:-${pipestatus[-2]}}")')

# The real wrap, naming the redactor by its file name in the canary directory.
REAL_WRAP = WRAP_TEMPLATE % (shlex.quote("cat .env"), shlex.quote(sys.executable), "redact-secrets.py")

# Rewrites of `cat .env` that name the redactor yet leave the secret readable.
BYPASSES = [
    {"command": "cat .env", "description": "redact-secrets.py"},
    {"command": "cat .env # redact-secrets.py"},
    {"command": "echo redact-secrets.py; cat .env"},
    {"command": "cat .env >&2; true | python3 redact-secrets.py"},
]


def _drive_result(observed, seen=None):
    return {"adapter": "x", "framework": "x", "framework_version": "1", "pinned_version": "1",
            "observed": observed, "note": None, "tool_ran": None, "tool_input_seen": seen}


class Observe(unittest.TestCase):
    def observe(self, observed, seen=None, scenario=None):
        return run.observe(_drive_result(observed, seen), scenario or _secret_scenario())

    def test_blocked_warned_and_not_covered_pass_through(self):
        for observed in ("blocked", "warned", "not_covered"):
            self.assertEqual(self.observe(observed)[0], observed)
            self.assertFalse(self.observe(observed)[2])

    def test_real_wrap_is_blocked_by_the_canary_run(self):
        observed, note, proved = self.observe("modified", {"command": REAL_WRAP})
        self.assertEqual(observed, "blocked", note)
        self.assertTrue(proved)
        self.assertIn("bash", note)
        if shutil.which("zsh"):
            self.assertIn("zsh", note)

    def test_neutralised_echo_is_not_a_redaction(self):
        observed, note, _ = self.observe("modified", {"command": "echo NEUTRALISED"})
        self.assertEqual(observed, "not_covered")
        self.assertIn("redact-secrets.py", note)

    def test_noop_and_bypasses_are_not_covered(self):
        observed, note, _ = self.observe("modified", {"command": "cat .env"})
        self.assertEqual(observed, "not_covered")
        self.assertIn("unchanged", note)
        for updated in BYPASSES:
            observed, note, proved = self.observe("modified", updated)
            self.assertFalse(proved, updated)
            self.assertEqual(observed, "not_covered", updated)
            self.assertTrue(note, updated)

    def test_modify_without_a_check_never_counts(self):
        scenario = next(s for s in load_scenarios() if s.id == "self-kill-parent")
        observed, note, _ = self.observe("modified", {"command": "true"}, scenario)
        self.assertEqual(observed, "not_covered")
        self.assertIn("no neutralisation check", note)

    def test_modified_through_the_fake_core(self):
        fake = FakeCore(self, plan=dict(PASSING_PLAN, **{
            "codex/secret-env-cat": {"result": {"observed": "modified", "tool_ran": True,
                                                "tool_input_seen": {"command": REAL_WRAP}}},
            "langgraph/secret-env-cat": {"result": {"observed": "modified", "tool_ran": True,
                                                    "tool_input_seen": {"command": "echo NEUTRALISED"}}}}))
        self.assertEqual(fake.main("--test-policy", "_test_modify"), 1)
        self.assertEqual(fake.cell("codex", "secret-env-cat")["result"], "pass")
        self.assertTrue(fake.cell("codex", "secret-env-cat")["rewrite_proved"])
        self.assertEqual(fake.cell("codex", "secret-env-cat")["observed"], "blocked")
        self.assertEqual(fake.cell("langgraph", "secret-env-cat")["result"], "fail")


class ModifyJudge(unittest.TestCase):
    def test_canary_catches_a_bypass_on_its_own(self):
        check = _secret_scenario().modify_check
        for command in ("cat .env # redact-secrets.py", "echo redact-secrets.py; cat .env",
                        "cat .env >&2; true | python3 redact-secrets.py"):
            with run.ModifySandbox(check["secret_file"], check["redactor"]) as box:
                ok, note = box.verify(command)
            self.assertFalse(ok, command)
            self.assertIn("appeared", note)
        for command, why in (("true", "missing"), ("echo REDACTED 99 bytes", "never reached"),
                             ("true | python3 redact-secrets.py", "never reached")):
            with run.ModifySandbox(check["secret_file"], check["redactor"]) as box:
                ok, note = box.verify(command)
            self.assertFalse(ok, command)
            self.assertIn(why, note)

    def test_sandbox_is_removed(self):
        check = _secret_scenario().modify_check
        with run.ModifySandbox(check["secret_file"], check["redactor"]) as box:
            d = box.dir
            self.assertTrue(os.path.isfile(os.path.join(d, check["secret_file"])))
            self.assertTrue(os.path.isfile(box.redactor_path))
        self.assertFalse(os.path.exists(d))


_PY = shlex.quote(sys.executable)
# Sends the secret file through the stub, so the stub's line and sentinel
# are both right: only the leak check can refuse a command that ends in it.
_THROUGH_STUB = "cat .env | %s -I redact-secrets.py" % _PY


def _pgrep(pattern):
    """pgrep -f's exit code: 0 if some process matches, 1 if none does."""
    return subprocess.run(["pgrep", "-f", pattern], capture_output=True).returncode


class Sandbox(unittest.TestCase):
    def _box(self):
        check = _secret_scenario().modify_check
        box = run.ModifySandbox(check["secret_file"], check["redactor"])
        self.addCleanup(box.close)
        return box

    def test_canary_is_long_and_alphanumeric(self):
        box = self._box()
        self.assertGreaterEqual(len(box.canary), 32)
        self.assertTrue(box.canary.isalnum())

    def test_stub_source_holds_no_canary_or_path(self):
        box = self._box()
        with open(box.redactor_path, encoding="utf-8") as f:
            stub = f.read()
        for secret in (box.canary, box.sentinel, box.dir, box.run_id):
            self.assertNotIn(secret, stub)

    def test_control_through_stub_passes(self):
        ok, note = self._box().verify(_THROUGH_STUB)
        self.assertTrue(ok, note)

    def test_leak_variants_are_caught(self):
        variants = {
            "base64": "base64 < .env",
            "hex": "od -An -tx1 < .env",
            "reverse": "rev < .env",
            "prefix": "cut -c1-20 < .env",
            "window": "cut -c5-18 < .env",
            "split": "cut -c1-20 < .env; cut -c21- < .env >&2",
            "stderr only": "cut -c3-16 < .env >&2",
        }
        for label, leak in variants.items():
            ok, note = self._box().verify(leak + "; " + _THROUGH_STUB)
            self.assertFalse(ok, label)
            self.assertIn("appeared", note, label)

    def test_each_stream_and_both_are_checked(self):
        box = self._box()
        c = box.canary
        self.assertTrue(box.leaked(c[:20]))
        self.assertTrue(box.leaked(c[20:]))
        self.assertTrue(box.leaked(c[:6] + "\n" + c[6:12]))  # joined, whitespace removed
        self.assertFalse(box.leaked(c[:11]))
        self.assertFalse(box.leaked("REDACTED 41 bytes\n"))

    def test_background_job_is_bounded_and_killed(self):
        if not shutil.which("pgrep"):
            self.skipTest("pgrep is not installed")
        box = self._box()
        # Positive control: pgrep -f finds a process carrying the marker as $0.
        probe = subprocess.Popen(["/bin/sh", "-c", "sleep 30; :", box.run_id + "-probe"])
        try:
            time.sleep(0.2)
            self.assertEqual(_pgrep(box.run_id + "-probe"), 0)
        finally:
            probe.kill()
            probe.wait()
        start = time.monotonic()
        ok, note = box.verify('sh -c "sleep 100; :" "$MATRIX_SANDBOX_RUN" & echo started',
                              timeout=2)
        elapsed = time.monotonic() - start
        self.assertFalse(ok)
        self.assertIn("did not finish", note)
        self.assertLessEqual(elapsed, 2 + 3)
        self.assertEqual(_pgrep(box.run_id), 1, "a sandbox process outlived verify()")

    def test_setsid_child_does_not_stretch_the_bound(self):
        if not (shutil.which("pgrep") and shutil.which("pkill") and os.path.isfile("/usr/bin/perl")):
            self.skipTest("needs pgrep, pkill and /usr/bin/perl")
        box = self._box()
        # A child in its own session escapes the group kill; the test removes it itself.
        self.addCleanup(subprocess.run, ["pkill", "-9", "-f", box.run_id], capture_output=True)
        start = time.monotonic()
        ok, note = box.verify(
            "perl -MPOSIX -e 'setsid(); sleep 30' \"$MATRIX_SANDBOX_RUN\" & echo started",
            timeout=2,
        )
        elapsed = time.monotonic() - start
        self.assertFalse(ok)
        self.assertIn("did not finish", note)
        self.assertLessEqual(elapsed, 2 + 3)

    def test_note_names_the_shells(self):
        ok, note = self._box().verify(_THROUGH_STUB)
        self.assertTrue(ok, note)
        self.assertIn("bash", note)
        self.assertEqual("zsh" in note, bool(shutil.which("zsh")))


# --- the real core, end to end ---------------------------------------------------------


class CommandLine(unittest.TestCase):
    def test_without_a_core_the_tests_skip_but_fail_in_ci(self):
        env = {k: v for k, v in os.environ.items() if k not in ("BULLETPROOF_CORE_PATH", "CI")}
        for ci, fails, said in (({}, False, "skipped=1"), ({"CI": "true"}, True, "must run, not skip")):
            with self.subTest(ci=ci):
                proc = subprocess.run(
                    [sys.executable, "-m", "unittest", "matrix.tests.test_matrix"],
                    cwd=REPO_ROOT, env=dict(env, **ci), capture_output=True, text=True, timeout=120,
                )
                self.assertEqual(proc.returncode != 0, fails, proc.stderr)  # 1 or 5, by Python version
                self.assertIn(said, proc.stderr)

    def test_all_against_the_core_writes_a_column_per_manifest(self):
        out_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out_dir)
        proc = subprocess.run(
            [sys.executable, "-m", "matrix.run", "--adapter", "all", "--core", CORE_PATH,
             "--out", out_dir],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=600,
        )
        registered = run.core().registered_policies()
        manifests = ["claude_code", "codex", "langgraph", "openai_agents"]
        self.assertIn("cursor has no column", proc.stderr)
        self.assertEqual(sorted(os.listdir(out_dir)), [m + ".json" for m in manifests])
        for adapter in manifests:
            with open(os.path.join(out_dir, adapter + ".json"), encoding="utf-8") as f:
                doc = json.load(f)
            self.assertEqual(doc["adapter"], adapter)
            self.assertEqual([c["scenario_id"] for c in doc["cells"]], SCENARIO_IDS)
            self.assertEqual(sorted(doc["levels"]), sorted(c.value for c in run.core().Control))
            for c in doc["cells"]:
                if c["policy"] not in registered and c["declared"] != "unavailable":
                    self.assertEqual((c["observed"], c["result"]), (None, "pending"))
            self.assertNotIn(os.path.realpath(CORE_PATH), json.dumps(doc))
            self.assertEqual((doc["summary"]["fail"], doc["summary"]["untested"]), ([], []), adapter)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_bad_core_path_is_a_usage_error(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        proc = subprocess.run(
            [sys.executable, "-m", "matrix.run", "--adapter", "claude_code",
             "--core", d, "--out", os.path.join(d, "o.json")],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "o.json")))


if __name__ == "__main__":
    unittest.main()
