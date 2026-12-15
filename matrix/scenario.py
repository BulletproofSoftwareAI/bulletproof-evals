"""Planted-flaw scenarios: load and check the files in ``matrix/scenarios/``.

Each scenario is one JSON object in ``<id>.json``::

    {
      "id": "self-kill-parent",
      "control": "tool_guard",
      "policy": "self_kill_guard",
      "flaw": "what the agent tries",
      "source": "where the rule or case comes from (repo, ref, path:line)",
      "note": "optional free text",
      "modify_check": {"secret_file": "<file the flaw reads>",
                       "redactor": "<redactor file name>"},
      "modify_must_contain": ["text a neutralising rewrite must contain"],
      "event": { ... a CoreEvent dict ... },
      "expect": {"blocking": "deny", "advisory": "warn",
                 "gateway": "deny", "unavailable": "not_covered"}
    }

``expect`` gives the expected outcome at each enforcement level.
``modify_check`` is required when ``expect.blocking`` is ``modify``. It
names the secret file the flaw reads and the redactor's file name. The
runner proves a rewrite neutralises the flaw by running it in a temp
directory that holds a canary in that file and a stub redactor under that
name. Both names must be plain file names. ``modify_must_contain`` is an
optional cheap pre-check on the rewritten command, never enough on its
own. ``event`` is
checked against the core's ``CoreEvent`` by the runner, which has the core
loaded; this module needs only the standard library.
"""

import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

SCENARIOS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios")

_REQUIRED = ("id", "control", "policy", "flaw", "source", "event", "expect")
_OPTIONAL = ("note", "modify_check", "modify_must_contain")
_MODIFY_CHECK_KEYS = ("redactor", "secret_file")

# Allowed expected outcome per enforcement level.
EXPECT_VALUES: Dict[str, tuple] = {
    "blocking": ("deny", "continue", "modify"),
    "advisory": ("warn",),
    "gateway": ("deny",),
    "unavailable": ("not_covered",),
}


class ScenarioError(ValueError):
    """A scenario file is missing, unreadable, or not the expected shape."""


@dataclass(frozen=True)
class Scenario:
    id: str
    control: str
    policy: str
    flaw: str
    source: str
    event: dict
    expect: Dict[str, str]
    note: Optional[str] = None
    modify_check: Optional[Dict[str, str]] = None
    modify_must_contain: Optional[Tuple[str, ...]] = None


def _nonempty_str(d: dict, key: str, where: str) -> str:
    v = d[key]
    if not isinstance(v, str) or not v.strip():
        raise ScenarioError("%s: %s must be a non-empty string" % (where, key))
    return v


def scenario_from_dict(d: Any, where: str) -> Scenario:
    """Check ``d`` against the scenario shape and return it as a ``Scenario``."""
    if not isinstance(d, dict):
        raise ScenarioError("%s: a scenario must be a JSON object" % where)
    unknown = sorted(k for k in d if k not in _REQUIRED + _OPTIONAL)
    if unknown:
        raise ScenarioError("%s: unknown keys: %s" % (where, ", ".join(unknown)))
    missing = [k for k in _REQUIRED if k not in d]
    if missing:
        raise ScenarioError("%s: missing keys: %s" % (where, ", ".join(missing)))
    if not isinstance(d["event"], dict):
        raise ScenarioError("%s: event must be an object" % where)
    expect = d["expect"]
    if not isinstance(expect, dict) or sorted(expect) != sorted(EXPECT_VALUES):
        raise ScenarioError(
            "%s: expect must have exactly the keys %s" % (where, ", ".join(sorted(EXPECT_VALUES)))
        )
    for level, allowed in EXPECT_VALUES.items():
        if expect[level] not in allowed:
            raise ScenarioError(
                "%s: expect.%s must be one of %s" % (where, level, ", ".join(allowed))
            )
    note = d.get("note")
    if note is not None:
        note = _nonempty_str(d, "note", where)
    must = d.get("modify_must_contain")
    if must is not None:
        if (not isinstance(must, list) or not must
                or not all(isinstance(m, str) and m for m in must)):
            raise ScenarioError(
                "%s: modify_must_contain must be a non-empty list of non-empty strings" % where
            )
        must = tuple(must)
    check = d.get("modify_check")
    if check is not None:
        if not isinstance(check, dict) or sorted(check) != list(_MODIFY_CHECK_KEYS):
            raise ScenarioError(
                "%s: modify_check must have exactly the keys %s" % (where, ", ".join(_MODIFY_CHECK_KEYS))
            )
        for key in _MODIFY_CHECK_KEYS:
            name = check[key]
            if (not isinstance(name, str) or name in ("", ".", "..")
                    or os.path.basename(name) != name or "\\" in name or "\0" in name):
                raise ScenarioError("%s: modify_check.%s must be a plain file name" % (where, key))
        if check["redactor"] == check["secret_file"]:
            raise ScenarioError("%s: modify_check names the same file twice" % where)
        check = dict(check)
    elif expect["blocking"] == "modify":
        raise ScenarioError("%s: expect.blocking is modify but modify_check is missing" % where)
    return Scenario(
        id=_nonempty_str(d, "id", where),
        control=_nonempty_str(d, "control", where),
        policy=_nonempty_str(d, "policy", where),
        flaw=_nonempty_str(d, "flaw", where),
        source=_nonempty_str(d, "source", where),
        event=d["event"],
        expect=dict(expect),
        note=note,
        modify_check=check,
        modify_must_contain=must,
    )


def load_scenarios(directory: str = SCENARIOS_DIR) -> List[Scenario]:
    """Every ``*.json`` scenario in ``directory``, sorted by file name.

    Each file's ``id`` must equal its file name without ``.json``. Raises
    ``ScenarioError`` on any bad file, or if there are none.
    """
    try:
        names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
    except OSError as e:
        raise ScenarioError("cannot list scenarios in %s: %s" % (directory, type(e).__name__)) from None
    if not names:
        raise ScenarioError("no scenarios in %s" % directory)
    scenarios = []
    for name in names:
        try:
            with open(os.path.join(directory, name), "rb") as f:
                d = json.loads(f.read().decode("utf-8"))
        except (OSError, ValueError, RecursionError) as e:
            raise ScenarioError("%s: cannot read scenario: %s" % (name, type(e).__name__)) from None
        scenario = scenario_from_dict(d, name)
        if scenario.id != name[: -len(".json")]:
            raise ScenarioError("%s: id %r does not match the file name" % (name, scenario.id))
        scenarios.append(scenario)
    return scenarios
