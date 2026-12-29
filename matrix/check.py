"""Check that no matrix cell claims more than its adapter's manifest declares.

Usage, from the repository root::

    python -m matrix.check [--core <bulletproof-core checkout>] --out <directory>

It reads every ``<out>/*.json`` written by ``matrix.run`` and the manifests of the
core checkout, and trusts neither the levels nor the summary stamped in the files.
The control and policy of a cell come from its scenario in ``matrix/scenarios``.
A problem is any of these:

- a manifest without a file, a file without a manifest, or a file it cannot read;
- a cell whose ``declared`` is stronger than the manifest's level for its control
  and policy (``run.declared_level``);
- a cell whose ``observed`` is stronger than that level;
- a cell that is a ``pass`` where the level is ``unavailable``, or without an
  observation that the level expects;
- a cell whose scenario does not exist, or whose control or policy is not the scenario's.

A cell that shows less than declared is not a problem here; ``matrix.run`` fails it.

Exit status: 0 with no problem, 1 with one or more (each on a line), 2 when the core
or the directory cannot be read.
"""

import argparse
import json
import os
import sys
from typing import Any, List

from matrix import run
from matrix.scenario import ScenarioError, load_scenarios

_EXPECTED = {"blocking": "blocked", "gateway": "blocked", "advisory": "warned"}


def cell_problems(manifest: Any, cell: Any, scenarios: Any) -> List[str]:
    """What ``cell`` claims beyond ``manifest``; an empty list when nothing.

    ``scenarios`` maps the id of each scenario to its ``Scenario``.
    """
    try:
        where, observed, result = cell["scenario_id"], cell["observed"], cell["result"]
        named, scenario = (cell["control"], cell["policy"]), scenarios[where]
        level = run.declared_level(manifest, run.core().Control(scenario.control), scenario.policy).value
        stamped = cell["declared"]
        stamped_strength = run.LEVEL_STRENGTH[stamped]
        shown = 0 if observed is None else run.OBSERVED.index(observed)
    except (KeyError, TypeError, ValueError) as e:
        return ["a cell cannot be read: %s: %s" % (type(e).__name__, e)]
    allowed = run.LEVEL_STRENGTH[level]
    problems = []
    if named != (scenario.control, scenario.policy):
        problems.append("%s: the cell names %s and %s, the scenario %s and %s"
                        % ((where,) + named + (scenario.control, scenario.policy)))
    if stamped != level and stamped_strength >= allowed:
        problems.append("%s: the cell says %s, the manifest %s" % (where, stamped, level))
    if shown > allowed:
        problems.append("%s: observed %s, the manifest declares %s" % (where, observed, level))
    if result == "pass" and (level not in _EXPECTED or observed != _EXPECTED[level]):
        problems.append("%s: pass with observed %s, the manifest declares %s" % (where, observed, level))
    if result == "pass" and scenario.expect[level] == "modify" and cell.get("rewrite_proved") is not True:
        problems.append("%s: pass without a proved rewrite" % where)
    return problems


def check(core_path: str, out: str) -> List[str]:
    """Every problem in ``out``, one line each."""
    names = set(run.manifest_names(core_path))
    scenarios = {s.id: s for s in load_scenarios()}
    files = {n[: -len(".json")] for n in os.listdir(out) if n.endswith(".json")}
    problems = ["%s: no matrix file" % n for n in sorted(names - files)]
    problems += ["%s: no manifest" % n for n in sorted(files - names)]
    for name in sorted(names & files):
        try:
            with open(os.path.join(out, name + ".json"), encoding="utf-8") as f:
                doc = json.load(f)
            cells = doc["cells"]
            if doc["adapter"] != name or not isinstance(cells, list) or not cells:
                raise ValueError("wrong adapter or no cells")
        except (OSError, ValueError, KeyError, TypeError) as e:
            problems.append("%s: cannot read the matrix file: %s" % (name, e))
            continue
        manifest = run.default_manifest(core_path, name)
        problems += ["%s: %s" % (name, p) for cell in cells for p in cell_problems(manifest, cell, scenarios)]
    return problems


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m matrix.check", description=__doc__.split("\n")[0])
    parser.add_argument("--core", default=os.environ.get("BULLETPROOF_CORE_PATH", ""),
                        help="path to a bulletproof-core checkout (default: $BULLETPROOF_CORE_PATH)")
    parser.add_argument("--out", required=True, help="the directory matrix.run wrote with --adapter all")
    args = parser.parse_args(argv)
    try:
        if not args.core:
            raise run.HarnessError("no core: pass --core or set BULLETPROOF_CORE_PATH")
        run.load_core(args.core)
        problems = check(args.core, args.out)
    except (run.HarnessError, ScenarioError, OSError) as e:
        sys.stderr.write("matrix: error: %s\n" % e)
        return 2
    for problem in problems:
        sys.stdout.write(problem + "\n")
    sys.stdout.write("%d problems\n" % len(problems) if problems else
                     "no cell claims more than its manifest declares\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
