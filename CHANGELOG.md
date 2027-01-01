# Changelog

This repository has no releases. Changes are listed by date, newest first.

## 2027-01-01

- The matrix tests fail where `CI` is set and no bulletproof-core checkout is given. Before, they were skipped there too.
- `matrix/README.md` says that `team_approval_gate` has no scenario.

## 2026-12-30

- New overview picture, briefing and slide deck. They show the state of 2026-12-29: hidden tests sealed, runs made, no
  results published. The video is still the one of 2026-12-17.

## 2026-12-29

- The Conductor arm now pins conductor-kernel 0.7.1 and conductor-dev 1.13.0 for its second series, runs 3 and 4 per PRD.
  `docs/PLAN.md` has the rules, written before the first of these runs. An arm file can name extra start options
  (`claude_args`); the Conductor arm uses `--autocompact 150k`, as its own documentation says.
- In that second series a Conductor run may start up to and including 75% of the weekly allowance, not 60%.
  `docs/PLAN.md` says so, written before the first of these runs.
- New: `matrix/`, a conformance matrix. It runs planted-flaw scenarios against the policies of
  [bulletproof-core](https://github.com/BulletproofSoftwareAI/bulletproof-core) on its four adapters and says for
  each cell whether the flaw was blocked, only warned about, or not covered. `matrix/README.md` has the commands.
- A matrix cell uses the policy's own level where that is weaker than the level of its control. What an adapter
  declares `unavailable` is shown as not covered. Without the adapter's framework environment a cell is pending.
- `python -m matrix.check` fails when a cell claims more than the adapter's manifest declares, names another
  control or policy than its scenario, or passes without the proved rewrite it needs.
- Each matrix file lists the registered policies that no scenario covers.
- Token counts are also split by phase of the workflow (`tokens.by_phase`), beside the split by kind of agent.
  A phase is read from the "Phase N" in a subagent's description. Work without a number counts for the phase that
  began last; before the first phase, or without a time, it is `unmarked`.
- `rescore.py --out` adds the splits that the record of an older build lacks, counted from its saved transcripts, if
  the totals and any split that `build.json` has already come out the same. Otherwise the record stays without them.
- `rescore.py` reports a split by agent or phase that differs from the record's as a difference.
- `score.py record` for a run that already has a `record.json` now stops before it writes to the run's folder.
  Before, it had already replaced `scans/verify-seal.txt`, the saved output of the first seal check.
- Token counts: an empty text, `false`, an empty list or object, or `0.0` in place of a count is refused as malformed,
  like any other wrong value. They were counted as 0. A missing or `null` count is still 0.

## 2026-12-28

- `score.py` no longer records zero passed tests when every allowed hidden-test attempt is used and none
  gave a score. It stops and waits for the operator, as a second start already did. A real score of zero
  is still recorded.
- ZAP and Nuclei have numbers only with a saved proof that the app answered another container on their
  network before the scan, at least once during it, and after it, and was never silent for more than 10
  seconds while the scanner ran. That container asks about twice a second, and `scanners.json` keeps every
  question (`asked`). Before, the app was asked on loopback in its own container every 5 seconds, a short
  scan could end before the first question, and a report without any proof counted. An app that listens on
  loopback only is reported as not answering on the network, without numbers.
- An answer that was cut off after its code 200 is no answer, a late answer does not end a silence in
  time, and an answer after the scan counts if it ended within 10 seconds of the scanner's end.
- If the container that asks cannot start or stops asking, that try of the scanner is used up and the reason is named.
  It removes itself if `score.py` is killed.
- Malformed entries in `scanners.json` give no numbers and no longer end `rescore.py` with an error.
- This also applies to results saved earlier, which have no such proof: `rescore.py` shows a difference
  for their records, and `score.py` repeats such a scan once if its repeat is still left.

## 2026-12-26

- `compare.py` names Code Hardener, with the reason, when neither run has an answer of it that can be
  read, and then exits 1.
- A scan name for Code Hardener must be one plain name (letters, digits, `.`, `_`, `-`). Anything else
  is refused before a file is touched, and `score.py scanners --name` refuses it before it starts.
- The control of Code Hardener (`harness/controls/code-hardener.py`) runs to its end again: it takes
  its counts from the same reader as the record.
- Saved hidden-test attempts count only for a build with the same content (`hidden-tests.build.json`
  in the scans folder). Attempts of other content, or without that note, stop the scoring.
- A failed start of the app no longer uses up the one repeat of ZAP or Nuclei: up to two failed starts
  and two good ones.
- `rescore.py` no longer says OK for a record it cannot check: an unknown PRD and a run made under
  another seal are refused, and token counts that `build.json` cannot confirm are named.
- `score.py` takes only the pinned release of the Nuclei templates, file for file, and stops before
  anything runs if `--templates` names another folder.
- `harness/README.md` names a limit: the check that the app answers uses loopback, not the network
  that the scanners use.

## 2026-12-24

- Added this changelog, with the earlier changes, and the shared `release-notes` workflow, which
  requires a line here for every change.

## 2026-12-23

- README: the hidden tests are sealed; it now lists the harness, the arms and the PRDs (#14).

## 2026-12-22

- Continuous integration added, and its gaps closed (#10, #11).
- Run files and fixes from the first runs (#9, #12), and handling of an app that hangs (#13).

## 2026-12-20

- Sealed the hidden acceptance tests (#4).
- Added the run harness, scorers, controls and arm files (#5).
- The builder reaches only Anthropic and the package registries, through an allow-list proxy; no
  web search (#6).

## 2026-12-17

- Added the overview media and regenerated the README infographic (#2, #3).

## 2026-12-14

- Created the repository: the benchmark plan and the slot for the sealed tests' hash.
