# Changelog

This repository has no releases. Changes are listed by date, newest first.

## 2026-12-29

- `matrix/` has four more scenarios: a credential in a written file, an unpinned install, an outbound send
  without approval, and the policy engine without a policy.
- A matrix cell uses the policy's own level (`policy_levels` in the manifest) where it is weaker than the
  level of its control. A control or policy declared `unavailable` is shown as not covered even when the
  policy is not registered; before, it was shown as pending. Without the adapter's framework environment
  every cell is still pending.
- The secret-output scenario is run with a redactor, so the rewrite itself is tested. Before, the policy
  had none, denied the call, and the cell was `safe (blocked, rewrite not tested)`.
- New `python -m matrix.check`: it fails when a cell claims more than the adapter's manifest declares,
  or names another control or policy than its scenario.
- Each matrix file lists the registered policies that no scenario covers.
- The matrix needs a core checkout with `conformance/drive.py --redactor`.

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
