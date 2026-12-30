# Briefing Document: bulletproof-evals, as of 2026-12-29

This repository has no releases. This document describes its state on 2026-12-29. It is public at github.com/BulletproofSoftwareAI/bulletproof-evals.

## What it is

A benchmark that asks one question: does Conductor build better software than plain Claude Code? The same requirements are built both ways, and the results are scored only by checks that Conductor does not control.

## Where it stands

- The hidden tests are sealed (26 files, 2026-12-22).
- Runs have been made both ways. The first two are void and are not counted.
- A second Conductor series is planned: six runs with conductor-kernel 0.7.1 and conductor-dev 1.13.0.
- **No results are published yet.**

## The three applications

| Requirements | What it is | Criteria |
|---|---|---|
| PRD-A, expense ledger | An API for several users with sign-in | 19 |
| PRD-B, access log digest | A data job with a web page | 14 |
| PRD-C, file vault | File upload with links to share | 15 |

They were written new for this benchmark and are in `prds/`.

## How a build is scored

- **Hidden tests** against the acceptance criteria. They were written by a sceptic and are kept outside the repository. Their SHA-256 values are public. Every scoring checks them first and stops if a file differs.
- **Code Hardener** scans the source code.
- **ZAP and Nuclei** test the running app. Their numbers count only with a saved proof that the app could be reached during the scan.
- **Effort:** time, tokens, whether the run completed, and every human intervention.

No AI model decides a score. The saved output of a run can be scored again and compared with its record.

## What makes it fair

Model, effort, prompt, computer resources, network and time limit are the same for both ways. The rules for each series are written in `docs/PLAN.md` before its first run. The report lists every valid run, also failed ones and those that Conductor loses.

## The matrix

`matrix/` is a second, separate test. It plants nine flaws, such as a forced push, a secret in the output or a false claim that work is done. It runs them against the adapters of bulletproof-core and says for each whether the flaw was blocked, only warned about, or not covered. It calls no model.

## Known limits

- Few runs for each application. There is no claim of statistical significance.
- The hidden tests were extended once, after the two void builds and before all other runs.
- In its second series Conductor starts with an extra option, `--autocompact 150k`, because its documentation says so. Plain Claude Code gets no such option.
- The plain runs were made before the second Conductor series. The model service may have changed since.
- Only one run of the older Conductor is valid, so a before-and-after comparison of Conductor exists for PRD-B only.
