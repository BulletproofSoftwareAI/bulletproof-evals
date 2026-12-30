# bulletproof-evals

A head-to-head benchmark: the same PRDs built with Conductor and with plain
Claude Code, scored only by checks Conductor does not control.

![bulletproof-evals — overview](docs/media/infographic.png)

> 📺 **Media:** a generated slide deck, explainer video, and briefing document live in
> [`media/`](media/). The picture above, the deck and the briefing show the state of 2026-12-29.
> The video was made on 2026-12-17, before the hidden tests were sealed, and still says
> "unsealed": the [Status](#status) section below is current.

- Hidden acceptance tests, written by a sceptic and **sealed before any
  run**: their sha256 manifest is committed first, and every scoring pass
  verifies it. The current seal is of 2026-12-22; the two builds made before
  it are void.
- A Code Hardener scan of the source, used as an external tool.
- A ZAP and Nuclei pass on the running app.
- Requirement coverage against the acceptance criteria. No LLM judge.

Each run records wall clock, tokens, whether it completed, and every human
intervention. The report shows every run, including the ones Conductor
loses.

The task-level plan is [docs/PLAN.md](docs/PLAN.md).

## Status

The hidden tests are sealed (`sealed/MANIFEST.sha256`). Runs have been made; no results are published yet.

## Layout

| Path | What it is |
|---|---|
| `docs/PLAN.md` | The task-level plan, with a done check per task |
| `prds/` | The three PRDs that both arms build; see `prds/README.md` |
| `arms/` | The fixed setup of each arm: image, model, effort, invocation |
| `harness/` | The build and scoring harness; see `harness/README.md` |
| `sealed/MANIFEST.sha256` | The hash list of the hidden tests (sealed) |
| `sealed/README.md` | How sealing works and who does it |
| `scripts/seal.sh` | Hash a directory of hidden tests into the manifest; refuses if already sealed |
| `scripts/verify-seal.sh` | Check a directory against the manifest; non-zero on mismatch or unsealed |
| `scripts/rescore.sh` | Re-score every run record from the sealed tests and the saved output, after the seal check |
| `runs/` | One directory per run; see `runs/README.md` |
| `runs/schema/run-record.schema.json` | The per-run record format |
| `tests/` | Tests for the seal scripts, the schema, the harness and the repository itself |

The hidden tests themselves are never committed while the benchmark is
open. `.gitignore` blocks the usual places they could be copied to.

## Tests

```sh
tests/test-seal.sh           # bash; needs sha256sum or shasum
python3 tests/test-schema.py # needs the jsonschema package
```

Both print one PASS or FAIL line per case and exit non-zero on any FAIL.
The other files in `tests/` cover the harness and the repository; each names its
usage at the top, and `.github/workflows/ci.yml` runs them all.
The two above include negative controls: an unsealed slot, a changed, added or
removed test file, a hand-edited manifest, a second seal, an empty
directory and a symlink must all be refused.

## License

Apache-2.0. See [LICENSE](LICENSE).
