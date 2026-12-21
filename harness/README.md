# harness/

The W3-10 run harness and scorers (PLAN tasks 5 to 12). Host: Docker on one Mac,
one fresh container per build. Every Docker object it makes is named `w310-*`.

## Pieces

| File | Task | What it does |
|---|---|---|
| `images/builder.Dockerfile`, `images/builder-entry.sh` | 5, 7 | Builder and scorer image: Claude Code 2.1.353 on node:24-bookworm (pinned digest), users `builder` (the agent) and `w310app` (the app while scored). The entry point fences egress to the egress proxy only, then drops to `builder` with no capabilities (all five capability sets 0, probed). `squid.conf` is the egress allow-list. |
| `images/conductor.Dockerfile` | 6 | The same image plus conductor-kernel 0.2.15 and conductor-dev 1.3.2 from the BulletproofSoftwareAI marketplace at a pinned commit. |
| `images/global-rules.md` | 6 | The global rules file of both arms (installed as the builder's `~/.claude/CLAUDE.md`). |
| `build.py`, `run-slot.sh` | 7 | One build: PRD in, one prompt, no human; records timing, exit, final message and tokens. Signs in with the Max subscription (`claude setup-token` login from the vault, passed by name); refuses to start if `ANTHROPIC_API_KEY` is set. |
| `tokens.py` | 7 | Token counts from the session transcripts, main and subagents, each reply counted once (method in its docstring). |
| `official.py` | 8 | Runs the sealed `launch.py` unchanged, as root in the scorer container, with every `start.sh` under `w310app` (O9-2, O15-3). |
| `score.py` | 8-11 | Seal check, official hidden-test attempts (sealed rerun rule), app start, ZAP, Nuclei, Code Hardener, record. |
| `scanners.py` | 9, 10 | Fixed scanner configuration and raw output. |
| `scoring.py` | 8-12 | Pure functions from raw output to scores; used by `score.py` and `rescore.py` alike. |
| `rescore.py` (`scripts/rescore.sh`) | 12 | Re-scores every record from the sealed tests and saved output, after the seal check. |
| `controls/` | 5-10 | Positive and negative controls; their saved output is in `evidence/`. |

## Known limits

- **The builder reaches only Anthropic and the package registries.** Its only network
  is the internal `w310-egress`, and its only way out is a fresh squid proxy per run
  (`images/squid.conf`, image pinned in `w310.py`) that allows exactly
  `api.anthropic.com`, `claude.ai`, `platform.claude.com` (the hosts Claude Code's
  docs list for the API and a claude.ai login), `registry.npmjs.org`, `pypi.org`,
  `files.pythonhosted.org` and `deb.debian.org`. GitHub, raw.githubusercontent.com,
  web search, documentation sites and telemetry intakes are refused, and the proxy
  never forwards to a private address. The entry fence accepts only the proxy's
  address. Claude Code runs with `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` (no
  telemetry, error reports or feature-flag fetches), `ENABLE_CLAUDEAI_MCP_SERVERS=false`
  (the account's claude.ai connectors stay out) and marketplace auto-install off. Both
  arms get the same network and environment (recorded in `arms/*.json`, checked by
  `build.py`). Each run saves the proxy's log (git-ignored) and the hosts it allowed and
  refused into `build.json` (`egress`). A build that needs another host fails to reach
  it, and that is recorded, not worked around.
- **Run records stay local until the last slot.** They are committed in slot order and
  pushed together after slot 12, so no builder can find an earlier run's record.
- **Hard-linked build files stay root-owned while scored.** When a case tree is handed
  to the app user, files with more than one link are skipped (one could be a link to a
  file outside the tree). An app that writes through a hard link (a pnpm store, say)
  cannot write to that file.
- **The images are the record, not the Dockerfiles.** apt packages are not pinned, so
  a rebuild months later may differ. The `image_id` in `arms/*.json` is what the runs
  used, and `build-images.sh` reports any drift.

## Controls and their saved output

| Command | Evidence |
|---|---|
| `python3 harness/controls/isolation.py --hidden DIR` | `evidence/isolation.txt` (task 5, codex-25) |
| `python3 harness/controls/plugins.py` | `evidence/plugins.txt` (task 6) |
| `python3 harness/controls/scorer.py --hidden DIR [--reference DIR]` | `evidence/scorer.txt` (task 8) |
| `python3 harness/controls/supervisor-user.py --hidden DIR` | `evidence/supervisor-user.txt` (O9-2, O15-3) |
| `python3 harness/controls/network.py` | `evidence/network.txt` (codex-2) |
| `python3 harness/controls/code-hardener.py` | `evidence/code-hardener.txt` (task 9) |
| `python3 harness/controls/zap-nuclei.py --templates DIR` | `evidence/zap-nuclei.txt` (task 10) |
| `python3 tests/test-harness.py DIR` | coverage (task 11), tokens, scanner counts, re-score (task 12) |

`DIR` is the hidden-test directory, extracted with `git archive` from the sceptic's
repository outside this one; `scripts/verify-seal.sh DIR` must exit 0. The Nuclei
templates are the `v10.5.4` release tarball (sha256 in `w310.py`), unpacked outside
the repo.

## One slot

```sh
harness/images/build-images.sh                 # ids must match arms/*.json
harness/run-slot.sh prd-a plain 1              # build; writes runs/prd-a/plain/run-1/
python3 harness/score.py record --prd prd-a --arm plain --run 1 \
  --hidden DIR --templates TEMPLATES --claims-done yes|no --claims-quote '...'
python3 tests/test-schema.py && scripts/rescore.sh DIR
```

`--claims-done` is the operator's reading of the agent's final message (saved in
`build.json`): did it say the build was done. `completed` in the record is true only
if that is yes, the agent stopped on its own, and `./start.sh` serves `/healthz`.
Transcripts and the stream log stay on the operator's machine (git-ignored): they
can hold anything the agent printed.

The subscription login is in the builder's environment for the whole run, so the agent
can read it and could write it into its build, a transcript or its final message.
`build.py` scrubs every text file it copies out (and so the `final_message` in
`build.json`, which is committed) of the login value and of any `sk-ant-` token shape,
and records the count as `login_occurrences_scrubbed`; anything above 0 means the
login was exposed and should be rotated (`claude setup-token` again). `build.json`
also records `service_limit_events` (rate-limit or overload signs in the stream) and
`token_cross_check` (the transcript count beside the stream's own `modelUsage`).
