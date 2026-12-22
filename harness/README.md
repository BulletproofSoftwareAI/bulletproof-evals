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

## What is trusted

The built app and its transcripts are untrusted input: the harness never executes or
imports them outside the scorer container, and reads transcripts only as data. The harness
itself and the pinned scanners, which run on the operator's machine, are trusted.

## When a Code Hardener scanner errors

The other scanners still count, in both arms alike. A scanner has numbers only if the scan
completed and delivered all its findings, each once, and the scanner has exactly one result, a
success with no error, that reports as many findings as were delivered for it (dismissed ones,
which the platform counts apart, aside), each with a known status. Otherwise, unless the app
has no files for it, it is listed in `errored_scanners` with the reason, its counts are null,
and `complete` is false. If no requested scanner ran, nothing is scored, and `note` says so.
A finding or result that cannot be read, or a missing one, leaves the whole scan without numbers.
The totals are of the requested scanners. The platform adds others for some apps only, so
`note` gives their counts apart. A transcript line that cannot be read stops the token count.
Known case: bandit 1.9.4 crashes, and reports nothing for the whole build, when a string it
quotes holds a lone surrogate (`"\ud800"` in a test, for example).

A record whose `complete` is false is not a full scan, and its totals must not be set
against another run's. `python3 harness/compare.py RECORD RECORD` compares two runs over the
scanners that succeeded in both, and names those it leaves out. Findings the platform
dismissed by itself stay in the counts; `dismissed` and `dismissed_by` show how many and why.

`scripts/rescore.sh HIDDEN RUNS --out NEW_DIR` scores finished runs again under these rules
into new records and leaves the old ones alone.

Tokens are given per agent, not per phase. Follow-up: conductor-kernel 0.2.16 and
conductor-dev 1.4.0 write `phase_history` entries (`phase`, `name`, `started_at`,
`completed_at`) to the workflow's state file, so a phase split can come from those times for
runs made with them. Runs made with 0.2.15 have none.

## Known limits

- **The builder reaches only Anthropic and the package registries.** Its only network
  is the internal `w310-egress` (no route out, no external DNS), and its only way out is
  a fresh squid proxy per run at a fixed address (`images/squid.conf`, image pinned in
  `w310.py`; read-only, no capabilities, its own user). The proxy allows exactly
  `api.anthropic.com` and `platform.claude.com` (the API and OAuth hosts in Claude
  Code's network docs; a `setup-token` login is used only there), `registry.npmjs.org`,
  `pypi.org`, `files.pythonhosted.org` and `deb.debian.org`, on 443 (80 for the apt
  mirror only). Everything else is refused, including `claude.ai`, GitHub,
  raw.githubusercontent.com, documentation sites and telemetry intakes. A refused name
  is never looked up, so it cannot carry data out by DNS, and the proxy never connects
  to a private address. The entry fence accepts only the proxy's address and port.
- **No web search.** Claude Code's WebSearch runs inside the model API, so no proxy can
  refuse it; the builder runs with `--disallowedTools WebSearch WebFetch` and
  `CLAUDE_CODE_DISABLE_WEB_FETCH=1`.
- **Claude Code's environment differs from a default install, the same in both arms.**
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` turns off telemetry, error reports and
  feature-flag fetching (so flag-gated features are off), `ENABLE_CLAUDEAI_MCP_SERVERS=false`
  keeps the account's claude.ai connectors out, marketplace auto-install is off, and the
  proxy resolves host names (`CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`). The network,
  environment and disallowed tools are recorded in `arms/*.json` and checked by
  `build.py`. Each run saves the proxy's log (git-ignored) and a summary safe to commit
  in `build.json` (`egress`: counts per allowed host, and only a count for anything
  refused, since a refused name is the builder's choice and could carry data). A build
  that needs another host fails to reach it, and that is recorded, not worked around.
- **One run at a time.** The proxy address is fixed, so `start_proxy` refuses while
  another `w310-proxy-*` container exists.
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
| `python3 harness/controls/egress.py` | `evidence/egress.txt` (no DNS channel through the proxy, with a negative control; Claude Code's tools and API path in both arms; the internal network alone) |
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
