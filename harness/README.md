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
| `tokens.py` | 7 | Token counts from the session transcripts, main and subagents, each reply counted once, split by agent and by workflow phase; both splits add up to the total (method in its docstring). |
| `official.py` | 8 | Runs the sealed `launch.py` unchanged, as root in the scorer container, with every `start.sh` under `w310app` (O9-2, O15-3). |
| `score.py` | 8-11 | Seal check, official hidden-test attempts (sealed rerun rule), app start, ZAP, Nuclei, Code Hardener, record. |
| `scanners.py` | 9, 10 | Fixed scanner configuration and raw output. |
| `scoring.py` | 8-12 | Pure functions from raw output to scores; used by `score.py` and `rescore.py` alike. |
| `rescore.py` (`scripts/rescore.sh`) | 12 | Re-scores every record from the sealed tests and saved output, after the seal check. |
| `controls/` | 5-10 | Positive and negative controls; their saved output is in `evidence/`. |

## When one Code Hardener scanner crashes

The other scanners still count, and the crashed one is marked errored (operator's
decision, 2026-12-21; the same rule for both arms). In the record,
`scores.code_hardener`:

- `errored_scanners` names it and `complete` is `false`. The severity totals then leave
  it out, so they are a floor, not a full result: do not compare them with a complete
  scan without saying so.
- `scanners` has one entry per requested scanner and per scanner the platform added; the
  many it lists only as never asked for are left out. An errored or missing scanner, or a skipped one
  that reported nothing, has `null` counts, never 0, and its reason. `coverage: "not_measured"` on a scanner that finished
  means it found nothing of its kind to check (trivy with no dependency manifest, say).
- `requested: false` marks a scanner Code Hardener added by itself (spectral, when the
  build has an OpenAPI file). Its findings are in the totals, as they always were.

`ran` stays `false`, with no totals, if:

- the scan did not complete, or a scanner errored and no requested one succeeded;
- a requested scanner is missing, or was skipped for any reason but having no files of its kind;
- the platform's skip list cannot be read, or the scanners asked for are not the configured set;
- the findings cannot be read (one has no id or scanner, or no
  severity the platform has) or are not what the scan
  found: a page was lost, a finding is there twice, or there are more or fewer than the
  platform's own counts. Only a scanner that errored may have claimed more than it delivered.

`complete` is also `false` if:

- a scanner the platform added was skipped for a reason that leaves part of the build unread
  (a truncated file inventory, an API spec it could not parse), for no reason, or for one
  this harness does not know. A skip because the build has nothing of its kind, no target URL
  was given or the tool is not installed does not count against a build;
- the saved output cannot show that it is whole: the platform's totals are not in it, or it
  counts more skipped scanners, or more tools run, than are named.

A skip the platform calls `vacuous_success` (no evidence that the scanner ran) is an error,
and so are two results for one scanner that disagree.

Known case: bandit 1.9.4 exits with a traceback and no report when a string it quotes in
a finding holds a lone surrogate (a `"\ud800"` escape in a test, for example), because it
cannot encode it as UTF-8. No file of that build is then checked by bandit.

A record written before this rule (`schema_version` 1.0) is upgraded from its saved raw
output and transcripts with `scripts/rescore.sh DIR [RUNS] --write`. It is refused if the raw output
does not give the recorded scores by the old rule, or the transcripts do not give the
recorded token totals. If the run has no transcripts directory, a count saved in
`build.json` or `scans/tokens.json` that has both breakdowns and the recorded totals
serves; transcripts that are there but cannot be read stop the upgrade.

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
| `python3 tests/test-harness.py [DIR]` (without DIR, only the cases that need no hidden test) | coverage (task 11), tokens, scanner counts, re-score (task 12) |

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
