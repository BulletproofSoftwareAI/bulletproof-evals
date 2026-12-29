# harness/

The W3-10 run harness and scorers (PLAN tasks 5 to 12). Host: Docker on one Mac,
one fresh container per build. Every Docker object it makes is named `w310-*`.

## Pieces

| File | Task | What it does |
|---|---|---|
| `images/builder.Dockerfile`, `images/builder-entry.sh` | 5, 7 | Builder and scorer image: Claude Code 2.1.353 on node:24-bookworm (pinned digest), users `builder` (the agent) and `w310app` (the app while scored). The entry point fences egress to the egress proxy only, then drops to `builder` with no capabilities (all five capability sets 0, probed). `squid.conf` is the egress allow-list. |
| `images/conductor.Dockerfile` | 6 | The same image plus conductor-kernel 0.7.1 and conductor-dev 1.13.0 from the BulletproofSoftwareAI marketplace at a pinned commit. |
| `images/global-rules.md` | 6 | The global rules file of both arms (installed as the builder's `~/.claude/CLAUDE.md`). |
| `build.py`, `run-slot.sh` | 7 | One build: PRD in, one prompt, no human; records timing, exit, final message and tokens. Signs in with the Max subscription (`claude setup-token` login from the vault, passed by name); refuses to start if `ANTHROPIC_API_KEY` is set. |
| `tokens.py` | 7 | Token counts from the session transcripts, main and subagents, each reply counted once, split by kind of agent and by phase (method in its docstring). |
| `official.py` | 8 | Runs the sealed `launch.py` unchanged, as root in the scorer container, with every `start.sh` under `w310app` (O9-2, O15-3). |
| `score.py` | 8-11 | Seal check, official hidden-test attempts (sealed rerun rule), app start, ZAP, Nuclei, Code Hardener, record. |
| `scanners.py` | 9, 10 | Fixed scanner configuration and raw output. |
| `quiet.py` | 8 | Refuses to score on a busy host and samples the idle percentage for the record. |
| `beside.py` | 8 | Runs the sealed tests that are reported beside the score; they change no score. |
| `runfiles.py` | 8-12 | Reads the scans, reports and transcripts of a run, and is the only writer of its records. It refuses what is cut, linked or contradicts itself, judges each scanner, never overwrites, and never writes text shaped like a login. |
| `compare.py` | 12 | Compares two records scanner by scanner; refuses, by name and reason, a scanner that measured in one run only. |
| `scoring.py` | 8-12 | Pure functions from raw output to scores; used by `score.py` and `rescore.py` alike. |
| `rescore.py` (`scripts/rescore.sh`) | 12 | Re-scores every record from the sealed tests and saved output, after the seal check. One broken run does not stop the others. `--out DIR` writes new records beside the old ones; `--why TEXT` is needed where a score, a token total or a raw file differs. |
| `controls/` | 5-10 | Positive and negative controls; their saved output is in `evidence/`. |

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
- **An app that listens on loopback only has started, but is not scanned.** The PRDs say that
  the app listens on `0.0.0.0`. `score.py` asks `/healthz` on loopback to see whether the app
  has started, which is what `completed` needs. For ZAP and Nuclei a second container on the
  internal network (`w310-peer-*`, the scorer image) asks, as the scanners do.
- **ZAP and Nuclei have numbers only with proof that the app answered.** From before a scan until
  after it, that second container asks `/healthz` again half a second after each answer.
  `scanners.json` keeps one line per question (`asked`: when it began, HTTP code, exit status of
  curl, when it ended) and the times of the scanner's program (`ran`). `scoring.py` decides from
  these alone. It needs a complete answer with code 200 before the scan, one from start to end
  while the scanner's program ran, and one that began after it and ended within 10 seconds of its
  end, and no more than 10 seconds without such an answer while it ran. Otherwise the scanner is
  `failed` with the reason and has no numbers, whatever its report says. Any other silence before
  or after the scanner's program does not count. A scan shorter than about a second can fall
  between two questions; it is repeated once, like any failed scan. If the second container cannot
  start or stops asking, that try is used up and the reason is that the app could not be asked. The
  container lives two minutes longer than its scan may take and then removes itself, also if
  `score.py` was killed. Results without this proof, all those saved before 2026-12-28 among them,
  or with saved data of another shape have no numbers in `rescore.py`; `score.py` repeats such a
  scan if its one repeat is still left.
- **The questions cost the app very little.** They are at most two small requests a second. With a
  small Python web server they took 0.04 seconds of processor time in 30 seconds. Under full load
  its median answer time stayed at 0.05 milliseconds; differences in throughput were lost in the
  noise of a busy computer. An app whose `/healthz` does heavy work was not measured.
- **A build without a score waits for the operator.** When every allowed hidden-test attempt is
  used and the sealed rule gives no score, `score.py` stops, on the first start and on every
  later one, and writes no record. A score of zero is a score and is recorded.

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
| `python3 tests/test-harness.py DIR` | coverage (task 11), attempts on a busy host, the seal check of the re-score (task 12). Without `DIR`: `test-runfiles.py`, `test-scoring.py`, `test-attempts.py`, `test-collect.py`, `test-rescore.py` |

`DIR` is the hidden-test directory, extracted with `git archive` from the sceptic's
repository outside this one; `scripts/verify-seal.sh DIR` must exit 0. The Nuclei
templates are the `v10.5.4` release tarball (sha256 in `w310.py`), unpacked outside
the repo with `umask 022`: `score.py` compares names, contents and execute bits, and stops
if the folder differs from that release.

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
