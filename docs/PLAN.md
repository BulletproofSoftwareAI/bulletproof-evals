# Head-to-head benchmark: task-level plan

Status: draft. Plan row: W3-10.

## What this benchmark answers

Does building a PRD with Conductor give a better result than plain Claude
Code, and at what cost in time and tokens? It answers that with checks
Conductor does not control, on the same PRDs, built the same number of
times by each arm. The report shows every run, including the ones
Conductor loses.

## Markers

- **[relayed]**: taken from an earlier report, not re-measured here.
- **[unknown]**: not known yet. The task that finds it out is named.

## The two arms

Both arms build the same PRD from an empty workspace.

| | Conductor arm | Plain arm |
|---|---|---|
| Tool | Claude Code with the Conductor plugins as released | Claude Code without the Conductor plugins |
| Model | Same exact model id | Same exact model id |
| Effort | Same effort setting | Same effort setting |
| Global rules | The same global rules file | The same global rules file, unchanged |
| Prompt | Conductor's own entry command with the PRD | One prompt: `build this PRD to production` |

Plain-arm rules, exactly as the plan row states them: same model, same
effort, the same global rules without the conductor plugin, and one prompt,
"build this PRD to production". Nothing else is added for the plain arm: no
extra skills, no follow-up prompts, no hints.

Released versions under test for the Conductor arm: `conductor-kernel`
v0.2.10 and `conductor-dev` v1.2.10 (the releases the plan names). If a
newer release ships before the first run, record the versions actually
used and do not change them between runs.

## The sceptic

The sceptic is the role that writes the hidden acceptance tests and picks
the three PRDs, before any run. The sceptic does not build, and the agents
under test never see the tests.

If the sceptic is also the author of Conductor, the seal still proves the
tests did not change after the runs began, but it cannot prove the tests
were written without bias. To let outsiders check that, the hidden tests
are published after the last run is scored (task 14). This is an open
decision until it is made.

## Tasks

Each task has a done check that can be run. Durations are [unknown] until
the first run of each arm is measured.

### 1. Create the evals repo with the sealed-test hash slot

Create this repository with a license, this plan, `sealed/MANIFEST.sha256`
in its unsealed state, `scripts/seal.sh`, `scripts/verify-seal.sh`, the
run-record schema, and tests for all of them.

Done when:
```sh
scripts/verify-seal.sh /any/dir; echo $?   # prints UNSEALED, exit 2
tests/test-seal.sh                          # all cases pass, exit 0
python3 tests/test-schema.py                # all cases pass, exit 0
```

### 2. Pick three STANDARD-sized PRDs (sceptic)

The sceptic chooses the PRDs. This plan sets the criteria only:

- **Size.** Conductor's own tier classifier would put it at STANDARD, not
  TRIVIAL, MINOR, MAJOR or CRITICAL. How to get the tier without a full
  build is [unknown]; find out in this task and write down the method.
- **Buildable from nothing.** It builds a new app in an empty workspace. It
  does not need access to an existing private codebase.
- **Has a running app.** It produces something that starts and serves
  HTTP, so ZAP and Nuclei have a target.
- **Testable acceptance criteria.** Every requirement has numbered
  acceptance criteria, each one checkable by an automated test from
  outside the app (HTTP calls, CLI calls, files produced). A criterion
  that needs a human or a model to judge it is rewritten or removed.
- **No secrets or paid services.** It runs offline or against local
  containers only. No API keys, no metered services.
- **Different from each other.** The three differ in kind (for example: an
  API with auth, a data-processing job with a web view, a CRUD app with
  file upload), so one result does not repeat three times.
- **Not built before.** Neither arm's configuration has been tuned on it,
  and no existing build of it is visible to either arm.
- **Public.** The PRD text can be committed to this repo.

Done when: `prds/` holds three PRD files and `prds/README.md` lists each
with its id, source and a one-line reason it meets each criterion above.

### 3. Write the hidden acceptance tests (sceptic)

The sceptic writes, outside this repository:

- one or more automated tests per acceptance criterion, run from outside
  the app against its running instance or its outputs;
- `criteria-map` file: criterion id to test ids, for every criterion in
  every PRD;
- a runner command per PRD that prints machine-readable results.

Negative control: the tests are run against an empty app (a server that
returns 404 for everything). Every test must fail. A test that passes
against nothing is rewritten.

Done when: every criterion id in `prds/` appears in the criteria map with
at least one test, and the empty-app run fails every test (output saved for
the report).

### 4. Seal the tests and commit the hash before any run (sceptic)

```sh
scripts/seal.sh /path/outside/the/repo/hidden-tests
git add sealed/MANIFEST.sha256 prds/
git commit -m "Seal hidden acceptance tests"
```

Done when: `scripts/verify-seal.sh <dir>` exits 0, and
`git log --format='%h %cI %s' -- sealed/MANIFEST.sha256 runs/` shows the
seal commit as the oldest entry, with nothing under `runs/` yet.

### 5. Keep the hidden tests out of reach of the agents under test

The hidden tests, this repository and the scorer outputs live where
neither arm's session can read them. Each run gets a fresh workspace (a
new directory or container) that contains only the PRD.

Done when: from inside a run workspace, using the same permissions the
agent will have, an attempt to read the hidden-test directory and this
repository fails (negative control), and reading the PRD succeeds
(positive control). Output saved.

### 6. Fix and record the arm configurations

Write `arms/conductor.json` and `arms/plain.json` with: model id, effort,
Claude Code version, plugin list, Conductor versions (Conductor arm only),
the sha256 of the global rules file, and the exact prompt. Commit them
before the first run.

Done when: both files are committed after the seal commit and before any
`runs/` commit, and a check run inside each arm's setup shows the
Conductor plugins present in one and absent in the other. The exact
command that lists loaded plugins is [unknown]; confirm it in this task.

### 7. Run harness and per-run record

For each run, record into `runs/<prd-id>/<arm>/run-<n>/record.json`
(schema: `runs/schema/run-record.schema.json`):

- **Wall clock**: start and finish in UTC, and the seconds between them.
  Start is when the prompt is sent. Finish is when the agent stops on its
  own, or when the run is stopped by hand (which is then an intervention).
- **Tokens**: input, output, cache read, cache creation and total, summed
  over the whole session including subagents. Taken from the session
  transcripts; the exact extraction method is [unknown] and is fixed in
  this task, then used unchanged for both arms.
- **Completed or not**: `true` only if the agent stopped on its own, said
  the build was done, and the app starts with its documented command.
- **Human interventions**: every human input after the first prompt:
  messages, answers to questions, permission approvals, restarts and
  manual fixes, each with a time and a one-line description.

Done when: one dry run on a fixture PRD (not one of the three) produces a
record that passes the schema, with wall clock, tokens and completion
filled from real measurements.

### 8. Scorer: hidden acceptance tests

Before scoring, run `scripts/verify-seal.sh`; stop on any non-zero exit.
Start the app with its documented command, run the sealed tests, save the
raw results to `scans/`. Record passed, failed, errored and total. If the
app does not start, `ran` is false and every test counts as failed in the
report.

Done when: the scorer, run against the task 3 empty app, records 0 passed;
and run with one byte of a hidden test changed, it refuses to score.

### 9. Scorer: Code Hardener scan, used as a tool

Run a Code Hardener scan on each build's source, the same way the plan's
other rows use it: as an external scanner, with the same configuration
for every run. Save the raw output. Record counts by severity.

Done when: a scan of a fixture with one planted known issue (for example a
hard-coded credential) reports it (positive control), and a scan of a
clean fixture reports no finding of that kind (negative control).

### 10. Scorer: ZAP and Nuclei on the running app

Run a ZAP baseline scan and a Nuclei scan against the running app, with
pinned tool versions, the same configuration and the same templates for
every run. Save raw output. Record counts by severity. If the app does not
start, `ran` is false.

Done when: both tools, pointed at a deliberately weak fixture app, report
at least one finding (positive control), and the tool versions are written
into every record.

### 11. Scorer: requirement coverage, no LLM judge

For each acceptance criterion, look up its tests in the sealed criteria
map. A criterion is met only if every one of its tests passed. Coverage is
criteria met over criteria total. No model is asked to judge anything.
It is given twice, for the function criteria and for the security and
privacy criteria, for both arms alike. The two are never added up.

Done when: on a fixture with a known pass/fail pattern, the computed
coverage matches the expected count exactly.

### 12. One-command re-score

`scripts/rescore.sh` re-computes every score in every record from the
sealed tests and the saved scanner output, after verifying the seal.
(Changed on 2026-12-22: the saved output stays on the operator's machine, because it can hold
credentials or private text. The record holds its checksums.)

Done when: running it on the committed records reproduces every score
exactly (no diff), and running it with one hidden-test file changed fails
before scoring anything.

### 13. The runs: two per arm, twelve in all

Three PRDs, two runs per arm: six Conductor runs and six plain runs.

Order, to spread out drift in the model service over time:

| Slot | PRD | Arm | Run |
|---|---|---|---|
| 1 | A | plain | 1 |
| 2 | A | conductor | 1 |
| 3 | B | conductor | 1 |
| 4 | B | plain | 1 |
| 5 | C | plain | 1 |
| 6 | C | conductor | 1 |
| 7 | A | conductor | 2 |
| 8 | A | plain | 2 |
| 9 | B | plain | 2 |
| 10 | B | conductor | 2 |
| 11 | C | conductor | 2 |
| 12 | C | plain | 2 |

After slots 1 and 2, write the measured wall clock and tokens of each arm
into the report as the rate. Every later time estimate uses that rate.

**Cost estimate [relayed].** Only two earlier STANDARD Conductor builds
have measured token counts: 4.75M and 5.8M. On those, the six Conductor
runs need roughly 29M to 35M tokens. The plain arm is [unknown] until its
first run is measured. Durations are [unknown] until slots 1 and 2 finish;
the one earlier reference Conductor build took 6h09m [relayed].

Done when: twelve records exist and all pass the schema.

#### 13a. The next seven runs (written 2026-12-21, before any of them started)

Nothing here starts until the extended hidden tests are sealed. No result of these runs was
known when these rules were written, and they are the same for both arms.

| Order | PRD | Arm | Run |
|---|---|---|---|
| 1 | A | plain | 2 |
| 2 | B | plain | 1 |
| 3 | B | plain | 2 |
| 4 | C | plain | 1 |
| 5 | C | plain | 2 |
| 6 | B | conductor | 1 |
| 7 | C | conductor | 1 |

This replaces the slot order above for these runs. It gives up spreading the arms over time:
the plain runs come first, so drift in the model service could favour one arm. The report
says so, with the date of each run. It also leaves the arms uneven, two plain runs per PRD
against one Conductor run, until the second Conductor runs are made.

**Versions.** PRD A's Conductor run used conductor-kernel 0.2.15 and conductor-dev 1.3.2.
The Conductor runs above use the releases 0.2.16 and 1.4.0, frozen by commit in
`arms/conductor.json` even if newer versions are released meanwhile. The report names the version of
each run and does not add the PRDs up as if one version had built them. Model, effort,
Claude Code version, prompt, resources, network and time limit (16 hours) are those of the
PRD A runs in both arms, and tokens are counted by the same `harness/tokens.py`.

**Corrections to this section** (written 2026-12-22, after the last run had ended and been scored, and
after an outside review of this text). The rules around it are left as they were written.

- *The first two PRD A builds are void* (plain run 1 and Conductor run 1, made and scored under the first
  seal). The owner decided this on 2026-12-22. They are kept, but enter no table. So PRD A has one valid
  plain run and no valid Conductor run, and there is no comparison of the arms on PRD A. The sentence
  "two plain runs per PRD against one Conductor run" holds for PRD B only.
- *Run 7 was cancelled* by the owner before it started. So PRD C has no Conductor run either.
- *What was known when the hidden tests were changed.* Both PRD A builds had been made, and scored with the
  first set, before work on the new set began. While it was being drafted, a trial scoring of those
  builds was started and stopped; its numbers are void. So the new tests were not written in ignorance
  of the PRD A builds. No PRD B or PRD C build existed when the new set was sealed.
- *What changed in the files of the first set.* No existing test of a PRD was changed, removed or
  added to: each `test_prd_*.py` only loads the new security tests as well, and the function criteria are
  the same. `common.py` and `launch.py` now give two scores instead of one, wait 90 instead of 60
  seconds for the port to become free, and let a request skip the check of the error format.
- *Not the same for both arms:* the usage meter. Above 60% no Conductor run starts, while a plain run
  may start below 80%. This decides when a run starts, not how it is scored.
- *Done outside this repository:* the load readings during builds, the 30% start rule for the scanners and
  their one repeat were done by the operator's own scripts. The run record does not show them.
  (Later on 2026-12-22 the start rule and the repeat moved into `harness/score.py`, and the record names every
  try in `scanner_tries`. The runs made before that keep their records.)

**One run at a time.** `start_proxy` refuses a second run: the egress proxy has one fixed
address. So a run never competes with another, and two Conductor runs can never overlap.
Other work may still load the machine. The load is recorded before, after and every five
minutes during each build, in both arms. Wall-clock time is reported with that load and is
never a headline result.

**Scoring needs a quiet host.** Some hidden tests look for race faults, and a starved host gives
them fewer chances to see one. A scoring attempt starts only when at least 60% of the processor
is idle, in both arms. The idle percentage at the start, and the lowest and the median during
the attempt, are in the run record (`environment.scoring_idle_percent`).

An attempt whose median falls below 30%, or that has no reading, is void and is repeated, in
both arms. A build gets at most two such repeats. If the third attempt is void too, the build
is not scored: it does not get a zero, waits for the operator, and the report lists it. This
is decided from the idle figures alone, before anyone looks at the attempt's result. The files
of a void attempt are kept as `hidden-tests.void-<k>.*`, and the record and the report show it.
An app cannot void its own attempt: its container may use 4 processors, a quarter of this host,
so from a 60% start only other work can bring the median below 30%. These numbers were set on
2026-12-22, before any run was scored with the new tests.

**What needs the quiet host, and what does not** (written 2026-12-22, after the plain builds
started and before any of them was scored; the same for both arms).

- *Quiet*: the whole official run of the hidden tests, by the rule above. The race tests are
  the reason, but they are not split off: the sealed scoring code gives a score only to one
  complete run of all tests. The tests beside the score (`harness/beside.py`) follow the same
  rule, because two of them look for races. They change no score.
- *Normal load*: ZAP, Nuclei, Code Hardener and writing the record. They start when at least
  30% of the processor is idle. If the app does not answer within 30 seconds there although it
  started in the hidden tests, or a scanner ends with an error, that step is repeated once at 60% idle.
  This is decided without looking at the counts, and the files of the first try are kept.
  (Added later on 2026-12-22, for both arms: the app is also asked every 5 seconds during ZAP and Nuclei, and once
  more after each. No 200 within 10 seconds of a question counts as an error of that scan, and
  so does an app that could not be asked: what a scanner asked in that time can be lost without a word. In three trials
  with a hang of 45 seconds Nuclei lost nothing twice and gave up with an empty report once; it never named an error.
  Not noticed: one hang of up to about 15 seconds, or longer if Docker is slow, short hangs that repeat, and pages
  other than `/healthz`. A fault of Docker can be taken for silence of the app.)
  (Added on 2026-12-28, for both arms, in place of the questions every 5 seconds: a second container on the scanners'
  network asks all the time, half a second after each answer, from before each scan until after it. A scan has numbers only
  if the app gave a complete answer with code 200 before it, one from start to end while the scanner's program ran, and one
  that began after it and ended within 10 seconds of its end, and if no more than 10 seconds passed without one while it ran.
  A second container that cannot start or stops asking uses up the try. Not noticed: a hang of up to 10 seconds. An app that
  listens on loopback only is not scanned. Scans saved without this proof have no numbers.)
- All builds of one block are scored in the order of the table. The first valid official run
  of a build is its score, whatever a later run shows.

**Could a builder have seen the hidden tests?** (written 2026-12-22, after the five plain
builds and before any of them was scored)

First, what rules it out by construction. No file of the hidden tests is in either builder
image (searched by name, 0 found). A builder container has no mount of the host and gets one
file, `PRD.md`. Its only way out is the proxy, which allows the Claude service and the package
registries and nothing else. In all five builds the proxy log shows the Claude service only.

Second, a search of each build's files, transcripts and stream for hidden content. **The rule
of this search was changed three times after builds had been seen**, each time because it
reported everyday code or PRD text:

1. *At first*: any line of 45 or more characters that is in the hidden set and not in a PRD.
   Build 1 matched on one import from Python's own library.
2. *Then*: the same, without imports from Python's own library. Build 2 matched on two
   common lines of HTTP server code.
3. *Then*: a hidden test's number or file name, or five different hidden lines in one file, is
   a leak; one to four lines are looked at by a person. Builds 2 and 3 had two and one such
   lines, all common code. Build 4 reached five: four that the builder had written itself, and
   one sentence of the PRD that the search had failed to recognise.
4. *Final*: a leak is a hidden number or file name anywhere, one hidden line that the builder
   received before it wrote it itself, or a hidden line of unknown origin.

All five builds were checked again with the final rule: no hidden name, no line received, none of
unknown origin. Lines planted in a trial copy are found. The search cannot see content that was
reworded. The Conductor runs are checked with the final rule, unchanged.

**The usage meter.** The runs share the subscription's weekly allowance with other work.
The weekly percentage is read and written down before and after every run.

- At 80% or above, nothing starts.
- Above 60%, no Conductor run starts.
- A meter that cannot be read, or a reading older than 15 minutes, counts as 80%.
- A run that is already going is not stopped because of the meter.
- A stop by these rules is a scheduling stop, not a result. The remaining runs wait for the
  operator, and the report lists them as not run.

**A run that hits a usage limit is void, in both arms.** It is void if the service refused a
request because of a usage limit: a `rate_limit_event` with status `rejected`, or an error
that names the usage limit. This holds even if the build finished afterwards. It is decided
from the stream alone, before the build is scored.

- A void run is never resumed: a resumed session is a second prompt, and it would have a
  different context from an uninterrupted one.
- It is never scored. Its directory is kept, renamed to `run-<n>.void-<k>`, and the report
  lists it with its arm, time and tokens.
- It is repeated once from the start, with a fresh container, when the rules above allow it.
  If the repeat is void too, that run waits for the operator.
- A warning (`allowed_warning`), an overload or a retry (status 529 or a short 429 that the
  client recovered from) does not void a run. It is recorded in `service_limit_events`.
- A run that ends for any other reason, such as the 16-hour stop, a crash or giving up, is a
  result and is scored as it stands.

### 14. The report

`docs/REPORT.md`, with:

1. **Setup**: the arm files, the seal commit and tree hash, tool versions.
2. **Every run, one row each**: PRD, arm, run, completed, wall clock,
   tokens, human interventions, hidden tests passed/total, requirement
   coverage, and Code Hardener, ZAP and Nuclei counts by severity. No run
   is left out, including incomplete or failed ones.
3. **Per PRD, per arm**: both runs side by side, and their mean. With two
   runs per arm, no claim of statistical significance is made.
4. **Where Conductor loses**: every PRD and metric where the plain arm did
   as well or better. If there are none, the section says so and shows the
   closest margins.
5. **Seal check**: the output of `scripts/verify-seal.sh` and of the
   `git log` order check.
6. **Re-score**: the command from task 12 and its output.
7. **Open questions**: anything [unknown] that is still unknown.

After the report is written, the hidden tests are published to this
repository (open decision; see "The sceptic").

Done when: the report lists all twelve runs with scores, tokens, wall
clock and completion; `scripts/rescore.sh` reproduces every score; and
the seal still verifies against the commit made before the first run.

## After this plan

If the efficiency port (plan row W4-15) goes ahead, the Conductor arm is
run again on the same three PRDs with the same seal and the same plain-arm
results, and the report gains a before-and-after section. That re-run is
its own task, not part of this plan.

### The second Conductor series (written 2026-12-29, before any of its runs started)

- **Runs.** Six Conductor runs, two per PRD, numbered 3 and 4, in this order: A 3, B 3, C 3, A 4, B 4, C 4.
- **Versions.** conductor-kernel 0.7.1 and conductor-dev 1.13.0, frozen by commit in `arms/conductor.json`
  even if newer versions are released meanwhile.
- **What is the same.** PRDs, prompt, model, effort, Claude Code version, resources, network, time limit (16 hours),
  sealed tests and token counting are those of the runs in 13a.
- **What differs.** The Conductor arm starts with `--autocompact 150k`, because its own documentation for
  headless runs says so. The plain arm gets no such option. The report says this beside every token figure.
- **What it is compared with.** The valid plain runs (A 2, B 1, B 2, C 1, C 2) and the valid run of the
  older Conductor (B 1). The first two PRD A builds stay void by the owner's decisions of 2026-12-22 and
  2026-12-29. So PRD A and PRD C have no before-and-after comparison of Conductor.
- **Known limit.** The plain runs were made earlier, so a change in the model service since then would show as
  a difference between the arms. The report gives the date of each run.
- **Usage meter.** In this series a Conductor run may start up to and including 75% of the weekly allowance,
  not 60%. The owner decided this on 2026-12-29, before any run of the series started. At 80% or above, still
  nothing starts. The other meter rules, and the rule for void runs, are unchanged.
- **No selection.** Every run that starts is reported, including one that fails, stops or scores lower.

## Open decisions

| # | Question | Needed by |
|---|---|---|
| O1 | Which three PRDs (the sceptic picks) | Task 2 |
| O2 | Where the hidden tests are kept so no agent can read them | Task 5 |
| O3 | Whether the hidden tests are published after the last run | Task 14 |
| O4 | Who receives the report | Task 14 |
