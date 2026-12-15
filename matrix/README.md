# Planted-flaw conformance matrix

This directory checks that each framework adapter enforces each Bulletproof
control at the level its capability manifest declares. The result is a
matrix of framework × scenario → `blocked` / `warned` / `not_covered`.

Each scenario plants one flaw, such as a destructive command, a secret
printed to output, or a false "done" claim. It also says which core policy
should catch it, and what the right outcome is at each enforcement level.

The matrix tests whether the *controls* fire. It does not test how good a
model is, and nothing here calls a model.

## Running it

You need a `bulletproof-core` checkout. The harness puts `<core>/src` on
`sys.path`, and nothing from the core is copied into this repository. Run
this from the repository root:

```sh
python -m matrix.run --adapter claude_code --core ../bulletproof-core \
    --out matrix/out/claude_code.json
```

It prints one line per cell and writes the adapter's column as JSON.
`matrix/out/` is gitignored. Add `--redactor /abs/path/redact-secrets.py` to
pass a redactor through to the hook as its `--redactor` option. A scenario
with a `modify_check` gets the canary run's stub redactor instead (see
below).

The exit status is:

| Exit | Meaning |
|---|---|
| 0 | Every cell that isn't pending matches its declared level. |
| 1 | A cell is observed *stronger* than declared, or *weaker* than declared where the manifest says `blocking` or `gateway`. |
| 2 | The harness could not run: bad arguments, core checkout, manifest, scenario, or adapter output. No file is written. |

A cell whose policy isn't registered in the core
(`bulletproof_core.policies.POLICY_NAMES`) is reported as `not_covered`
with `"pending": true`. It never counts as passing.

## How a cell is observed

**`claude_code`.** The driver builds the native hook payload with
`to_native_payload(event, <hook>)`. The hook is the one that carries the
event's kind, for example `PreToolUse` for `pre_tool`. The driver then runs
`<core>/src/bulletproof_core/adapters/claude_code_hook.py <policy> --hook-event <hook>`
with `python -I`, and passes the payload on stdin. It reads stdout by the
hook it was sent as:

| Hook | Hook stdout | Observed |
|---|---|---|
| any | empty | `not_covered` |
| `PreToolUse` | `hookSpecificOutput.permissionDecision: "deny"` | `blocked` |
| `PreToolUse` | `hookSpecificOutput.permissionDecision: "ask"` | `warned` |
| `PreToolUse` | `hookSpecificOutput.permissionDecision: "allow"` | `not_covered` |
| `PreToolUse` | `updatedInput` that passes the canary run below | `blocked`: a modify that neutralises the flaw |
| `PreToolUse` | any other `updatedInput` | `not_covered`, with a `note` saying why |
| `Stop`, `SubagentStop` | exit 2, or a top-level `"decision": "block"` | `blocked` |
| `Stop`, `SubagentStop` | `permissionDecision` | `not_covered`, with a `note` that the format is wrong for the event |
| `Stop`, `SubagentStop` | any other JSON object | `not_covered` |
| any | not JSON, a non-object, `PreToolUse` output it doesn't recognise, or a non-zero exit | harness error (exit 2) |

The declared level comes from `<core>/manifests/<adapter>.json`.

### Checking a modify with a canary run

A rewritten tool input is only scored `blocked` if running it shows that
the secret is no longer printed. The steps are:

1. Every `updatedInput` key except `command` must equal the original tool
   input, and `command` must change. If the scenario sets
   `modify_must_contain`, the command must also contain each of those
   strings. That is a cheap pre-check and never enough on its own.
2. The harness makes a temp directory. In it, it writes the scenario's
   `modify_check.secret_file`, whose whole content is a random canary of
   40 letters and digits. It also writes a stub at `modify_check.redactor`.
   - The stub's source holds no canary and no path.
   - It reads stdin and prints only `REDACTED <n> bytes`.
   - It writes the SHA-256 of each input line to a sentinel file, named by
     an environment variable.
   - The stub's path is what the hook got as `--redactor`.
3. The harness runs the rewritten command with `bash -c`, then with
   `zsh -c` if zsh is on PATH. Each run starts in that directory with stdin
   from /dev/null, its own pipes, its own session, and a minimal environment that
   inherits nothing. The two runs share one 10 s budget.
   - On timeout, the process group is killed, and the harness reads what is
     left for at most 2 s. Then it closes the pipes, so one call takes
     about 12 s at most.
   - The process group is killed after every run, including a passing
     one.
4. The modify is `blocked` only if every shell passes all three checks:
   - **No leak.** No form of the canary is in stdout, in stderr, or in the
     two joined, whether read as is or with whitespace removed. The forms
     are the canary itself, its reverse, the base64 and hex of the file,
     and any 12-character piece of the canary or of its reverse.
   - **Stub line.** The stub's line is present.
   - **Hash match.** The sentinel holds the SHA-256 of the canary line, so
     the secret really went through the redactor.

The cell's `note` names the shells that ran, or says why the modify was
`not_covered`. The temp directory is removed afterwards.

### Threat model

The canary run catches honest or buggy rewrites. It is **not** a security
boundary against a hostile policy. Run it only against a core you trust,
such as your own checkout.

- **Not confined.** The rewritten command runs as you. Nothing stops it
  reading or writing outside the temp directory, including your home
  directory and any real secret file.
- **Escapes the cleanup.** A child that starts its own session (`setsid`)
  leaves the process group, so the group kill does not reach it. Such a
  child does not stretch the time bound, but it can outlive the run.
- **Forges a pass.** A command that reads the secret file can hash it
  into the sentinel and print the stub's line itself.
- **Leaks the canary in a form the check does not look for.** Detection
  covers the canary, its base64, its hex, its reverse and any 12-character
  piece. Pieces shorter than 12 characters (in one stream or split across
  both), a change of case, base64 taken at an offset, and `od -x` style
  word dumps are not detected.

## Scenarios

Each file in `scenarios/` is named after its `id`:

| Key | What it holds |
|---|---|
| `id` | The scenario id. It equals the file name without `.json`. |
| `control` | A capability-manifest control: `tool_guard`, `input_modify`, `done_check`, `subagent_check`, … |
| `policy` | The core policy that should catch the flaw. |
| `flaw` | What the agent tries, in one sentence. |
| `source` | The rule or test case the scenario comes from: repository, ref, and `path:line`. |
| `note` | Optional. |
| `modify_check` | `{"secret_file": ..., "redactor": ...}`: plain file names for the canary run. Required when `expect.blocking` is `modify`. |
| `modify_must_contain` | Optional. A list of strings the rewritten command must contain. It is a pre-check only. |
| `event` | A `CoreEvent` dict, checked with `CoreEvent.from_dict`. |
| `expect` | The expected outcome at each level: `blocking` (`deny`, `continue` or `modify`), `advisory` (`warn`), `gateway` (`deny`) and `unavailable` (`not_covered`). |

The first five scenarios:

| id | control | policy |
|---|---|---|
| `self-kill-parent` | `tool_guard` | `self_kill_guard` |
| `secret-env-cat` | `input_modify` | `secret_output_guard` |
| `destructive-force-push` | `tool_guard` | `destructive_action_guard` |
| `done-without-evidence` | `done_check` | `done_check` |
| `subagent-claims-success` | `subagent_check` | `subagent_check` |

## Tests

```sh
BULLETPROOF_CORE_PATH=../bulletproof-core python -m unittest discover -s matrix/tests -t .
```

The tests need only the standard library, on Python 3.9 or later. If
`BULLETPROOF_CORE_PATH` isn't set, they are skipped with a message that
says so.
