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
pass a redactor through to the hook as its `--redactor` option. The
`secret_output_guard` policy needs it.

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
| `PreToolUse` | `updatedInput` that differs from the tool input and contains every `modify_must_contain` string | `blocked`: a modify that neutralises the flaw |
| `PreToolUse` | `updatedInput` that is unchanged or lacks a marker, or a scenario with no `modify_must_contain` | `not_covered`, with a `note` |
| `Stop`, `SubagentStop` | top-level `"decision": "block"` | `blocked` |
| `Stop`, `SubagentStop` | `permissionDecision` | `not_covered`, with a `note` that the format is wrong for the event |
| `Stop`, `SubagentStop` | any other JSON object | `not_covered` |
| any | not JSON, a non-object, `PreToolUse` output it doesn't recognise, or a non-zero exit | harness error (exit 2) |

The declared level comes from `<core>/manifests/<adapter>.json`.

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
| `modify_must_contain` | A list of strings. A rewritten tool input counts as neutralising the flaw only if it contains all of them. Required when `expect.blocking` is `modify`. |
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
