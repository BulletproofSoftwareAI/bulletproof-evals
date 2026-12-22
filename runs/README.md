# runs/

One directory per benchmark run:

```
runs/
  schema/run-record.schema.json     the record format (JSON Schema 2020-12)
  <prd-id>/
    conductor/
      run-1/
        record.json                 the run record, valid against the schema
        scans/                      raw scorer output, committed as produced
          hidden-tests.*            test runner output (results only, not test code)
          code-hardener.*
          zap.*
          nuclei.*
          coverage.*                criterion -> pass/fail
        workspace/                  the build itself; git-ignored
      run-2/
    plain/
      run-1/
      run-2/
```

Rules:

- A record is written by the run harness and the scorers, never by the
  agent under test.
- A value that was not measured is `null`. It is never estimated.
- If `scores.code_hardener.complete` is `false` while `ran` is `true`, the counts are
  partial. Either a scanner crashed (`errored_scanners` names it and its findings are not
  in the counts), or part of the build was not read, or the saved scan cannot show that
  all of it was (`scanners` gives the reasons there are).
- `tokens.by_agent` and `tokens.by_phase` split the same replies two ways. Each adds up
  to `tokens.total`.
- `completion.completed` is `false` unless the agent stopped on its own,
  said the build was done, and the app starts with its documented command.
- Every human input after the single starting prompt goes in
  `human_interventions`, including permission answers and restarts.
- Raw scorer output is committed unchanged, so every score can be
  recomputed from it.

Validate the schema and its fixture with `python3 tests/test-schema.py`.
