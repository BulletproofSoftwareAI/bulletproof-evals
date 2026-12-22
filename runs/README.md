# runs/

One directory per benchmark run:

```
runs/
  schema/run-record.schema.json     the record format (JSON Schema 2020-12)
  <prd-id>/
    conductor/
      run-1/
        record.json                 the run record, valid against the schema
        scans/                      raw answers of tests and scanners; git-ignored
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
- `completion.completed` is `false` unless the agent stopped on its own,
  said the build was done, and the app starts with its documented command.
- Every human input after the single starting prompt goes in
  `human_interventions`, including permission answers and restarts.
- Raw answers stay on the operator's machine, unchanged: they can hold credentials or
  private text. `raw_files` in the record holds their SHA-256, so the operator can recompute
  every score and show that the files are the same. Others cannot recompute it from this repository.
- A scanner is `measured`, `nothing_to_measure` or `failed`, with the reason. Only the first has numbers.
- A record is never overwritten. `rescore.py --out` writes a new one; if a score differs, its
  `replaces` says what changed and why.

Validate the schema and its fixture with `python3 tests/test-schema.py`.
