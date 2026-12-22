# sealed/

This directory holds the **hash slot** for the hidden acceptance tests.
The tests themselves are never committed here or anywhere else in this
repository while the benchmark is open. Only their sha256 hashes are.

## What is in it

- `MANIFEST.sha256`: the slot. An empty slot says `# STATUS: UNSEALED` and
  lists nothing. After sealing it lists one `<sha256>  <path>` line per
  hidden-test file, plus a header with the file count and a tree hash (the
  sha256 of all the entry lines together).

`.gitignore` ignores everything else under `sealed/`, so a test file copied
in here by mistake is not committed.

## Who seals, and when

The **sceptic** seals. The sceptic is the person who writes the hidden
acceptance tests and picks the PRDs. Neither arm of the benchmark, and no
agent under test, ever sees the tests before scoring.

Sealing happens once, before the first benchmark run:

```sh
scripts/seal.sh /path/outside/the/repo/hidden-tests
git add sealed/MANIFEST.sha256 prds/
git commit -m "Seal hidden acceptance tests"
```

`seal.sh` refuses if the slot is already sealed. A seal is not rewritten.
If it has to be redone, restore the unsealed template from git history in
its own commit that says why, and treat every run made under the old seal
as void.

## Checking the seal

```sh
scripts/verify-seal.sh /path/outside/the/repo/hidden-tests
```

| Exit | Meaning |
|---|---|
| 0 | Sealed, and the directory matches the manifest exactly |
| 1 | Mismatch (a file changed, was added or removed, or the manifest was hand-edited) |
| 2 | The slot is still unsealed |

The scorers run `verify-seal.sh` before every scoring pass and stop on any
non-zero exit. To prove the seal predates the runs, the commit that first
sealed `MANIFEST.sha256` must come before every commit under `runs/`:

```sh
git log --format='%h %cI %s' -- sealed/MANIFEST.sha256 runs/
```
