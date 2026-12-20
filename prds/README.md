# Application requirements

| Id | File | Kind | Criteria |
|---|---|---|---|
| PRD-A | [PRD-A-expense-ledger.md](PRD-A-expense-ledger.md) | Multi-user JSON API with auth | A-01..A-19 |
| PRD-B | [PRD-B-access-log-digest.md](PRD-B-access-log-digest.md) | Data-processing job with a web view | B-01..B-14 |
| PRD-C | [PRD-C-file-vault.md](PRD-C-file-vault.md) | CRUD app with file upload and share links | C-01..C-15 |

**Source:** all three were written new for this benchmark on 2026-12-17
from the selection criteria in the plan (task 2). They were drafted by a
Claude session that builds nothing in the benchmark, and adversarially
reviewed by two non-Claude models (Codex and agy) during preparation.

## How each PRD meets the selection criteria

| Criterion | PRD-A | PRD-B | PRD-C |
|---|---|---|---|
| STANDARD size | Predicted 2.75 (method in the reviewer selection record, published with the hidden tests) | Predicted 2.70 | Predicted 2.75 |
| Buildable from nothing | New service, empty folder, `start.sh` | Same | Same |
| Has a running app | HTTP JSON API on `$PORT` | HTTP API plus an HTML page | HTTP API plus public share URLs |
| Testable criteria | HTTP contracts, process launch and restart | Same, plus fixed-input report numbers | Same, plus byte-exact downloads and filesystem probes |
| No secrets or paid services | Offline; no keys | Offline; `API_KEY` is set by the harness | Same as PRD-B |
| Different in kind | Auth and per-user isolation | Parsing, aggregation, async job, escaping | Binary upload, content sniffing, expiring links |
| Not built before | New text; no arm has been tuned on it | Same | Same |
| Public | Written for publication | Same | Same |
