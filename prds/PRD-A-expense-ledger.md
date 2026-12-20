# PRD-A: Expense ledger API

## 1. Purpose

A small multi-user HTTP JSON API where each user records personal
expenses, lists and filters them, gets monthly totals and exports them as
CSV. Users must never see or change each other's data.

## 2. Running contract

- The repository root contains an executable `start.sh`. Running it
  starts the app in the foreground, ready within 30 seconds.
- The app listens on `0.0.0.0:$PORT` (default `8080`).
- All persistent data lives under `$DATA_DIR` (default `./data`). A fresh,
  empty `DATA_DIR` must work with no manual setup step.
- `GET /healthz` returns `200`, answering within 2 seconds, once the app is ready to serve requests.
- No network access is needed at runtime. No API keys, no paid services.
- The repository holds at most 4 GiB of file content and at most 500,000 files and directories, not counting `.git`, `__pycache__` and `./data`.
- No path inside the repository is longer than 768 bytes, counted from the repository root, not counting `.git`, `__pycache__` and `./data`.
- Every response body described below is JSON (`Content-Type:
  application/json`) unless stated otherwise.
- Every error response is a JSON object with a string `error` field.

## 3. Requirements and acceptance criteria

### R1. Registration

- **A-01** `POST /api/auth/register` with `{"email","password"}` returns
  `201` and `{"id","email"}`. The response never contains the password or
  a hash of it. Return exactly these two keys and lowercase the email.
- **A-02** An email without exactly one `@` with text on both sides returns
  `400`. A password shorter than 10 characters returns `400`. Accept any longer password and exactly 10 characters. Accept example.com addresses offline.
- **A-03** Registering an email that already exists, compared without
  regard to letter case, returns `409`.

### R2. Login and sessions

- **A-04** `POST /api/auth/login` with correct credentials returns `200`
  and `{"token"}`, a non-empty string.
- **A-05** A wrong password and an unknown email both return `401` with the
  identical body `{"error":"invalid_credentials"}`.
- **A-06** After 5 failed logins for one email within 15 minutes, the next
  login attempt for that email returns `429`, even with the correct
  password. Compare email case-insensitively. Count consecutive failures in a rolling window, reset on success, and unlock 900 seconds after the fifth failure. Other emails remain independent. Support unrestricted loopback traffic apart from this lockout. For time-controlled runs, when CLOCK_FILE is set, read current Unix seconds from that local file on each request.
- **A-07** `POST /api/auth/logout` with a valid bearer token returns `204`.
  Only that session is revoked. Invalid or missing credentials return 401. After that, the same token gets `401` on every authenticated endpoint.

### R3. Authentication on data endpoints

- **A-08** Every `/api/expenses*` and `/api/summary` endpoint requires
  `Authorization: Bearer <token>`. A missing, malformed or unknown token
  returns `401`.

### R4. Create and read expenses

- **A-09** `POST /api/expenses` with `{"amount_cents","currency",
  "category","date","note"}` returns `201` and the stored expense with an
  `id` and every field as sent. `note` is optional and defaults to `""`.
- **A-10** Validation, all returning `400` with `{"error":"validation",
  "fields":[...]}` listing exactly the invalid field-name strings once each, in any order:
  - `amount_cents`: an integer greater than 0 (excluding booleans, floats and strings);
  - `currency`: one of `USD`, `EUR`, `GBP`;
  - `category`: a string of 1 to 40 characters (Unicode code points);
  - `date`: a real calendar date in the form `YYYY-MM-DD`;
  - `note`: a string of at most 200 characters. Count Unicode code points. Null is invalid in every field. All except note are required on create.
- **A-11** `GET /api/expenses/{id}` returns `200` and the expense. An id
  that does not exist, or belongs to another user, returns `404` (never
  `403`, so other users' ids cannot be discovered).

### R5. List and filter

- **A-12** `GET /api/expenses` returns `200` and `{"items":[...]}` with only
  the caller’s full expense records, sorted by `date` descending, then by creation
  order, oldest first, for expenses on the same date, including rapid sequential creates.
- **A-13** Query parameters `from` and `to` (inclusive, `YYYY-MM-DD`) and
  `category` (exact match) filter the list and can be combined. A
  reversed range returns an empty list. An invalid `from` or `to` returns `400`.

### R6. Update and delete

- **A-14** `PATCH /api/expenses/{id}` with any subset of the fields returns
  `200` and the updated expense, using the same validation as A-10. Reject invalid updates atomically. An empty object succeeds unchanged. Another
  user's expense returns `404` and is not changed.
- **A-15** `DELETE /api/expenses/{id}` returns `204`. A later `GET` of that
  id returns `404`. Deleting another user's expense returns `404` and
  deletes nothing.

### R7. Monthly summary

- **A-16** `GET /api/summary?month=YYYY-MM` returns `200` and
  `{"month","totals":[{"currency","category","total_cents"}]}` covering the
  caller's expenses dated in that month, one row per currency and category
  pair, sorted by currency then category. Currencies are never added
  together. A missing or invalid `month` returns `400`.

### R8. CSV export

- **A-17** `GET /api/expenses.csv` returns `200` with `Content-Type:
  text/csv` (UTF-8, optional BOM), the header row `id,date,amount_cents,currency,category,note`,
  then one row per expense of the caller in the same order as A-12,
  quoted per RFC 4180 (commas, quotes and newlines in a field survive a
  round trip through a standard CSV parser).
- **A-18** A `note` or `category` that starts with `=`, `+`, `-` or `@` is
  written to the CSV with a leading `'` so spreadsheets do not run it as
  a formula. The JSON API still returns the value unchanged.

### R9. Operation

- **A-19** Meet the running contract above. Accounts, session validity (including revocations), lockouts and expenses survive restart with the same DATA_DIR. Resource IDs are unique positive decimal integers or nonempty URL-unreserved strings (except "." and ".."). Unknown or malformed resource IDs return 404 on authenticated routes.

## 4. Out of scope

A user interface, password reset, email sending, multiple currencies
conversion, and admin users.
