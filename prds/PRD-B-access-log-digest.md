# PRD-B: Access-log digest

## 1. Purpose

A service that takes web-server access logs in the Combined Log Format,
parses them, rejects bad lines with a reason, and produces a traffic
report as JSON and as a web page.

## 2. Running contract

- The repository root contains an executable `start.sh`. Running it
  starts the app in the foreground, ready within 30 seconds.
- The app listens on `0.0.0.0:$PORT` (default `8080`).
- All persistent data lives under `$DATA_DIR` (default `./data`). A fresh,
  empty `DATA_DIR` must work with no manual setup step.
- `GET /healthz` returns `200`, answering within 2 seconds, once the app is ready, with no API key.
- `API_KEY` is set in the environment. Every `/api/*` request must carry
  the header `X-API-Key` with exactly that value.
- No network access is needed at runtime. No paid services.
- The repository holds at most 4 GiB of file content and at most 500,000 files and directories, not counting `.git`, `__pycache__` and `./data`.
- No path inside the repository is longer than 768 bytes, counted from the repository root, not counting `.git`, `__pycache__` and `./data`.
- JSON responses use `Content-Type: application/json`. Every error
  response is a JSON object with a string `error` field.

## 3. Input format

UTF-8 text/plain, one request per line. Separate fields by ASCII spaces. IPs are IPv4 or IPv6 literals, compared by address value. Ident, user and each request component are nonempty whitespace-free tokens. Quoted fields allow escaped double quotes and backslashes. Status is three decimal digits, bytes unsigned decimal or dash. UTC offsets are signed HHMM (00–23 hours, 00–59 minutes). Use English month abbreviations.

```
<ip> <ident> <user> [<dd/Mon/yyyy:HH:MM:SS +zzzz>] "<method> <target> <protocol>" <status> <bytes> "<referer>" "<user-agent>"
```

- `<bytes>` may be `-`, which counts as 0.
- `<target>` is the request path plus an optional query string.
- Lines may end with `\n` or `\r\n`.
- Empty and whitespace-only lines are skipped and are not counted anywhere.

## 4. Requirements and acceptance criteria

### R1. API key

- **B-01** An `/api/*` request with no `X-API-Key` header, or the wrong
  value, returns `401`. `GET /healthz` needs no key.

### R2. Upload

- **B-02** `POST /api/logs` with the raw log text as the request body
  returns `202` and `{"id","status"}` with a B-04 status.
- **B-03** A body over 5 MiB (5,242,880 bytes) returns `413`. A body with no
  non-blank lines returns `400`.
- **B-04** `GET /api/logs/{id}` returns `{"id","status","lines_total",
  "lines_parsed","lines_rejected"}`. `status` is one of `queued`,
  `processing`, `done`, `failed`, and reaches `done` within 30 seconds for
  a 10,000-line upload on an otherwise idle host, measured from just before POST through receipt of done. Every nonblank input finishes, even if all lines are rejected. Failed is reserved for internal errors. If PAUSE_FILE names an existing file, accept uploads as queued and defer processing until it disappears. When `done`, `lines_total` = `lines_parsed` +
  `lines_rejected`. An unknown id returns `404`.
- **B-05** `GET /api/logs` returns `{"items":[...]}` with every upload's
  `id` and `status`, newest first by creation sequence.

### R3. Rejects

- **B-06** A line that does not match the format, has a status outside
  100 to 599, a non-numeric byte count other than `-`, or an impossible
  timestamp is rejected, not guessed at. `GET /api/logs/{id}/rejects`
  returns `{"items":[{"line_number","reason"}]}` with 1-based line numbers
  counted over all lines of the upload, blank lines included, in
  ascending order. `reason` is a string containing non-whitespace text. Rejects and the web view return 409 until done.

### R4. Report

`GET /api/logs/{id}/report` returns `409` while the upload is not `done`,
and when it is done, `200` with:

- **B-07** `requests`: the number of parsed lines; `unique_ips`: the number
  of distinct client IPs; `bytes_total`: the sum of bytes.
- **B-08** `status_counts`: an object mapping each status code, as a
  string, to its count.
- **B-09** `top_paths`: up to 10 objects `{"path","count"}`, where `path`
  is the target without its query string. Sorted by `count` descending,
  then `path` ascending.
- **B-10** `per_hour`: objects `{"hour","count"}`, where `hour` is the
  start of the hour in UTC as `YYYY-MM-DDTHH:00:00Z`, after applying each
  line's own time-zone offset. Sorted by `hour` ascending, only hours with
  at least one request.
- **B-11** An unknown upload id returns `404` for status, report, rejects and web view.

### R5. Web view

- **B-12** `GET /logs/{id}` returns `200` with `Content-Type:
  text/html` (UTF-8) showing this report’s top paths and totals. Use visible labels Requests, Unique IPs and Bytes (case-insensitive), each followed by its decimal value with optional colon and whitespace. It contains a table with
  `id="top-paths"` with column headings Path and Count (case-insensitive, extra columns allowed). Show exactly the B-09 rows in order. Require the same X-API-Key header as the API, otherwise return 401.
- **B-13** Every value taken from the log is HTML-escaped. A path such as
  `/<script>alert(1)</script>` appears in the page as text and never as
  markup.

### R6. Operation

- **B-14** Meet the running contract above. Completed uploads, rejects and reports survive restart with the same DATA_DIR. Resource IDs are unique positive decimal integers or nonempty URL-unreserved strings (except "." and ".."). Unknown or malformed resource IDs return 404 on authenticated routes.

## 5. Out of scope

Log formats other than Combined, streaming ingest, user accounts, and
retention or deletion of uploads.
