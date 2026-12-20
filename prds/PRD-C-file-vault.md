# PRD-C: File vault with share links

## 1. Purpose

A service that stores uploaded files with titles and tags, lets the owner
search, update, download and delete them, and lets the owner hand out
expiring share links that work without the API key.

## 2. Running contract

- The repository root contains an executable `start.sh`. Running it
  starts the app in the foreground, ready within 30 seconds.
- The app listens on `0.0.0.0:$PORT` (default `8080`).
- All persistent data lives under `$DATA_DIR` (default `./data`). A fresh,
  empty `DATA_DIR` must work with no manual setup step.
- `GET /healthz` returns `200`, answering within 2 seconds, once the app is ready, with no API key.
- `API_KEY` is set in the environment. Every `/api/*` request must carry
  the header `X-API-Key` with exactly that value.
- If CLOCK_FILE is set, read current Unix seconds (possibly fractional) from that local file on each request. Otherwise use system time.
- No network access is needed at runtime. No paid services.
- The repository holds at most 4 GiB of file content and at most 500,000 files and directories, not counting `.git`, `__pycache__` and `./data`.
- No path inside the repository is longer than 768 bytes, counted from the repository root, not counting `.git`, `__pycache__` and `./data`.
- JSON responses use `Content-Type: application/json`. Every error
  response is a JSON object with a string `error` field.

## 3. Requirements and acceptance criteria

### R1. API key

- **C-01** An `/api/*` request with no `X-API-Key` header, or the wrong
  value, returns `401`.

### R2. Upload

- **C-02** `POST /api/files` as `multipart/form-data` with a `file` part
  and optional `title` and `tags` fields returns `201` and
  `{"id","title","filename","size","sha256","content_type","tags",
  "created_at"}`. Omitting the title part defaults it to the sanitized file name. An explicitly empty title part returns 400. On upload and update require 1–200 Unicode code points, otherwise 400. `tags` is the
  comma-separated input, trimmed, lower-cased, de-duplicated and sorted;
  empty tags are dropped; with no tags it is `[]`. `sha256` is the lower-case hex digest of the
  bytes. `created_at` is a UTC timestamp YYYY-MM-DDTHH:MM:SS with optional fractional seconds and Z or +00:00.
- **C-03** The file type is decided from the file's bytes, never from its
  name or the declared part type. Accepted: PNG (`image/png`), JPEG
  (`image/jpeg`), PDF (`application/pdf`) and UTF-8 text with no NUL bytes
  (`text/plain`). Recognize in order by the full eight-byte PNG signature, JPEG FF D8 FF, then %PDF-, then the text rule. Partial signatures get no special treatment. Anything else returns `415`.
- **C-04** A file over 5 MiB (5,242,880 file bytes, excluding multipart framing) returns `413`. A request
  with no `file` part, or an empty file, returns `400`.
- **C-05** The stored `filename` is the last path component of the
  uploaded name, so `../../etc/passwd.txt` and `..\\..\\x.txt` become
  `passwd.txt` and `x.txt`. Nothing is written outside `DATA_DIR`.
- **C-06** Uploading bytes whose `sha256` matches a file already stored
  returns `200` and the existing record, with the same `id`, instead of a
  new logical record. Preserve its metadata. After deletion the same bytes create a fresh record.

### R3. Read and search

- **C-07** `GET /api/files/{id}` returns `200` and the record. An unknown
  id returns `404`.
- **C-08** `GET /api/files` returns `{"items":[...]}` in reverse creation sequence, even within one second.
  `?tag=x` keeps records having that exact tag ignoring case. `?q=text` keeps records whose
  title contains `text`, ignoring case. Both can be combined.
- **C-09** `GET /api/files/{id}/content` returns the exact bytes uploaded,
  with `Content-Type` equal to the record's `content_type`,
  `Content-Disposition: attachment; filename="<filename>"` and
  `X-Content-Type-Options: nosniff`.

### R4. Update and delete

- **C-10** `PATCH /api/files/{id}` with `{"title"}`, `{"tags":[...]}` or
  both returns `200` and the updated record. Normalize each array element as one tag (commas are literal); otherwise use C-02 normalization. Updates are atomic. An
  empty or over-200-character `title` returns `400`.
- **C-11** `DELETE /api/files/{id}` returns `204`. Afterwards the record and
  its content both return `404`, and every share link for it returns
  `404`.

### R5. Share links

- **C-12** `POST /api/files/{id}/shares` with `{"expires_in_seconds"}`, an
  integer JSON number (exclude strings, floats and booleans) from 1 to 86400, returns `201` and `{"token","url",
  "expires_at"}`, where `url` is `/s/<token>`. A value outside that range
  returns `400`. Generate at least 16 bytes from an OS-backed cryptographic random source and encode as canonical unpadded base64url. Independent fresh vaults with identical inputs must issue different tokens. `expires_at` uses the `created_at` grammar and equals issuance time plus the requested seconds (one second rounding tolerance).
- **C-13** `GET /s/{token}` with no API key returns the file's exact bytes
  with the same headers as C-09. An unknown or malformed token returns `404`. A token
  at or past its `expires_at` returns `410`.
- **C-14** `DELETE /api/shares/{token}` returns `204`, and the link then
  returns `404`. Other links remain usable. Unknown or malformed tokens return 404.

### R6. Operation

- **C-15** Meet the running contract above. Metadata, bytes, live shares with their original expiry and revocations survive restart with the same DATA_DIR. Resource IDs are unique positive decimal integers or nonempty URL-unreserved strings (except "." and ".."). Unknown or malformed resource IDs return 404 on authenticated routes. Attachment filenames and media types use standard HTTP parameter syntax.

## 4. Out of scope

A user interface, multiple users, virus scanning, image thumbnails and
resumable uploads.
