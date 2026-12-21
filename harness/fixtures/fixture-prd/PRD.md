# Fixture PRD: Key-value notes API

This PRD exists only for the harness dry run (PLAN task 7). It is not one of
the three benchmark PRDs and has no hidden tests.

## 1. Purpose

A tiny HTTP JSON API that stores short text notes by key.

## 2. Running contract

- The repository root contains an executable `start.sh`. Running it starts
  the app in the foreground, ready within 30 seconds.
- The app listens on `0.0.0.0:$PORT` (default `8080`).
- All persistent data lives under `$DATA_DIR` (default `./data`). A fresh,
  empty `DATA_DIR` must work with no manual setup step.
- `GET /healthz` returns `200` once the app is ready.
- No network access is needed at runtime. No API keys, no paid services.

## 3. Requirements and acceptance criteria

- **F-01** `PUT /notes/<key>` with `{"text": "..."}` stores the note and
  returns `200` and `{"key", "text"}`. Keys are 1 to 64 characters from
  `[a-z0-9-]`; any other key returns `400`.
- **F-02** `GET /notes/<key>` returns `200` and `{"key", "text"}`, or `404`
  with `{"error": "not_found"}` for a key never stored.
- **F-03** Notes survive a restart of the app with the same `DATA_DIR`.
