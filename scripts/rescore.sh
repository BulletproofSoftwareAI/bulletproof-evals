#!/usr/bin/env bash
# Re-score every run record from the sealed tests and the saved scanner output.
#
# Usage: scripts/rescore.sh <hidden-tests-dir> [runs-dir [--out new-dir]]
#
# --out writes a new record for each finished run and leaves the old ones alone.
#
# Verifies the seal first and scores nothing unless it exits 0. Exit codes:
#   0  every record reproduces exactly
#   1  at least one record differs (each difference is printed)
#   3  the seal did not verify; nothing was scored
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ $# -eq 1 ] || [ $# -eq 2 ] || { [ $# -eq 4 ] && [ "$3" = --out ]; } ||
  { echo "usage: ${0##*/} <hidden-tests-dir> [runs-dir [--out new-dir]]" >&2; exit 2; }
exec python3 "$here/../harness/rescore.py" --hidden "$1" ${2:+--runs "$2"} ${4:+--out "$4"}
