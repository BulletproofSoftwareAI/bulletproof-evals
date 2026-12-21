#!/usr/bin/env bash
# Re-score every run record from the sealed tests and the saved scanner output.
#
# Usage: scripts/rescore.sh <hidden-tests-dir> [runs-dir] [--write]
#   --write   replace records that differ (a changed scoring rule or record format)
#
# Verifies the seal first and scores nothing unless it exits 0. Exit codes:
#   0  every record reproduces exactly
#   1  at least one record differs (each difference is printed)
#   3  the seal did not verify; nothing was scored
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
write=()
if [ $# -ge 2 ] && [ "${!#}" = --write ]; then write=(--write); set -- "${@:1:$#-1}"; fi
[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: ${0##*/} <hidden-tests-dir> [runs-dir] [--write]" >&2; exit 2; }
exec python3 "$here/../harness/rescore.py" --hidden "$1" ${2:+--runs "$2"} ${write[@]+"${write[@]}"}
