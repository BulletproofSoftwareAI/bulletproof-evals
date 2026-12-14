#!/usr/bin/env bash
# Seal a directory of hidden acceptance tests into a sha256 manifest.
#
# Usage: scripts/seal.sh <hidden-tests-dir> [manifest]
#   manifest defaults to sealed/MANIFEST.sha256 at the repo root.
#
# Writes one "<sha256>  <relative path>" line per regular file, sorted
# bytewise by path, under a header that records the file count and a
# tree hash (the sha256 of the entry lines). Refuses if the manifest is
# already sealed: a seal is made once, before any benchmark run, and is
# never rewritten. To start over, a human must restore the unsealed
# template from git history and say why in the commit message.
#
# Exit codes: 0 sealed; 1 error or refused.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/_seal-common.sh
. "$here/_seal-common.sh"

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: ${0##*/} <hidden-tests-dir> [manifest]"
src="$1"
manifest="${2:-$here/../sealed/MANIFEST.sha256}"

[ -d "$src" ] || die "hidden-tests directory not found: $src"
[ -f "$manifest" ] || die "manifest slot not found: $manifest"
if manifest_is_sealed "$manifest"; then
  die "refusing: $manifest is already sealed"
fi
grep -qx "$SEAL_STATUS_UNSEALED" "$manifest" ||
  die "refusing: $manifest is not the unsealed template (no '$SEAL_STATUS_UNSEALED' line)"

tmp="$(mktemp "${TMPDIR:-/tmp}/seal.XXXXXX")"
trap 'rm -f "$tmp" "$tmp.out"' EXIT

hash_tree "$src" >"$tmp"
count="$(wc -l <"$tmp" | tr -d ' ')"
[ "$count" -gt 0 ] || die "refusing: no files to seal in $src"
tree="$(sha256_stdin <"$tmp")"
sealed_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

{
  echo "# bulletproof-evals sealed hidden-test manifest"
  echo "$SEAL_STATUS_SEALED"
  echo "# sealed-at: $sealed_at"
  echo "# files: $count"
  echo "# tree-sha256: $tree"
  echo "# Verify with: scripts/verify-seal.sh <hidden-tests-dir>"
  cat "$tmp"
} >"$tmp.out"
mv "$tmp.out" "$manifest"

echo "sealed $count file(s) from $src"
echo "tree-sha256: $tree"
echo "manifest: $manifest"
echo "next: commit the manifest before any benchmark run"
