#!/usr/bin/env bash
# Verify a directory of hidden acceptance tests against the sealed manifest.
#
# Usage: scripts/verify-seal.sh <hidden-tests-dir> [manifest]
#   manifest defaults to sealed/MANIFEST.sha256 at the repo root.
#
# Checks, in order: the manifest is sealed; its recorded file count and
# tree hash match its own entry lines (the manifest was not hand-edited);
# and the directory hashes to exactly the same entries (no file changed,
# added or removed).
#
# Exit codes:
#   0  sealed and the directory matches
#   1  mismatch, or an error
#   2  the manifest is unsealed
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/_seal-common.sh
. "$here/_seal-common.sh"

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: ${0##*/} <hidden-tests-dir> [manifest]"
src="$1"
manifest="${2:-$here/../sealed/MANIFEST.sha256}"

[ -f "$manifest" ] || die "manifest not found: $manifest"
if ! manifest_is_sealed "$manifest"; then
  echo "UNSEALED: $manifest has no sealed entries" >&2
  exit 2
fi
grep -qx "$SEAL_STATUS_SEALED" "$manifest" ||
  die "MISMATCH: manifest has entries but no '$SEAL_STATUS_SEALED' header"
[ -d "$src" ] || die "hidden-tests directory not found: $src"

tmp="$(mktemp "${TMPDIR:-/tmp}/verify.XXXXXX")"
trap 'rm -f "$tmp" "$tmp.actual"' EXIT

manifest_entries "$manifest" >"$tmp"
want_count="$(manifest_header "$manifest" files)"
want_tree="$(manifest_header "$manifest" tree-sha256)"
have_count="$(wc -l <"$tmp" | tr -d ' ')"
have_tree="$(sha256_stdin <"$tmp")"

[ "$want_count" = "$have_count" ] ||
  die "MISMATCH: header says $want_count file(s), manifest lists $have_count"
[ "$want_tree" = "$have_tree" ] ||
  die "MISMATCH: manifest entries do not match its recorded tree-sha256"

hash_tree "$src" >"$tmp.actual"
if ! diff -u "$tmp" "$tmp.actual" >&2; then
  die "MISMATCH: $src differs from the sealed manifest (diff above: - sealed, + found)"
fi

echo "OK: $have_count file(s) match the seal (tree-sha256 $have_tree)"
