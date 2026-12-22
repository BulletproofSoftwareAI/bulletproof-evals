#!/usr/bin/env bash
# Tests for scripts/seal.sh and scripts/verify-seal.sh.
#
# Positive controls: a fresh seal verifies; an untouched tree still verifies.
# Negative controls: unsealed slot, changed / added / removed file, a
# hand-edited manifest, a second seal, and an empty directory must all fail.
#
# Usage: tests/test-seal.sh        (exit 0 only if every case behaves)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
seal="$root/scripts/seal.sh"
verify="$root/scripts/verify-seal.sh"
# Not the committed slot: that one is sealed once the benchmark has started.
template="$root/tests/fixtures/MANIFEST.unsealed"

work="$(mktemp -d "${TMPDIR:-/tmp}/evals-seal-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT

pass=0
fail=0

# expect <name> <wanted exit code> <command...>
expect() {
  local name="$1" want="$2" got
  shift 2
  "$@" >"$work/out" 2>&1
  got=$?
  if [ "$got" -eq "$want" ]; then
    printf 'PASS  %-58s exit %s\n' "$name" "$got"
    pass=$((pass + 1))
  else
    printf 'FAIL  %-58s exit %s, wanted %s\n' "$name" "$got" "$want"
    sed 's/^/      | /' "$work/out"
    fail=$((fail + 1))
  fi
}

fresh_fixture() {
  rm -rf "$work/hidden" "$work/MANIFEST.sha256"
  mkdir -p "$work/hidden/prd-a" "$work/hidden/prd-b"
  printf 'def test_login():\n    assert True\n' >"$work/hidden/prd-a/test_login.py"
  printf 'def test_export():\n    assert True\n' >"$work/hidden/prd-b/test_export.py"
  printf 'AC-1 -> prd-a/test_login.py::test_login\n' >"$work/hidden/criteria-map.txt"
  cp "$template" "$work/MANIFEST.sha256"
}

M="$work/MANIFEST.sha256"
H="$work/hidden"

# The template itself must read as unsealed.
expect "template: verify reports UNSEALED"                  2 "$verify" "$H" "$template"

fresh_fixture
expect "negative: verify before sealing -> unsealed"         2 "$verify" "$H" "$M"
expect "positive: seal a fixture tree"                       0 "$seal" "$H" "$M"
expect "positive: verify the untouched tree"                 0 "$verify" "$H" "$M"

cp "$M" "$work/sealed-copy"
expect "negative: second seal is refused"                    1 "$seal" "$H" "$M"
expect "negative: refused seal left the manifest unchanged"  0 cmp -s "$M" "$work/sealed-copy"

printf '    assert 1 == 1\n' >>"$H/prd-a/test_login.py"
expect "negative: changed file -> mismatch"                  1 "$verify" "$H" "$M"

fresh_fixture; "$seal" "$H" "$M" >/dev/null
printf 'x\n' >"$H/prd-b/test_extra.py"
expect "negative: added file -> mismatch"                    1 "$verify" "$H" "$M"

fresh_fixture; "$seal" "$H" "$M" >/dev/null
rm "$H/criteria-map.txt"
expect "negative: removed file -> mismatch"                  1 "$verify" "$H" "$M"

fresh_fixture; "$seal" "$H" "$M" >/dev/null
# Re-hash a changed file into the manifest by hand: the tree hash catches it.
printf '# edited\n' >>"$H/prd-a/test_login.py"
newhash="$(shasum -a 256 "$H/prd-a/test_login.py" 2>/dev/null | awk '{print $1}')"
[ -n "$newhash" ] || newhash="$(sha256sum "$H/prd-a/test_login.py" | awk '{print $1}')"
awk -v h="$newhash" '$2=="prd-a/test_login.py"{print h"  "$2; next}{print}' "$M" >"$M.new" && mv "$M.new" "$M"
expect "negative: hand-edited manifest -> tree-hash mismatch" 1 "$verify" "$H" "$M"

fresh_fixture
mkdir -p "$work/empty"
expect "negative: sealing an empty directory is refused"     1 "$seal" "$work/empty" "$M"
expect "negative: slot still unsealed after refused seal"    2 "$verify" "$H" "$M"

fresh_fixture
ln -s /etc/hosts "$H/link"
expect "negative: symlink in hidden tests is refused"        1 "$seal" "$H" "$M"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
