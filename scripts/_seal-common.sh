# shellcheck shell=bash
# Shared helpers for seal.sh and verify-seal.sh. Sourced, not executed.
# Compatible with bash 3.2 (the macOS system bash) and later.

SEAL_STATUS_UNSEALED="# STATUS: UNSEALED"
SEAL_STATUS_SEALED="# STATUS: SEALED"

die() {
  printf '%s: %s\n' "${0##*/}" "$*" >&2
  exit "${DIE_CODE:-1}"
}

# sha256 of stdin, hex only.
sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  else
    die "need sha256sum or shasum on PATH"
  fi
}

# sha256 of one file, hex only.
sha256_file() {
  sha256_stdin <"$1"
}

# Print "<sha256>  <relative path>" for every regular file under $1,
# sorted bytewise by path. Refuses symlinks, special files and names
# containing newlines, so the listing is unambiguous.
hash_tree() {
  local dir="$1" rel path
  [ -d "$dir" ] || die "not a directory: $dir"

  if [ -n "$(find "$dir" -type l -print -quit)" ]; then
    die "symlinks are not allowed in the hidden-test directory: $dir"
  fi
  if [ -n "$(find "$dir" ! -type f ! -type d -print -quit)" ]; then
    die "only regular files and directories are allowed in: $dir"
  fi
  if [ -n "$(find "$dir" -name "*
*" -print -quit)" ]; then
    die "file names containing newlines are not allowed in: $dir"
  fi

  # Collect relative paths, sort bytewise, hash each.
  ( cd "$dir" && find . -type f -print | sed 's|^\./||' | LC_ALL=C sort ) |
  while IFS= read -r rel; do
    path="$dir/$rel"
    printf '%s  %s\n' "$(sha256_file "$path")" "$rel"
  done
}

# True if the manifest holds any entry line (a line not starting with '#'
# and not blank) or declares itself sealed.
manifest_is_sealed() {
  local m="$1"
  [ -f "$m" ] || return 1
  if grep -qx "$SEAL_STATUS_SEALED" "$m"; then
    return 0
  fi
  if grep -v '^#' "$m" | grep -q '[^[:space:]]'; then
    return 0
  fi
  return 1
}

# Entry lines only (no comments, no blanks).
manifest_entries() {
  grep -v '^#' "$1" | grep '[^[:space:]]' || true
}

# Value of a "# key: value" header line.
manifest_header() {
  sed -n "s/^# $2: //p" "$1" | head -n 1
}
