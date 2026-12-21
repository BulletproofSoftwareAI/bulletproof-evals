#!/usr/bin/env bash
# Run one benchmark build: fetch the Max-subscription login from the vault into this
# process's environment only (never printed, never written to a file), then build.
#
# Usage: harness/run-slot.sh <prd-id> <arm> <run> [extra build.py args]
#   e.g. harness/run-slot.sh prd-a plain 1
#
# The login is the output of `claude setup-token`, stored by name at
# W310_VAULT_PATH (default /mac/w310-bench, env prod) as CLAUDE_CODE_OAUTH_TOKEN, in
# the vault project W310_VAULT_PROJECT; the vault identity file is W310_IDENTITY_ENV.
# After the build, read build.json's final_message, then score with
#   python3 harness/score.py record --prd <prd-id> --arm <arm> --run <n> \
#     --hidden <hidden-tests-dir> --templates <nuclei-templates-dir> --claims-done yes|no
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 3 ] || { echo "usage: ${0##*/} <prd-id> <arm> <run> [build.py args]" >&2; exit 2; }
prd="$1" arm="$2" run="$3"; shift 3

vault_path="${W310_VAULT_PATH:-/mac/w310-bench}"
project="${W310_VAULT_PROJECT:?set W310_VAULT_PROJECT to the vault project id}"
identity="${W310_IDENTITY_ENV:-$HOME/.config/infisical/identity.env}"
# The vault identity is loaded in a subshell, so none of its variables reach build.py or
# Docker; only the login comes back, through the command substitution.
login="$(
  set -a; . "$identity"; set +a
  # Credentials go by environment (the identity file's INFISICAL_UNIVERSAL_AUTH_* and
  # INFISICAL_TOKEN), never on a command line where ps could show them.
  INFISICAL_TOKEN="$(infisical login --method=universal-auth --domain "$INFISICAL_DOMAIN" \
    --silent --plain)"
  export INFISICAL_TOKEN
  infisical secrets get CLAUDE_CODE_OAUTH_TOKEN --path "$vault_path" --env prod \
    --projectId "$project" --domain "$INFISICAL_DOMAIN" --plain --silent 2>/dev/null || true
)"
case "$login" in
  sk-ant-oat*) ;;
  *) echo "no subscription login at prod:$vault_path CLAUDE_CODE_OAUTH_TOKEN (length ${#login})" >&2; exit 1 ;;
esac
export CLAUDE_CODE_OAUTH_TOKEN="$login"
unset login ANTHROPIC_API_KEY
exec python3 "$here/build.py" --prd "$prd" --arm "$arm" --run "$run" "$@"
