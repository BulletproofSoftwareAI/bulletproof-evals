#!/usr/bin/env bash
# Run one benchmark build: fetch the Max-subscription login from the vault into this
# process's environment only (never printed, never written to a file), then build.
#
# Usage: harness/run-slot.sh <prd-id> <arm> <run> [extra build.py args]
#   e.g. harness/run-slot.sh prd-a plain 1
#
# The login is the output of `claude setup-token`, stored by name at
# W310_VAULT_PATH (default /mac/w310-bench, env prod) as CLAUDE_CODE_OAUTH_TOKEN.
# After the build, read build.json's final_message, then score with
#   python3 harness/score.py record --prd <prd-id> --arm <arm> --run <n> \
#     --hidden <hidden-tests-dir> --templates <nuclei-templates-dir> --claims-done yes|no
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 3 ] || { echo "usage: ${0##*/} <prd-id> <arm> <run> [build.py args]" >&2; exit 2; }
prd="$1" arm="$2" run="$3"; shift 3

vault_path="${W310_VAULT_PATH:-/mac/w310-bench}"
project="669b9fa5-4ffc-4a45-81f5-9d22fbcc2b71"
identity="${W310_IDENTITY_ENV:-$HOME/.config/infisical/identity.env}"
# The vault identity is loaded in a subshell, so none of its variables reach build.py or
# Docker; only the login comes back, through the command substitution.
login="$(
  set -a; . "$identity"; set +a
  session="$(infisical login --method=universal-auth \
    --client-id "$INFISICAL_UNIVERSAL_AUTH_CLIENT_ID" \
    --client-secret "$INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET" \
    --domain "$INFISICAL_DOMAIN" --silent --plain)"
  infisical secrets get CLAUDE_CODE_OAUTH_TOKEN --path "$vault_path" --env prod \
    --projectId "$project" --token "$session" --domain "$INFISICAL_DOMAIN" --plain --silent 2>/dev/null
)"
case "$login" in
  sk-ant-oat*) ;;
  *) echo "no subscription login at prod:$vault_path CLAUDE_CODE_OAUTH_TOKEN (length ${#login})" >&2; exit 1 ;;
esac
export CLAUDE_CODE_OAUTH_TOKEN="$login"
unset login ANTHROPIC_API_KEY
exec python3 "$here/build.py" --prd "$prd" --arm "$arm" --run "$run" "$@"
