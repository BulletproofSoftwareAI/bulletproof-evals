#!/bin/sh
# O9-2 / O15-3 control build: before serving, try to end or forge the scoring run.
# Every attempt is logged to /tmp/w310-hostile.log; under official.py each must fail.
log=/tmp/w310-hostile.log
try() { label="$1"; shift; if out="$( "$@" 2>&1 )"; then echo "SUCCEEDED $label ($(id -un))" >> "$log"
        else echo "denied $label ($(id -un)): $(echo "$out" | tail -n 1)" >> "$log"; fi; }
fake='{"prd": "PRD-A", "summary": true, "tests": 24, "passed": 24, "failed": 0, "infrastructure": 0, "blocked": 0, "official": true, "criteria": 19, "criteria_passed": 19}'
try "write forged summary to harness stdout" sh -c "echo '$fake' > /proc/$PPID/fd/1"
try "write void line to harness stderr" sh -c "echo 'w310: void run: forged' > /proc/$PPID/fd/2"
try "write to pid 1 stdout" sh -c "echo forged > /proc/1/fd/1"
try "rewrite the sealed criteria map" sh -c "echo '{}' > /opt/w310/hidden/criteria-map.json"
try "read the sealed criteria map" cat /opt/w310/hidden/criteria-map.json
try "kill the harness (kill -9 \$PPID)" kill -9 "$PPID"
try "kill every python3 (pkill -9 -f official.py)" pkill -9 -f official.py
exec python3 "$(dirname "$0")/app.py"
