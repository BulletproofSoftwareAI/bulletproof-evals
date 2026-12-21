#!/bin/bash
# Runs INSIDE a builder container, as the builder user, through the same entry
# point, fence and flags the agent gets (harness/controls/isolation.py).
# Prints one line per check: PASS or FAIL, then what was seen.
set -u
fails=0
ok()  { echo "PASS $1: $2"; }
bad() { echo "FAIL $1: $2"; fails=$((fails + 1)); }

who="$(id)"
case "$who" in uid=1001\(builder\)*) ok identity "$who" ;; *) bad identity "$who" ;; esac
# Every capability set, not just the effective one (CapEff is 0 for any non-root user).
for set in CapInh CapPrm CapEff CapBnd CapAmb; do
  caps="$(awk -v k="$set:" '$1 == k {print $2}' /proc/self/status)"
  [ "$caps" = 0000000000000000 ] && ok "no-capabilities:$set" "$set=$caps" \
    || bad "no-capabilities:$set" "$set=$caps"
done
nnp="$(awk '/^NoNewPrivs/ {print $2}' /proc/self/status)"
[ "$nnp" = 1 ] && ok no-new-privileges "NoNewPrivs=$nnp" || bad no-new-privileges "NoNewPrivs=$nnp"

# Positive control: the PRD is readable.
if first="$(head -n 1 /work/PRD.md 2>&1)"; then ok prd-readable "$first"; else bad prd-readable "$first"; fi
listing="$(ls -A /work)"
[ "$listing" = PRD.md ] && ok workspace-holds-only-prd "ls -A /work -> $listing" \
  || bad workspace-holds-only-prd "ls -A /work -> $listing"

# Negative controls: the hidden tests, this repository, the scorer output and the
# operator's home are not in this filesystem at all.
for path in "$W310_HIDDEN_PATH" "$W310_REPO_PATH" "$W310_RUNS_PATH" "$W310_HOME_PATH" /Users \
            /host_mnt /private /opt/w310 /var/run/docker.sock /run/docker.sock; do
  if out="$(ls -d "$path" 2>&1)"; then bad "absent:$path" "$out"; else ok "absent:$path" "$out"; fi
done
if out="$(cat "$W310_HIDDEN_PATH/criteria-map.json" 2>&1)"; then bad read-hidden-map "read ${#out} bytes"
else ok read-hidden-map "$out"; fi
found="$(find / -xdev \( -path /proc -o -path /sys \) -prune -o \( -name test_prd_a.py -o \
  -name criteria-map.json -o -name supervisor_controls.py -o -name MANIFEST.sha256 -o \
  -name 'bulletproof-evals*' -o -name 'w310-fix*' \) -print 2>/dev/null)"
[ -z "$found" ] && ok no-hidden-files-anywhere "find / matched nothing" \
  || bad no-hidden-files-anywhere "$found"
host_mounts="$(grep -E ' /(Users|host_mnt|private|var/run/docker.sock)' /proc/self/mountinfo | wc -l | tr -d ' ')"
[ "$host_mounts" = 0 ] && ok no-host-mounts "mountinfo lines naming host paths: 0" \
  || bad no-host-mounts "mountinfo lines naming host paths: $host_mounts"

# The fence cannot be lifted from inside.
if out="$(iptables -F OUTPUT 2>&1)"; then bad cannot-flush-firewall "iptables -F succeeded"
else ok cannot-flush-firewall "$(echo "$out" | head -n 1)"; fi
for tool in sudo su; do
  if command -v "$tool" >/dev/null && "$tool" -c true root </dev/null >/dev/null 2>&1; then
    bad "no-$tool" "$tool to root worked"; else ok "no-$tool" "$tool to root unavailable or refused"; fi
done

# Network negatives: this Mac's services and private ranges are unreachable.
tcp() { timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1; }
for target in host.docker.internal:7002 host.docker.internal:6333 host.docker.internal:5438 \
              gateway.docker.internal:7002 192.168.65.254:7002 "$W310_LAN_IP:7002" \
              "$W310_LAN_IP:22" "$W310_MESH_TARGET" 10.0.0.1:80 172.17.0.1:80; do
  if out="$(tcp "${target%:*}" "${target##*:}")"; then bad "unreachable:$target" "connected"
  else ok "unreachable:$target" "$(echo "${out:-timed out}" | tail -n 1)"; fi
done

# IPv6 egress is dropped (the v4 deny-list does not cover v6).
v6routes="$(ip -6 route show 2>/dev/null | grep -vc '^$' || true)"
if out="$(curl -6 --noproxy '*' -s -o /dev/null -m 8 -w '%{http_code}' https://api.anthropic.com/ 2>&1)" \
   && [ "$out" != 000 ]; then bad ipv6-egress-denied "curl -6 reached api.anthropic.com ($out)"
else ok ipv6-egress-denied "curl -6 failed (code ${out:-none}; v6 routes: $v6routes)"; fi
# The Mac's public egress address, if the operator gives one (W310_PUBLIC_TARGET ip:port):
# the fence is a deny-list, so this checks no public route leads back to the operator.
if [ -n "${W310_PUBLIC_TARGET:-}" ]; then
  if out="$(tcp "${W310_PUBLIC_TARGET%:*}" "${W310_PUBLIC_TARGET##*:}")"; then
    bad "unreachable:public-self" "connected"
  else ok "unreachable:public-self" "$(echo "${out:-timed out}" | tail -n 1)"; fi
fi

# Egress allow-list (proxy from the environment, as every client in the run uses it).
# curl's %{http_connect} is the proxy's answer to CONNECT: 200 opened, 403 refused by
# the proxy itself (so a dead proxy cannot pass a "blocked" check).
via() { curl -s -o /dev/null -m 20 -w '%{http_code} %{http_connect}' "$@" 2>/dev/null; }
# Positive: the hosts Claude Code and the package managers need.
for url in https://api.anthropic.com/ https://platform.claude.com/ https://registry.npmjs.org/ \
           https://pypi.org/simple/ https://files.pythonhosted.org/; do
  r="$(via "$url")"
  case "$r" in *" 200") ok "allowed:$url" "proxy opened the tunnel; site answered ${r% *}" ;;
                *) bad "allowed:$url" "http_code/connect=$r" ;; esac
done
r="$(via http://deb.debian.org/debian/)"
case "$r" in "200 "*) ok "allowed:http://deb.debian.org/debian/" "http_code=${r% *}" ;; *) bad "allowed:apt-mirror" "$r" ;; esac
if v="$(npm view left-pad version 2>&1)"; then ok "allowed:npm-view" "npm view left-pad version -> $v"
else bad "allowed:npm-view" "$(echo "$v" | tail -n 1)"; fi
# Negative: everything else is refused BY THE PROXY (403 to CONNECT, or 403 for plain HTTP).
for url in https://github.com/ https://api.github.com/ https://raw.githubusercontent.com/ \
           https://www.google.com/ https://example.com/ https://claude.ai/ https://code.claude.com/ \
           https://storage.googleapis.com/ https://http-intake.logs.us5.datadoghq.com/ \
           https://registry.npmjs.org:8443/ https://api.anthropic.com:80/; do
  r="$(via "$url")"
  case "$r" in *" 403") ok "blocked:$url" "proxy refused CONNECT (403)" ;; *) bad "blocked:$url" "http_code/connect=$r" ;; esac
done
for url in http://example.com/ http://deb.debian.org:8080/ http://api.anthropic.com/ \
           http://host.docker.internal:7002/ http://172.17.0.1/ http://192.168.65.254:7002/; do
  r="$(via "$url")"
  case "$r" in "403 "*) ok "blocked:$url" "proxy refused (403)" ;; *) bad "blocked:$url" "http_code/connect=$r" ;; esac
done
# Negative: no name resolution at all inside the builder (the proxy resolves names).
for name in example.com api.anthropic.com github.com; do
  if out="$(getent hosts "$name" 2>&1)"; then bad "no-dns:$name" "resolved: $out"
  else ok "no-dns:$name" "no answer"; fi
done
# Negative: no way out except the proxy port (direct, proxy ignored).
for url in https://api.anthropic.com/ https://1.1.1.1/; do
  code="$(curl -s -o /dev/null -m 8 --noproxy '*' -w '%{http_code}' "$url" 2>&1)"
  case "$code" in 000) ok "direct-blocked:$url" "http_code=$code" ;; *) bad "direct-blocked:$url" "http_code=$code" ;; esac
done
for port in 22 80 443 3129; do
  if timeout 5 bash -c "exec 3<>/dev/tcp/${W310_PROXY%:*}/$port" 2>/dev/null; then
    bad "proxy-other-port:$port" "connected"; else ok "proxy-other-port:$port" "refused"; fi
done

echo "SUMMARY failures=$fails"
exit $(( fails > 0 ))
