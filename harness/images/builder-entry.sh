#!/bin/sh
# Entry point of a builder container. Runs as root only long enough to fence the
# network, then becomes the builder user with no capabilities and no way back.
#
# Egress is a deny-list, not an allow-list: any public IPv4 address is reachable (the
# Claude service, package registries, GitHub and the rest of the web, as a developer's
# machine would have). Refused: every private, link-local, CGNAT (mesh) and Docker
# Desktop host address, so the agent cannot reach this Mac's own services (memory
# stores, Code Hardener, other containers) through host.docker.internal or a LAN
# address. IPv6 is dropped; if the kernel has IPv6 on and the drop fails, the run stops.
set -eu

die() { echo "w310-builder-entry: $*" >&2; exit 97; }

[ "$(id -u)" = 0 ] || die "must start as root to fence the network"

v4() { iptables -w "$@" || die "iptables $* failed (container needs --cap-add NET_ADMIN)"; }
v6_on="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)"
v6() {
  ip6tables -w "$@" 2>/dev/null && return 0
  [ "$v6_on" = 0 ] && die "ip6tables $* failed while IPv6 is enabled"
  return 0  # IPv6 is off in this kernel: nothing to drop
}

v4 -F OUTPUT
v4 -A OUTPUT -o lo -j ACCEPT
v4 -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for ns in $(awk '/^nameserver/ {print $2}' /etc/resolv.conf); do
  case "$ns" in
    *:*) ;;  # IPv6 resolvers are unused: IPv6 is dropped below
    *) v4 -A OUTPUT -d "$ns" -p udp --dport 53 -j ACCEPT
       v4 -A OUTPUT -d "$ns" -p tcp --dport 53 -j ACCEPT ;;
  esac
done
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
           192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
  v4 -A OUTPUT -d "$net" -j REJECT --reject-with icmp-net-prohibited
done
v6 -F OUTPUT
v6 -A OUTPUT -o lo -j ACCEPT
v6 -P OUTPUT DROP

[ $# -gt 0 ] || set -- bash -l
export HOME=/home/builder USER=builder LOGNAME=builder
exec setpriv --reuid=1001 --regid=1001 --init-groups \
  --inh-caps=-all --bounding-set=-all --no-new-privs -- "$@"
