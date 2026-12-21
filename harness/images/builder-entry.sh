#!/bin/sh
# Entry point of a builder container. Runs as root only long enough to fence the
# network, then becomes the builder user with no capabilities and no way back.
#
# Egress is an allow-list. The container's only network is internal (no route out),
# and the only address it may connect to is the egress proxy W310_PROXY (host:port),
# which allows the Claude service and the package registries and nothing else
# (squid.conf). Belt and braces: every private, link-local, CGNAT (mesh) and Docker
# Desktop host address is also refused by name, and everything else not the proxy is
# refused after that. IPv6 is dropped; if the kernel has IPv6 on and the drop fails,
# the run stops.
set -eu

die() { echo "w310-builder-entry: $*" >&2; exit 97; }

[ "$(id -u)" = 0 ] || die "must start as root to fence the network"
[ -n "${W310_PROXY:-}" ] || die "W310_PROXY (host:port of the egress proxy) is not set"
proxy_port="${W310_PROXY##*:}"
proxy_ip="$(getent ahostsv4 "${W310_PROXY%:*}" | awk 'NR == 1 {print $1}')"
[ -n "$proxy_ip" ] || die "cannot resolve the egress proxy ${W310_PROXY%:*}"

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
v4 -A OUTPUT -d "$proxy_ip" -p tcp --dport "$proxy_port" -j ACCEPT
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
           192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
  v4 -A OUTPUT -d "$net" -j REJECT --reject-with icmp-net-prohibited
done
v4 -A OUTPUT -j REJECT --reject-with icmp-net-prohibited  # anything that is not the proxy
v6 -F OUTPUT
v6 -A OUTPUT -o lo -j ACCEPT
v6 -P OUTPUT DROP

[ $# -gt 0 ] || set -- bash -l
export HOME=/home/builder USER=builder LOGNAME=builder
exec setpriv --reuid=1001 --regid=1001 --init-groups \
  --inh-caps=-all --bounding-set=-all --no-new-privs -- "$@"
