#!/bin/bash
# Use an exit from a network that has only IPv6, where IPv4 servers are reached
# through translated addresses, as with some phone hotspots. Run as root; the
# argument is the build to test. Everything happens in two network namespaces:
# `near` is the laptop, `far` the rest of the internet.
set -euo pipefail
warren=$(realpath "${1:-target/debug/warren}")
work=$(mktemp -d)

# in_ns NAMESPACE COMMAND...: with settings and system files of its own.
in_ns() {
  ip netns exec "$1" unshare -m bash -c '
    mkdir -p /root/.warren
    for dir in etc run root/.warren; do mount --bind "$0/$dir" "/$dir"; done
    exec "$@"' "$work/$1" "${@:2}"
}
finish() {
  code=$?
  for ns in near far; do
    ip netns pids $ns | xargs -r kill || true
    ip netns del $ns
  done
  if [ $code != 0 ]; then tail -n 50 "$work"/*.log; fi
  exit $code
}
within() {
  for _ in $(seq "$1"); do
    if "${@:2}" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "gave up on: ${*:2}"
  return 1
}
get() { in_ns near curl -sf -m 2 "$1"; }
say() { printf '== %s\n' "$*"; }

for ns in near far; do
  ip netns add $ns
  ip -n $ns link set lo up
  mkdir -p "$work/$ns"/{run,root/.warren}
  cp -a /etc "$work/$ns/etc"
  rm "$work/$ns/etc/resolv.conf"
  printf 'nameserver 2001:db8::53\n' >"$work/$ns/etc/resolv.conf"
  printf '127.0.0.1 localhost\n' >"$work/$ns/etc/hosts"
done
trap finish EXIT
ip link add near netns far type veth peer name eth0 netns near
ip -n far addr add 2001:db8:a::1/64 dev near nodad
ip -n far link set near up
ip -n near addr add 2001:db8:a::2/64 dev eth0 nodad
ip -n near link set eth0 up
ip -n near route add default via 2001:db8:a::1
# The hub, a website, the resolver, and the first two as `near` sees them.
for ip in 192.0.2.10/32 203.0.113.80/32; do ip -n far addr add $ip dev lo; done
for ip in 2001:db8::53 64:ff9b::192.0.2.10 64:ff9b::203.0.113.80; do
  ip -n far addr add $ip/128 dev lo nodad
done
ip netns exec far python3 "$(dirname "$0")/ipv6-only.py" >"$work/far.log" 2>&1 &

say "a hub, and two devices"
in_ns far "$warren" hub --db "$work/hub.db" --public-node-addr hub.example.com:7000 >"$work/hub.log" 2>&1 &
within 10 grep "warren hub is ready" "$work/hub.log"
in_ns far "$warren" up http://hub.example.com:9000 --foreground --name home >"$work/home.log" 2>&1 &
in_ns near "$warren" up http://hub.example.com:9000 --foreground --name laptop >"$work/laptop.log" 2>&1 &
waiting() { [ "$("$warren" approve --db "$work/hub.db" | grep -c 'warren approve ')" = 2 ]; }
within 10 waiting
"$warren" approve --db "$work/hub.db" | sed -n 's/.*warren approve //p' | while read -r code; do
  "$warren" approve "$code" --db "$work/hub.db"
done
home_is_there() { in_ns near "$warren" status | grep "home "; }
within 10 home_is_there

say "without an exit, only the translated address works"
within 5 get "http://[64:ff9b::203.0.113.80]/"
if get http://203.0.113.80/; then exit 1; fi

say "with one, everything goes through it"
in_ns near "$warren" use home
within 15 get http://203.0.113.80/
within 5 get http://example.com/
if get "http://[64:ff9b::203.0.113.80]/"; then
  echo "that went around the exit"
  exit 1
fi

say "also after a restart"
ip netns pids near | xargs -r kill || true
sleep 1
in_ns near "$warren" daemon >"$work/laptop-again.log" 2>&1 &
# By an IPv4 address first: by name, it works before warren is there again.
within 20 get http://203.0.113.80/
within 5 get http://example.com/
if get "http://[64:ff9b::203.0.113.80]/"; then
  echo "that went around the exit"
  exit 1
fi

say "and off again"
in_ns near "$warren" use off
within 5 get "http://[64:ff9b::203.0.113.80]/"
say "all good"
