#!/bin/bash
# Set this machine up the way people do: a hub, `warren up`, an approval, and
# everything removed again. Needs a build in target/debug and rights to become
# administrator without a password, so: CI machines, not yours.
set -euo pipefail
warren=target/debug/warren
hub=$(mktemp -d)/hub.db

say() { printf '\n== %s\n' "$*"; }
until_true() {
  for _ in $(seq 40); do
    if "$@"; then return 0; fi
    sleep 0.5
  done
  echo "gave up on: $*"
  return 1
}
waiting() { code=$($warren approve --db "$hub" | sed -n 's/.*warren approve //p' | tr -d '\r') && [ -n "$code" ]; }
interface_is_on() { $warren status --json | tr -d ' \n\r' | grep -q '"interface":{"on"'; }
trouble() {
  say "it failed; what the hub, the device and the system say"
  cat hub.log up.log || true
  $warren status || true
  if command -v journalctl >/dev/null; then sudo journalctl -u warren --no-pager | tail -50; fi
}
trap trouble ERR

say "a hub"
$warren hub --db "$hub" --public-node-addr 127.0.0.1:7000 >hub.log 2>&1 &
until_true grep -q "warren hub is ready" hub.log

say "this device, by the hub's address alone"
$warren up 127.0.0.1 --name first >up.log 2>&1 &
up=$!
until_true waiting
$warren approve "$code" --db "$hub"
wait $up
cat up.log
grep "first (198.19.0.2) is connected to 127.0.0.1" up.log
until_true interface_is_on

say "down and up again"
$warren down
$warren status
$warren up | grep "is connected"
until_true interface_is_on

say "and away"
$warren leave
if command -v sudo >/dev/null && [ "${RUNNER_OS:-}" != Windows ]; then sudo $warren uninstall; else $warren uninstall; fi
if $warren status; then
  echo "the service is still there"
  exit 1
fi
kill %1
