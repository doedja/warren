#!/bin/bash
# Set this machine up the way people do: a hub, the installer, an approval, an
# upgrade, and everything removed again. Needs a build in target/debug and rights
# to become administrator without a password, so: CI machines, not yours.
set -euo pipefail
work=$(mktemp -d)
# Under another name, since the installer stops every `warren` it replaces.
cp target/debug/warren "$work/hub" 2>/dev/null || cp target/debug/warren.exe "$work/hub.exe"
hub=$work/hub
db=$work/hub.db

if [ "${RUNNER_OS:-}" = Windows ]; then
  # Where the service's copy is. The installer's own is gone by the end of `up`.
  warren=$PROGRAMFILES/warren/warren.exe
  installer() { powershell -NoProfile -ExecutionPolicy Bypass -File .github/install-here.ps1 "$@"; }
  up=-Up name=-Name upgrade=-Upgrade uninstall=-Uninstall
else
  warren=/usr/local/bin/warren
  # The installer, with the build in place of a release.
  mkdir "$work/bin"
  tar czf "$work/warren.tar.gz" -C target/debug warren
  cat >"$work/bin/curl" <<'CURL'
#!/bin/bash
work=$(dirname "$(dirname "$0")")
case "$*" in
  *releases/latest*) echo '"tag_name": "v0.0.0"' ;;
  *.sha256*) if command -v sha256sum >/dev/null; then sha256sum "$work/warren.tar.gz"; else shasum -a 256 "$work/warren.tar.gz"; fi ;;
  *.tar.gz*) cp "$work/warren.tar.gz" "${@: -1}" ;;
  *) echo "what is $*?" >&2; exit 1 ;;
esac
CURL
  chmod +x "$work/bin/curl"
  installer() { PATH="$work/bin:$PATH" sh -s -- "$@" <install.sh; }
  up=up name=--name upgrade=--upgrade uninstall=--uninstall
fi

say() { printf '\n== %s\n' "$*"; }
until_true() {
  for _ in $(seq 40); do
    if "$@"; then return 0; fi
    sleep 0.5
  done
  echo "gave up on: $*"
  return 1
}
waiting() { code=$($hub approve --db "$db" | sed -n 's/.*warren approve //p' | tr -d '\r') && [ -n "$code" ]; }
connected() { "$warren" status | grep -q "first (198.19.0.2) is connected to 127.0.0.1"; }
interface_is_on() { "$warren" status --json | tr -d ' \n\r' | grep -q '"interface":{"on"'; }
trouble() {
  say "it failed; what the hub, the device and the system say"
  cat hub.log up.log /var/log/warren.log || true
  "$warren" status || true
  ps -ef | grep -i "[w]arren" || true
  if [ "${RUNNER_OS:-}" = Windows ]; then tasklist | grep -iE "warren|explorer" || true; fi
  if command -v journalctl >/dev/null; then sudo journalctl -u warren --no-pager | tail -50; fi
}
trap trouble ERR

say "a hub"
$hub hub --db "$db" --public-node-addr 127.0.0.1:7000 >hub.log 2>&1 &
until_true grep -q "warren hub is ready" hub.log

say "this device, by the hub's address alone"
installer $up 127.0.0.1 $name first >up.log 2>&1 &
installing=$!
until_true waiting
$hub approve "$code" --db "$db"
wait $installing
cat up.log
connected
until_true interface_is_on

if [ "${RUNNER_OS:-}" = macOS ]; then
  # What runs as root must not be a file that others can replace.
  service=$(plutil -extract ProgramArguments.0 raw /Library/LaunchDaemons/com.warren.device.plist)
  ls -ld "$(dirname "$service")" "$service"
  [ "$(stat -f %u "$(dirname "$service")") $(stat -f %u "$service")" = "0 0" ]
fi

say "down and up again, which is quick"
"$warren" down
"$warren" status | grep "warren is down"
"$warren" up | grep "is connected"
began=$SECONDS
until_true interface_is_on
[ $((SECONDS - began)) -lt 8 ]

say "the menu, which came by itself where there is a desktop"
is_down() { "$warren" status | grep -q "warren is down"; }
click() {
  for _ in $(seq 10); do
    if .github/click-menu.sh "$@" 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  .github/click-menu.sh "$@"
}
if [ "${RUNNER_OS:-}" = Linux ]; then
  DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address)
  export DBUS_SESSION_BUS_ADDRESS
  "$warren" tray --run &
else
  grep "warren is also in the" up.log
fi
click Disconnect
until_true is_down
click Connect
until_true connected
if [ "${RUNNER_OS:-}" != Linux ]; then
  click --picture menu.png "This computer"
fi

say "a new version"
installer $upgrade
until_true connected
until_true interface_is_on

say "and away"
"$warren" leave
installer $uninstall
for left in "$warren" /etc/systemd/system/warren.service \
  /Library/LaunchDaemons/com.warren.device.plist /Library/PrivilegedHelperTools/warren \
  "${LOCALAPPDATA:-}/warren/warren.exe" "$HOME/.warren" \
  "$HOME/Applications/warren.app" "$HOME/Library/LaunchAgents/com.warren.menu.plist" \
  "${APPDATA:-}/Microsoft/Windows/Start Menu/Programs/warren.lnk" \
  "${APPDATA:-}/Microsoft/Windows/Start Menu/Programs/Startup/warren.lnk"; do
  if [ -e "$left" ]; then
    echo "$left is still there"
    exit 1
  fi
done
if .github/click-menu.sh; then
  echo "the menu is still there"
  exit 1
fi
if $hub status; then
  echo "the service is still there"
  exit 1
fi
kill %1
