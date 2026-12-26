#!/bin/bash
# try-menu.sh WARREN: the menu of a connected device does what it says. Part of
# try-it.sh.
set -euo pipefail
warren=$1
click() {
  for _ in $(seq 6); do
    if .github/click-menu.sh "$@"; then return 0; fi
    sleep 1
  done 2>why.txt
  cat why.txt
  return 1
}
until_status() {
  for _ in $(seq 40); do
    if "$warren" status | grep -q "$1"; then return 0; fi
    sleep 0.25
  done
  echo "the status never said: $1"
  "$warren" status
  return 1
}
trouble() {
  echo "it failed; what runs, and what the screen shows"
  case "${RUNNER_OS:-}" in
    Windows)
      tasklist | grep -iE "warren|explorer" || true
      .github/click-menu.sh --picture menu.png 2>&1 || true ;;
    macOS)
      ps -axo user,pid,command | grep -i "[w]arren" || true
      osascript -e 'tell application "System Events" to get name of every process' || true
      osascript -e 'tell application "System Events" to get entire contents of process "warren"' || true
      screencapture -x menu.png || true ;;
  esac
}
trap trouble ERR

if [ "${RUNNER_OS:-}" = Linux ]; then
  DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address)
  export DBUS_SESSION_BUS_ADDRESS
  "$warren" tray --run &
else
  # It came by itself, since there is a desktop.
  grep "warren is also in the" up.log
fi
click Disconnect
until_status "warren is down"
click Connect
until_status "is connected"
if [ "${RUNNER_OS:-}" != Linux ]; then
  click --picture menu.png "This computer"
fi
echo "the menu works"
