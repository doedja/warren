#!/bin/bash
# click-menu.sh LABEL...: click through warren's menu, as a person or a panel would.
# click-menu.sh --picture FILE LABEL...: open it that far, take a picture, and
# close it again.
set -euo pipefail
here=$(dirname "$0")
case "${RUNNER_OS:-$(uname)}" in
  Windows)
    exec powershell -NoProfile -ExecutionPolicy Bypass -File "$here/click-menu.ps1" "$@" ;;
  macOS | Darwin)
    exec osascript "$here/click-menu.applescript" "$@" ;;
  *)
    exec python3 "$here/click-menu.py" "$@" ;;
esac
