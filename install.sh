#!/bin/sh
# warren installer.
#   curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh
#   ... | sh -s -- hub [HUB FLAGS]        install and start a hub (systemd)
#   ... | sh -s -- up HUB [UP FLAGS]      install, and put this device on a network;
#                                         HUB is an address or a join code
#   ... | sh -s -- --upgrade              get the latest version, restart what runs
#   ... | sh -s -- --uninstall | --uninstall-hub
# Without args, it just installs the binary and prints the next step. Devices set
# up before 0.6 update themselves with the flags they were installed with
# (--join CODE, or --hub HOST:7000 --token TOKEN ...), so those keep working.
set -e

REPO="doedja/warren"

# Everything runs inside main(), called on the last line: under `curl | sh` a
# connection drop mid-stream must not execute a half-downloaded script.
main() {

# Escalate only when needed: root runs commands directly, others use sudo.
sudo=""
if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
  sudo="sudo"
fi

# Clean uninstall: stop the service, remove the key, remove the binary.
if [ "$1" = "--uninstall" ] || [ "$1" = "uninstall" ]; then
  if command -v warren >/dev/null 2>&1; then
    # Before 0.6 it was `node uninstall`.
    $sudo "$(command -v warren)" uninstall || $sudo "$(command -v warren)" node uninstall || true
  else
    echo "warren: binary not on PATH; nothing to run. Remove it manually if present." >&2
  fi
  if [ -f "$HOME/.termux/boot/start-warren.sh" ]; then
    rm -f "$HOME/.termux/boot/start-warren.sh"
    pkill -x warren >/dev/null 2>&1 || true
  fi
  echo "warren: uninstalled." >&2
  exit 0
fi

# Uninstall hub service
if [ "$1" = "--uninstall-hub" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    $sudo systemctl stop warren-hub 2>/dev/null || true
    $sudo systemctl disable warren-hub 2>/dev/null || true
    $sudo rm -f /etc/systemd/system/warren-hub.service
    $sudo systemctl daemon-reload
    echo "warren: hub service removed (state kept in /var/lib/warren)" >&2
  else
    echo "warren: systemd not found; cannot uninstall hub service" >&2
    exit 1
  fi
  exit 0
fi

os="$(uname -s)"
arch="$(uname -m)"

# Hub mode: `sh -s -- hub [HUB FLAGS]`. A bare `--hub` (nothing after it) is
# accepted too. `--hub HOST:PORT` is the node installer's flag, and it is what
# every auto-updating node re-runs from main, so it must keep meaning "node".
mode=node
case "${1:-}" in
  up) mode=up; shift ;;
  hub) mode=hub; shift ;;
  --hub) if [ "$#" -eq 1 ]; then mode=hub; shift; fi ;;
  --upgrade) mode=upgrade; shift ;;
esac
if [ "$mode" = hub ]; then
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "warren: the hub installer needs systemd. Run 'warren hub' yourself instead." >&2
    exit 1
  fi
  if [ "$(id -u)" != "0" ] && ! command -v sudo >/dev/null 2>&1; then
    echo "warren: the hub installer needs root or sudo." >&2
    exit 1
  fi
  # Extra flags go into the unit's ExecStart line. Allow only characters that
  # neither systemd nor the shell reinterpret (no spaces, quotes, $, %, ;, globs)
  # rather than attempt to escape them. Secrets are refused: the unit file is
  # world-readable, and the hub generates and stores its own.
  hub_flags=""
  for a in "$@"; do
    case "$a" in
      --admin-token* | --proxy-pass* | --enroll-token*)
        echo "warren: don't pass $a to the installer (it would sit in a world-readable unit file)." >&2
        echo "        The hub generates its own; change it later in the dashboard." >&2
        exit 1
        ;;
      *[!A-Za-z0-9_./:=,@+-]*)
        echo "warren: unsupported character in hub flag: $a" >&2
        exit 1
        ;;
    esac
    hub_flags="$hub_flags $a"
  done
fi

# Termux (Android) has no systemd/launchd, so it gets its own setup path below:
# a Termux:Boot script + wake lock + battery-exemption prompt instead of a service.
termux=0
case "${PREFIX:-}" in *com.termux*) termux=1 ;; esac

fallback() {
  echo "warren: no prebuilt binary for $os/$arch." >&2
  echo "On Windows, use install.ps1. Otherwise build from source:" >&2
  echo "  cargo install --git https://github.com/$REPO warren" >&2
  exit 1
}

# Android/Termux setup: automate the wake-lock + boot-restart + battery prompt
# that otherwise have to be done by hand. $dest is the installed binary, the
# arguments are the warren command to keep running.
setup_termux() {
  # CPU wake lock so Doze does not suspend the node (needs the termux-api pkg +
  # the Termux:API app). Best-effort; harmless if unavailable.
  pkg install -y termux-api >/dev/null 2>&1 || true
  termux-wake-lock >/dev/null 2>&1 || true

  # Boot script: re-acquire the lock and start warren on device boot. Runs only
  # once the Termux:Boot app is installed (one F-Droid install, opened once).
  bootdir="$HOME/.termux/boot"
  mkdir -p "$bootdir"
  {
    echo "#!$PREFIX/bin/sh"
    echo "termux-wake-lock 2>/dev/null || true"
    printf 'exec "%s"' "$dest"
    # Single-quote each arg ('\'' for embedded quotes): inside double quotes a
    # token containing `$` or backquote would expand/corrupt at boot time.
    for a in "$@"; do printf " '%s'" "$(printf '%s' "$a" | sed "s/'/'\\\\''/g")"; done
    echo ""
  } >"$bootdir/start-warren.sh"
  chmod +x "$bootdir/start-warren.sh"

  # The one step Android requires a tap for: battery-optimization exemption.
  am start -a android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS \
    -d package:com.termux >/dev/null 2>&1 || true

  echo "" >&2
  echo "warren is set up. Two one-time taps so it survives sleep and reboot:" >&2
  echo "  1. Install Termux:Boot and Termux:API from F-Droid, open each once." >&2
  echo "  2. Accept the battery-optimization dialog that just opened." >&2
  # One that runs already would hold on to this device's name.
  pkill -x warren >/dev/null 2>&1 || true
  nohup "$dest" "$@" >"$HOME/warren.log" 2>&1 &
  echo "warren: running in the background (log: ~/warren.log)." >&2
}

# Restart every warren service this machine has, on the new binary. The device's
# own comes last: it may be the one that started this update.
restart_services() {
  if command -v systemctl >/dev/null 2>&1; then
    for s in warren-hub warren-node warren; do
      if [ -f "/etc/systemd/system/$s.service" ]; then
        $sudo systemctl restart "$s"
        echo "warren: restarted $s" >&2
      fi
    done
  elif [ "$os" = Darwin ]; then
    agent="$HOME/Library/LaunchAgents/com.warren.node.plist"
    if [ -f "$agent" ]; then
      launchctl kickstart -k "gui/$(id -u)/com.warren.node" || true
    fi
    if [ -f /Library/LaunchDaemons/com.warren.device.plist ]; then
      $sudo launchctl kickstart -k system/com.warren.device
      echo "warren: restarted" >&2
    fi
  elif [ "$termux" = 1 ] && [ -x "$HOME/.termux/boot/start-warren.sh" ]; then
    pkill -x warren >/dev/null 2>&1 || true
    nohup "$HOME/.termux/boot/start-warren.sh" >"$HOME/warren.log" 2>&1 &
    echo "warren: restarted" >&2
  fi
}

# Hub service: one systemd unit, state (DB + TLS cert) in /var/lib/warren.
# The hub generates and persists every secret itself, so nothing secret is
# written into the world-readable unit file. $dest is the installed binary.
install_hub() {
  echo "warren: installing hub service..." >&2
  $sudo mkdir -p /var/lib/warren
  $sudo chmod 700 /var/lib/warren
  unit="$tmp/warren-hub.service"
  {
    echo "[Unit]"
    echo "Description=warren hub"
    echo "Wants=network-online.target"
    echo "After=network-online.target"
    echo ""
    echo "[Service]"
    echo "ExecStart=$dest hub --db /var/lib/warren/warren.db$hub_flags"
    echo "Restart=always"
    echo "RestartSec=5"
    echo ""
    echo "[Install]"
    echo "WantedBy=multi-user.target"
  } >"$unit"
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  $sudo install -m 0644 "$unit" /etc/systemd/system/warren-hub.service
  $sudo systemctl daemon-reload
  if ! $sudo systemctl enable warren-hub >/dev/null 2>&1 || ! $sudo systemctl restart warren-hub; then
    echo "warren: could not start the hub service; see: journalctl -u warren-hub" >&2
    exit 1
  fi

  # Wait for this start (not an older one in the journal) to finish setting
  # itself up, then print the banner from the hub's own stored settings.
  echo "warren: waiting for the hub to start..." >&2
  i=0
  while [ "$i" -lt 20 ]; do
    if $sudo journalctl -u warren-hub --since "$since" -o cat --no-pager 2>/dev/null | grep -q "warren hub up"; then
      break
    fi
    i=$((i + 1))
    sleep 1
  done
  if [ "$i" -ge 20 ]; then
    echo "warren: the hub did not report ready within 20 s; check: journalctl -u warren-hub" >&2
  fi
  $sudo "$dest" hub --info --db /var/lib/warren/warren.db$hub_flags >&2 || true
  echo "" >&2
  echo "  status: systemctl status warren-hub    logs: journalctl -fu warren-hub" >&2
  echo "  remove: curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- --uninstall-hub" >&2
}

# asset = warren-<os>-<arch>.tar.gz (see .github/workflows/release.yml)
case "$os" in
  Linux)
    case "$arch" in
      x86_64) asset="linux-x86_64" ;;
      aarch64 | arm64) asset="linux-arm64" ;;
      *) fallback ;;
    esac
    ;;
  Darwin)
    case "$arch" in
      x86_64) asset="macos-x86_64" ;;
      arm64 | aarch64) asset="macos-arm64" ;;
      *) fallback ;;
    esac
    ;;
  *) fallback ;;
esac

# Release assets are version-stamped (warren-<tag>-<os>-<arch>.tar.gz), so resolve
# the latest tag first instead of using the /latest/download/ shortcut.
fetch() { if command -v curl >/dev/null 2>&1; then curl -fsSL "$1"; else wget -qO- "$1"; fi; }
tag="$(fetch "https://api.github.com/repos/$REPO/releases/latest" | grep -m1 '"tag_name"' | cut -d'"' -f4)"
if [ -z "$tag" ]; then
  echo "warren: could not resolve the latest release tag." >&2
  exit 1
fi
url="https://github.com/$REPO/releases/download/$tag/warren-$tag-$asset.tar.gz"
# Checksum asset is named after the archive WITHOUT its extension:
# warren-$tag-$asset.sha256 (not .tar.gz.sha256).
sum_url="https://github.com/$REPO/releases/download/$tag/warren-$tag-$asset.sha256"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "warren: downloading $url" >&2
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$url" -o "$tmp/warren.tar.gz"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$tmp/warren.tar.gz" "$url"
else
  echo "warren: need curl or wget." >&2
  exit 1
fi

# Verify the download against the sha256 published next to it before extracting
# or running anything. Auto-update re-runs this script, so self-updates are
# covered too. Fail closed; WARREN_SKIP_VERIFY=1 bypasses (not recommended).
if [ "${WARREN_SKIP_VERIFY:-0}" != "1" ]; then
  expected="$(fetch "$sum_url" 2>/dev/null | awk '{print $1}' | head -n1)"
  if [ -z "$expected" ]; then
    echo "warren: could not fetch checksum ($sum_url)." >&2
    echo "        set WARREN_SKIP_VERIFY=1 to bypass (not recommended)." >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$tmp/warren.tar.gz" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$tmp/warren.tar.gz" | awk '{print $1}')"
  elif command -v openssl >/dev/null 2>&1; then
    actual="$(openssl dgst -sha256 "$tmp/warren.tar.gz" | awk '{print $NF}')"
  else
    echo "warren: no sha256 tool (sha256sum/shasum/openssl) to verify the download." >&2
    echo "        set WARREN_SKIP_VERIFY=1 to bypass (not recommended)." >&2
    exit 1
  fi
  if [ "$expected" != "$actual" ]; then
    echo "warren: checksum mismatch (expected $expected, got $actual). Aborting." >&2
    exit 1
  fi
  echo "warren: checksum verified (sha256)." >&2
fi

tar -xzf "$tmp/warren.tar.gz" -C "$tmp"
bin="$(find "$tmp" -type f -name warren | head -n 1)"
if [ -z "$bin" ]; then
  echo "warren: binary not found in archive." >&2
  exit 1
fi
chmod +x "$bin"


# If an older node service is already running, stop it first so its binary can be
# replaced (a running executable cannot be overwritten: ETXTBSY on Linux). It
# is restarted below by `node install`.
if [ "$mode" = node ] && [ "$#" -gt 0 ]; then
  if command -v systemctl >/dev/null 2>&1; then
    $sudo systemctl stop warren-node >/dev/null 2>&1 || true
  fi
  if command -v launchctl >/dev/null 2>&1; then
    launchctl unload "$HOME/Library/LaunchAgents/com.warren.node.plist" >/dev/null 2>&1 || true
  fi
fi

# Replace the binary by writing a sibling file and renaming it over the old
# one: a hub (or node) still running the old binary keeps its open copy, where
# a plain `cp` onto it would fail with ETXTBSY and abort the update.
put_bin() {
  $2 cp "$bin" "$1.new"
  $2 chmod 755 "$1.new"
  $2 mv -f "$1.new" "$1"
}

# Install to /usr/local/bin when root or it is writable; otherwise to
# ~/.local/bin (no sudo prompt for a plain binary install).
if [ "$mode" = upgrade ]; then
  # Wherever it is now, which may be more than one place.
  dest=""
  for old in /usr/local/bin/warren /Library/PrivilegedHelperTools/warren \
    "$HOME/.local/bin/warren" "$(command -v warren || true)"; do
    if [ -n "$old" ] && [ -f "$old" ] && [ "$old" != "$dest" ]; then
      dest="$old"
      if [ -w "$(dirname "$old")" ]; then put_bin "$old"; else put_bin "$old" "$sudo"; fi
      echo "warren: updated $old to $tag" >&2
    fi
  done
  if [ -z "$dest" ]; then
    echo "warren: nothing to upgrade; warren isn't installed here." >&2
    exit 1
  fi
  restart_services
  exit 0
elif [ "$mode" = hub ] || { [ "$mode" = up ] && [ "$termux" = 0 ] && { [ "$(id -u)" = 0 ] || [ -n "$sudo" ]; }; }; then
  # These run as root services, so the binary must not be user-writable.
  dest="/usr/local/bin/warren"
  $sudo mkdir -p /usr/local/bin
  put_bin "$dest" "$sudo"
elif [ "$(id -u)" = "0" ] || [ -w /usr/local/bin ]; then
  dest="/usr/local/bin/warren"
  put_bin "$dest"
else
  mkdir -p "$HOME/.local/bin"
  dest="$HOME/.local/bin/warren"
  put_bin "$dest"
  echo "warren: installed to $dest (add \$HOME/.local/bin to PATH)." >&2
fi
echo "warren: installed at $dest" >&2

if [ "$mode" = hub ]; then
  install_hub
elif [ "$mode" = up ] && [ "$termux" = 1 ]; then
  # Android: no systemd/launchd; wire up wake-lock + boot-restart + start now.
  setup_termux up --foreground "$@"
  # Show how joining goes, which may include a code to approve.
  sleep 4
  cat "$HOME/warren.log" >&2
elif [ "$mode" = up ]; then
  # Installs the service as it needs to, then connects.
  "$dest" up "$@"
elif [ "$#" -gt 0 ] && [ "$termux" = 1 ]; then
  setup_termux node run "$@"
elif [ "$#" -gt 0 ]; then
  # Register a boot service with the passed args.
  echo "warren: installing node service..." >&2
  # macOS uses a per-user LaunchAgent: it must be installed AS the user, never
  # under sudo. A root `launchctl` load targets the wrong domain and the agent
  # silently never starts. systemd (Linux) is a system service and does need
  # root, so only escalate there.
  if [ "$os" = "Darwin" ]; then
    "$dest" node install "$@"
  elif [ "$(id -u)" = "0" ]; then
    "$dest" node install "$@"
  elif [ -n "$sudo" ]; then
    $sudo "$dest" node install "$@"
  else
    "$dest" node install "$@"
  fi
else
  echo "" >&2
  echo "Next:" >&2
  echo "  warren up HUB      put this device on a network (HUB: its address or a join code)" >&2
  echo "  warren hub         run a hub here; to keep it running, use this script with: hub" >&2
fi
}

main "$@"
