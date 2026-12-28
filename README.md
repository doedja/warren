# warren

**Your devices on one network, each reachable by name, and all of them usable as
your own residential proxy pool.**

[![CI](https://github.com/doedja/warren/actions/workflows/ci.yml/badge.svg)](https://github.com/doedja/warren/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/doedja/warren?display_name=tag)](https://github.com/doedja/warren/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license)
![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20macos%20%7C%20windows-informational)

Run a hub on any server. Then, on each device you own:

```bash
warren up hub.example.com
```

That's the setup. From then on:

```bash
ssh me@home-pc.warren              # reach any device by name, from anywhere
warren use home-pc                 # browse the web from home
curl -x localhost:1080 https://api.ipify.org     # send one request through the pool
```

Devices only ever dial *out* to the hub, so home routers, CGNAT and phones all
work with nothing opened or forwarded. It is yours end to end: one small binary
is both the hub and the device, with no account, no third party and nobody else's
traffic on your connections.

> A warren is a network of connected burrows. Each device digs one burrow out to
> the hub, and through the hub they all meet.

## Quick start

**1. The hub**, on a server your devices can reach:

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- hub
```

It makes its own certificate, passwords and database, runs as a service, and
prints the dashboard link and a command for adding devices. Open ports 7000
(devices), 8000 (proxy) and 9000 (dashboard) if the server has a firewall.

**2. Each device.** Paste the command the hub printed (the dashboard has one for
Windows and phones too):

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- up JOIN_CODE
```

The join code lets the device in by itself. Without one, give the hub's address
and approve the device by the link it shows:

```console
$ warren up hub.example.com

This device needs approval. Its code is 7K2M-9QXD.

  Open       http://hub.example.com:9000/#approve=7K2M-9QXD
  or run     `sudo warren approve 7K2M-9QXD` on the hub

Waiting...
laptop (198.19.0.2) is connected to hub.example.com.

  home-pc  198.19.0.3
  phone    198.19.0.4

  Proxy: http://localhost:1080
```

warren then runs in the background and comes back after a restart. On a desktop,
it also puts [its menu](#the-menu) on the screen.

## Using the network

| command | what it does |
|---------|--------------|
| `warren` or `warren status` | this device, the others, and what is in use |
| `warren use home-pc` | send all of this computer's traffic through a device |
| `warren use japan` | ...or through any exit in a country (also `jp`), or in a group (`warren use mobile`) |
| `warren use off` | back to this computer's own connection |
| `warren ssh me@home-pc` | ssh by name, also where there is no network interface |
| `warren down`, `warren up` | disconnect, and come back |
| `warren tray` | show the menu; `warren tray --off` removes it |
| `warren leave` | take this device off the network for good |
| `warren update` | get the latest release |
| `sudo warren uninstall` | remove warren from this device |

### The menu

On Linux, macOS and Windows desktops, a rabbit in the menu bar or system tray
does the everyday things without a terminal: connect and disconnect, choose an
exit, copy a device's address, decide what this computer offers, open the
dashboard. It is filled while connected, has a dot while an exit is in use, and is
only an outline while disconnected.

It is part of the same program and starts at login. `warren up HUB` turns it on
where there is a desktop, except over ssh or with `--no-tray`; run `warren tray` to
show it later. Quitting it, or removing it with `warren tray --off`, leaves the
device connected. On Linux and macOS it works for one user of the computer, the one
who last ran `warren up`.

GNOME shows such icons only with an extension, which Ubuntu includes:
[AppIndicator](https://extensions.gnome.org/extension/615/appindicator-support/).
To copy an address, Linux needs `wl-clipboard`, `xclip` or `xsel`.

### Names, exits and the proxy

**Names.** Every device is `NAME.warren` and has a fixed address in
198.19.0.0/16. Both work in every program: ssh, browsers, databases, file shares.
Whatever listens on the device is reachable, on every port, and so are services
that listen only on its own `localhost`.

**Exits.** While you use an exit, all TCP, UDP and DNS leaves through it. If it
goes offline, or the hub does, traffic stops instead of falling back to your own
connection, also after a restart of the computer.
Exits carry IPv4; IPv6 is refused meanwhile, so programs switch to IPv4 at once.
Addresses on the network you are on, such as your printer, stay direct.

**The local proxy.** `localhost:1080` takes HTTP and SOCKS5 without a password,
and only from this computer. It uses the exit from `warren use`, else any device.
Put an exit's name in as the user to pick one for that program alone:

```bash
curl -x http://home-pc@localhost:1080 https://api.ipify.org
curl -x socks5h://japan@localhost:1080 https://api.ipify.org
```

**What a device offers** is up to it: `warren up --no-share` keeps its internet
connection to itself, `warren up --shields-up` accepts no connections to it or
its local network. What a device may *do* is up to you: in the dashboard, turn
off "can use the network" and it only shares its connection and sees no others.

## Using the pool from anywhere

Apps on machines that aren't devices use the hub's proxy, HTTP or SOCKS5, with
the login the hub printed:

```bash
curl -x http://warren:PASSWORD@hub.example.com:8000 https://api.ipify.org
```

### Choosing an exit

Warren routes by **username**. The base username is the proxy user you created
(printed in the banner). Add a suffix to control which exit (device or external
proxy) handles the request:

| Username format | Behavior |
|----------------|----------|
| `user` | Round-robin across the entire pool (devices + external proxies), biased toward healthy, low-latency exits. Automatic failover. |
| `user+name` | Pin one named exit. No fallback if it is down. |
| `user-session-KEY` | Sticky session: re-use the same exit for all requests with the same KEY while it stays healthy. Use any key (session ID, user ID, etc). |
| `user-region-COUNTRY` | Route through any exit whose detected country matches. No fallback to other regions. Accepts names like `Indonesia` or ISO-2 codes like `US`; case and accents don't matter. |
| `user-group-NAME` | Route through any exit in the named group. Groups are enrollment token names (for devices) or the group assigned on import (for external proxies). |
| `user-type-device` | Use only your own devices. Exclude external proxies from the pool. |
| `user-type-external` | Use only external proxies. Exclude devices from the pool. |

Examples:

```bash
# Any healthy exit (device or external)
curl -x http://warren:PASS@hub:8000 https://api.ipify.org

# Pin to a specific device
curl -x http://warren+raspberrypi:PASS@hub:8000 https://api.ipify.org

# Sticky session (same exit for multi-step flows)
curl -x http://warren-session-checkout-ab12:PASS@hub:8000 https://store.example.com/step1
curl -x http://warren-session-checkout-ab12:PASS@hub:8000 https://store.example.com/step2

# Route by country
curl -x http://warren-region-Germany:PASS@hub:8000 https://api.ipify.org

# Route by group
curl -x http://warren-group-residential:PASS@hub:8000 https://api.ipify.org

# Only your own devices
curl -x http://warren-type-device:PASS@hub:8000 https://api.ipify.org

# Only external proxies
curl -x http://warren-type-external:PASS@hub:8000 https://api.ipify.org
```

The hub determines each exit's country from its detected IP (via
`api.ipify.org`), so an exit cannot spoof its location. UDP ASSOCIATE (for DNS,
QUIC, WebRTC) works through devices but is refused if you pin an external proxy.

## External proxies

Third-party proxies (HTTP, HTTPS, SOCKS4, SOCKS5) can join the pool next to your
devices. Paste them in the dashboard (**+ Add**), which shows what it understood
before anything is saved, or on the hub:

```bash
warren proxy import proxies.txt     # or - for stdin; --scheme and --group are optional
warren proxy list
warren proxy rm NAME
```

To load a file at every start, run the hub with `--proxy-file proxies.txt`; it is
read again a few seconds after a change. Duplicates are skipped.

**Supported formats** (one per line, blank lines and `#` comments ignored):

| Format | Example |
|--------|---------|
| `scheme://[user[:pass]@]host:port` | `http://proxy.example.com:8080`<br>`socks5://alice:secret@198.51.100.4:1080` |
| `host:port` | `proxy.example.com:8080` |
| `user:pass@host:port` | `alice:secret@proxy.example.com:8080` |
| `host:port:user:pass` | `proxy.example.com:8080:alice:secret` |
| `user:pass:host:port` | `alice:secret:proxy.example.com:8080` |

Schemes: `http`, `https`, `socks4`, `socks4a`, `socks5`, `socks5h`. Without a
scheme, warren uses the default you specify (usually `http`). IPv6 addresses must
be bracketed: `[2001:db8::1]:1080`. Lines with four colons are tried both ways;
if both parse, warren errors with a hint to use `user:pass@host:port`.

The hub checks each proxy's health and location every 5 minutes with
`http://api.ipify.org/`. Use another plain-HTTP address that answers with the
caller's IP through `--probe-url` or `WARREN_PROBE_URL`.

## Dashboard

On port 9000 of the hub. The printed link signs you in; the password alone works
too. It shows every exit with its status, IP, country and success rate, adds and
approves devices, imports proxies, builds and tests proxy addresses, and manages
proxy users and join tokens.

Lost the link? On the hub:

```bash
sudo warren hub --info
```

The dashboard speaks plain HTTP. If you open it over the internet, put it behind
HTTPS (a reverse proxy or a tunnel), or listen on `--admin-listen 127.0.0.1:9000`
and make the hub itself a device: `warren up localhost`, and then
`http://HUB_NAME.warren:9000` works on your devices only.

## How it works

```
laptop ──┐                       ┌── home-pc ──► the web, or home-pc itself
phone  ──┼──► hub (picks, relays)┤
any app ─┘    proxy :8000        └── external proxy ──► the web
```

- **Devices dial out.** Each keeps one TLS connection to the hub, and everything
  travels inside it. Nothing listens on the device.
- **The hub relays.** Traffic between devices goes through the hub, not directly
  between them, so its bandwidth and location matter. What a program encrypts
  (HTTPS, ssh) stays encrypted through the hub; what it doesn't, the hub could read.
- **The exit makes the request**, from its own network, and looks up names there.
- **`warren up` runs a small service** with a network interface (`warren0`, or
  `utun` on a Mac) and a resolver for `.warren`. Where it can't have one, such as
  on Android or without administrator rights, the local proxy, `warren ssh` and
  `warren nc` still work.

### If you know Tailscale

warren feels similar: one command to join, names for devices, exit nodes. It
differs in what sits in the middle. Tailscale connects devices directly to each
other, which is faster, and encrypts between them end to end. warren sends
everything through a hub you run, which is simpler, works on any network that
allows one outbound connection, and turns the same devices into a proxy pool with
rotation, sticky sessions and external proxies. There are no per-port access
rules: a device either may use the network or only shares its connection.

## Security

- **TLS is on by default.** The hub makes its own certificate and devices pin its
  fingerprint. A join code carries the fingerprint. `warren up ADDRESS` trusts the
  certificate it sees the first time, as ssh does, and refuses any other from then
  on. The approval code depends on that certificate too: if the hub knows no device
  with the code you see, don't approve.
- **Devices have keys.** Each makes an ed25519 key on first run and proves it owns
  it. Revoke a device in the dashboard and its connections end at once.
- **Secrets.** Join codes let a device in without asking, so treat them like
  passwords. The hub's database holds proxy passwords and tokens in plain text.
- **Devices trust each other.** One that may use the network can reach every
  other, its local network and its `localhost`, unless that one has `--shields-up`.

See [SECURITY.md](SECURITY.md) for the details and how to report a problem.

## Reference

### `warren up [HUB]`

`HUB` is an address or a join code, needed only the first time. Options stick
until changed.

| flag | what it does |
|------|--------------|
| `--name NAME` | what to call this device (default: its hostname) |
| `--no-share`, `--share` | keep its internet connection to itself, or share it (default) |
| `--shields-up`, `--no-shields-up` | refuse, or accept (default), connections to it and its local network |
| `--auto-update`, `--no-auto-update` | update by itself when the hub does; off by default, since it lets a release onto every device unseen |
| `--no-tls` | the hub runs with `--no-tls` |
| `--no-tray` | don't show [the menu](#the-menu) when joining |
| `--foreground` | run here until stopped instead of as a service |

`warren status --json` is for scripts. `warren nc HOST PORT` connects stdin and
stdout to a port, for `ProxyCommand` and the like.

### `warren hub`

Runs the hub. Every setting has a working default.

| flag | default | what it does |
|------|---------|--------------|
| `--listen` | `0.0.0.0:7000` | address devices dial |
| `--proxy-listen` | `0.0.0.0:8000` | address apps send proxy traffic to |
| `--admin-listen` | `0.0.0.0:9000` (unless `--no-dashboard`) | serve the dashboard |
| `--admin-token` | auto-generated and persisted | dashboard login password |
| `--no-dashboard` | off | disable the dashboard (which is on by default) |
| `--public-node-addr` | auto-detected if possible | address devices reach the hub on; used in join code |
| `--public-proxy-addr` | auto-detected if possible | proxy address shown in the dashboard |
| `--public-dashboard-url` | the hub's address, port 9000 | the dashboard address in approval links, if you serve it elsewhere (say, behind HTTPS) |
| `--proxy-file` | none | import external proxies from this file on startup and reload when it changes |
| `--enroll-token` | auto | join secret; if omitted and none exists, one is generated |
| `--proxy-user` / `--proxy-pass` | auto | a proxy login; if omitted and none exists, one is generated |
| `--no-tls` | off | turn TLS OFF (plaintext); only for localhost or a tailnet |
| `--tls-cert-dir` | next to `--db` | where the TLS cert lives (so the fingerprint is stable) |
| `--db` | `warren.db` | SQLite database (tokens, proxy users, device keys, external proxies) |
| `--info` | off | print the banner from stored settings and exit (no server started) |

Most flags also read an env var (`WARREN_ENROLL_TOKEN`, `WARREN_PROXY_USER`,
`WARREN_PROXY_PASS`, `WARREN_ADMIN_LISTEN`, `WARREN_ADMIN_TOKEN`, `WARREN_DB`,
`WARREN_TLS_CERT_DIR`, `WARREN_PUBLIC_NODE_ADDR`, `WARREN_PUBLIC_PROXY_ADDR`,
`WARREN_PUBLIC_DASHBOARD_URL`, `WARREN_PROXY_FILE`). An empty or blank value counts as unset.

Also on the hub: `warren approve [CODE]` lets a waiting device in (`--share-only`:
without using the network), and `warren enroll --name NAME` makes a new join code.
Devices that join with it form the group `NAME`.

### Installing

Binaries for Linux (x86_64, arm64), macOS (x86_64, arm64) and Windows (x86_64)
are on the [Releases](https://github.com/doedja/warren/releases/latest) page. The
installer picks one, checks its sha256 and does the rest:

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- WHAT
```

| `WHAT` | |
|--------|--|
| `up HUB [options]` | install, and put this device on a network |
| `hub [options]` | install and start a hub (Linux with systemd; its data is in `/var/lib/warren`) |
| `--upgrade` | get the latest release and restart what runs |
| `--uninstall`, `--uninstall-hub` | remove everything |

On Windows, in PowerShell, `-Up HUB`, `-Upgrade` and `-Uninstall` do the same:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1))) -Up HUB
```

**Android:** install [Termux](https://termux.dev) from F-Droid (the Play Store
version is outdated), run `pkg install curl`, then the same command as on Linux.
Install Termux:Boot and Termux:API too and open each once, and accept the battery
dialog, so it survives sleep and restarts. Its log is `~/warren.log`.

**Docker:** `docker compose -f examples/docker-compose.yml up --build` runs a hub;
its first log lines have the dashboard link and join command.

**Logs:** `journalctl -u warren` on Linux, `/var/log/warren.log` on macOS.

### Devices from before 0.6

They keep working with a 0.6 hub and only share their connection, as before. To
let one use the network, run the command for adding a device on it. It replaces
the older service and keeps its name. Then turn on "can use the network" for it in
the dashboard.

### Good to know

- **Failover:** an exit that fails three times in a row is skipped until it
  recovers, and a failed connection is tried on another. If you named an exit,
  only that one is used. Nothing ever falls back to the hub's or your own address.
- **UDP** (DNS, QUIC, WebRTC) works through devices, not through external proxies.
  From the hub's proxy it needs SOCKS5 with UDP ASSOCIATE and port 8000 open for
  UDP; one association per client IP.
- **On a Mac using an exit**, connections that come in from the internet to that
  Mac may not get their replies. Ones from its own network are fine.
- **Lines that lose packets**, such as weak wireless ones, can be several times
  faster with BBR. It is off by default: warren can't always tell such a line from
  one that is merely full, and then others on it get less. Switch it on where the
  line has room and few devices share it. It counts for what that computer sends:
  on a device (Linux), for downloads through it, and on the hub, for uploads. Run
  `sudo systemctl edit warren` (`warren-hub` on the hub), add these lines, and
  restart the service. `ss -ti` shows `bbr` while it is in use.

  ```ini
  [Service]
  Environment=WARREN_BBR=1
  ```
- **While a computer starts**, programs that run before warren does still use its
  own connection, exit or not.
- **Use one at a time:** an exit, or another VPN that takes all traffic.
- **Containers** on Linux without systemd-resolved keep the resolver they started
  with. If names stop working in one after `warren up` or `warren down`, restart it.

### Prometheus metrics

The dashboard exposes Prometheus metrics at `/metrics` (HTTP Basic, any username +
the admin token). Metrics include nodes online, bytes per node and per user, dial
counts, and active UDP associations, for Grafana or alerting.

## Build from source

```bash
# needs rustup, stable >= 1.91; the binary lands at target/release/warren
cargo build --release
cargo test
```

On Windows, put `wintun.dll` next to the binary for the network interface
(`.github/get-wintun.ps1 target/release`).

## License

Apache-2.0. Self-hosted, for devices you own. Use it on networks and accounts you
have permission to use.
