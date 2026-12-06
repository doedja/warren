# warren

**Turn devices you already own into your own private residential proxy pool.**

[![CI](https://github.com/doedja/warren/actions/workflows/ci.yml/badge.svg)](https://github.com/doedja/warren/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/doedja/warren?display_name=tag)](https://github.com/doedja/warren/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](#license)
![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20macos%20%7C%20windows-informational)

Run a tiny agent on any device you control: a home PC, a cheap Raspberry Pi or
TV box, a spare phone, a VPS at a friend's place. Each one dials out to your hub
and waits. You point your app, scraper, or browser at a single address, and
warren sends each request out through one of your devices, so the site sees that
device's ordinary home IP, not yours and not a flagged datacenter range.

The devices need nothing opened: no port-forwarding, no static IP, no fixed
hostname. They only ever dial *out*, so home routers, CGNAT, and phones all
work. It is yours end to end: no third-party proxy service, no bandwidth
marketplace, nobody else's traffic on your IPs. One small binary is both the hub
and the node.

> A warren is a network of connected burrows. Each device digs one burrow out to
> the hub; the hub is the warren your apps enter through.

## Quick start

**Install and start the hub** with one line. No secrets required: it generates
everything and shows you what to do next.

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- hub
```

The installer downloads the binary, sets up a systemd service, and starts the
hub (no systemd? run `warren hub` directly, or use Docker below). It prints a startup banner:

```

  warren hub is ready

  proxy       http://warren:fpp0m96xn53uz7tq047eee7f4x8ik2s7@203.0.113.7:8000
  dashboard   http://203.0.113.7:9000   (login: any user / i38cnl249qcm1te9jp3flnnf1dic6u6m)
  add device  warren node run --join warren1.MzQuMTAu...
  add proxies warren proxy import proxies.txt, or paste them in the dashboard

  enroll token  qqxh00clr6jtmup0hte467vjdpck1ojs      fingerprint  ebcc05c35edcda8fd3b75fbf5bcbbb8b766a181e81383bef055ae18a7fb4dd67
  203.0.113.7 was auto-detected; pass --public-node-addr/--public-proxy-addr if that is wrong.
  show this again: warren hub --info --db /var/lib/warren/warren.db

```

The proxy endpoint is ready immediately, even with no devices connected. The
dashboard runs on port 9000 by default.

**Add a device** by pasting the join line from the banner:

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- --join warren1.MzQuMTAu...
```

The device joins the pool, and the hub routes traffic through it. That is the
complete setup.

**Use the proxy** with any HTTP or SOCKS5 client (browsers, scrapers, curl):

```bash
curl -x http://warren:PASSWORD@203.0.113.7:8000 https://api.ipify.org
```

The hub picks a healthy device and sends the request out through it. The site sees
that device's IP.

## Add external proxies

Warren can route traffic through third-party proxies (HTTP, HTTPS, SOCKS4, SOCKS5)
alongside your own devices. Import them from a file, the dashboard, or start the
hub with `--proxy-file` to load them on every boot.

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

**Import from the dashboard:** paste proxies in the Import dialog, choose a default
scheme, optionally set a group name, and click Import. Warren shows a live preview
(parsing and de-duplicating) before you commit.

**Import from the command line:**

```bash
warren proxy import proxies.txt --scheme http
```

**Load on startup:**

```bash
warren hub --proxy-file /etc/warren/proxies.txt
# or set WARREN_PROXY_FILE=/etc/warren/proxies.txt
```

The hub imports the file at startup and re-imports it every 30 seconds if the file
changes (by mtime). Duplicates are skipped. Parsing errors are logged but do not
stop the hub.

**Manage upstreams:**

```bash
warren proxy list              # show all external proxies
warren proxy rm <name-or-id>   # delete one
```

The hub polls external proxies for health and location every 5 minutes using
`http://api.ipify.org/` by default. Override the plain-HTTP endpoint with
`--probe-url http://your-service.example/ip` or `WARREN_PROBE_URL`; the endpoint
must return the egress IP as its response body. HTTPS probe URLs are not supported.
The dashboard shows each proxy's status (healthy, degraded, down), exit IP, country,
and latency. Use Test to probe one on demand, or Prune to delete all proxies marked down.

## Routing

Warren routes by **username**. The base username is the proxy user you created
(printed in the banner). Add a suffix to control which exit (device or external
proxy) handles the request:

| Username format | Behavior |
|----------------|----------|
| `user` | Round-robin across the entire pool (devices + external proxies), biased toward healthy, low-latency exits. Automatic failover. |
| `user+name` | Pin one named exit. No fallback if it is down. |
| `user-session-KEY` | Sticky session: re-use the same exit for all requests with the same KEY while it stays healthy. Use any key (session ID, user ID, etc). |
| `user-region-COUNTRY` | Route through any exit whose detected country matches. No fallback to other regions. Case-insensitive, accepts full names like `Indonesia` or ISO-2 codes like `US`. |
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

## Dashboard

The dashboard starts by default on `0.0.0.0:9000`. Open it in a browser and log in
with any username and the admin password from the banner.

The dashboard shows:
- **Pool tab:** all exits (devices + external proxies) with live status, exit IP,
  country, success rate, and active connections. Filter by type, region, group, or
  health. Export the full list as text. Click an exit for details and actions
  (rename, test, enable/disable, delete).
- **Connect tab:** build proxy URLs with routing rules (region, group, type,
  session) and test them. Copy as URL, curl, env vars, or paste into your app.
- **Access tab:** manage proxy users, enrollment tokens, groups, and pending device
  approvals.
- **Activity tab:** live logs and hub info (ports, fingerprint, `/metrics`).
- **+ Add button:** add devices (copy join command per OS) or import external
  proxies.

The login password persists across restarts. To retrieve it after the initial
startup:

```bash
warren hub --info --db /var/lib/warren/warren.db
# or wherever your database is
```

## Docker

A zero-config [`docker-compose.yml`](examples/docker-compose.yml) is in
`examples/`. Bring it up with:

```bash
docker compose -f examples/docker-compose.yml up --build
```

The hub starts with auto-generated credentials and prints the banner in the logs.
The proxy is on `localhost:8000`, the dashboard on `localhost:9000`. State
(database, TLS cert) persists in a Docker volume. Optionally set
`WARREN_PUBLIC_NODE_ADDR` and `WARREN_PUBLIC_PROXY_ADDR` in the environment to
print a ready-to-paste join command.

For external proxies, mount a file and set `WARREN_PROXY_FILE=/data/proxies.txt`
in the compose environment.

## Concepts

### How it works

```
your app ──HTTP/SOCKS5──► hub ──picks exit──► device or external proxy ──► the site
                          routes by username  egress = that exit's IP
```

- **Devices dial out.** Each device opens one outbound TLS connection to the hub
  and keeps it alive. Nothing listens on the device. Home routers, CGNAT, and
  phones all work.
- **The hub is the front door.** Your app talks to the hub's proxy (HTTP CONNECT,
  SOCKS5, or plain HTTP, with username and password). The hub picks a healthy exit
  based on the routing username.
- **The exit makes the request.** A device connects to the target from its own
  network. An external proxy is dialed by the hub and tunneled through. The hub
  just relays bytes; for HTTPS it never sees plaintext.

### Why one binary

The usual way to build this is a stack: a mesh VPN (Tailscale) so the hub can
reach devices behind home routers, a proxy on every device (3proxy or gost), a
rotator (Rota), and scripts to wire it together. Each piece is its own install,
its own config, its own way to break. Phones need a manual tap for VPN. External
proxies need yet another tool.

Warren is that whole stack in one binary. Devices dial out, so there is no VPN and
no port-forwarding. The hub is the proxy and the rotator. External proxies are
first-class exits. You install one thing, it joins, done.

### Security

**TLS is on by default.** The hub generates a self-signed cert (persisted next to
the database, so the fingerprint stays stable) and devices pin that fingerprint.
The join code carries it, so you never type it. Only use `--no-tls` for hubs
reached over localhost or a tailnet.

Each device makes an ed25519 key on first run and proves it owns that key when it
connects. With an enrollment token (in the join code) the hub trusts the device
immediately; without one it appears as pending and you approve it in the dashboard.
You can revoke any device's key later. No key material travels over the wire (the
enrollment token does; under TLS it is encrypted, so treat it as a secret).

**Proxy credentials and external proxy passwords are stored plaintext** in the hub
database. Protect the database file (default `/var/lib/warren/warren.db` or
`./warren.db` if run by hand). The hub needs to read them to authenticate clients
and dial upstream proxies.

### What you get

- One proxy endpoint for a pool of your own devices plus external proxies, with
  automatic failover.
- **Rich routing:** by name, region, group, type, or sticky session.
- **HTTP CONNECT, SOCKS5, and plain HTTP** on one port, with auth, plus **UDP**
  via SOCKS5 UDP ASSOCIATE (DNS, QUIC, WebRTC) through devices.
- A **live web dashboard** to add devices, import proxies, approve devices, copy
  install commands, and see each exit's current IP, location, and health.
- **Encrypted device link** (TLS on by default; devices pin the hub's fingerprint).
- **No inbound** on devices; runs on Linux, macOS, Windows, and tiny ARM boxes.
- One static binary. No runtime, no database server (state is a local SQLite file).

## Reference

### Commands

One binary, four subcommands. Run any with `--help` for the full list.

#### `warren hub`

Runs the control plane and the client-facing proxy.

| flag | default | what it does |
|------|---------|--------------|
| `--listen` | `0.0.0.0:7000` | address devices dial |
| `--proxy-listen` | `0.0.0.0:8000` | address apps send proxy traffic to |
| `--admin-listen` | `0.0.0.0:9000` (unless `--no-dashboard`) | serve the dashboard |
| `--admin-token` | auto-generated and persisted | dashboard login password |
| `--no-dashboard` | off | disable the dashboard (which is on by default) |
| `--public-node-addr` | auto-detected if possible | address devices reach the hub on; used in join code |
| `--public-proxy-addr` | auto-detected if possible | proxy address shown in the dashboard |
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
`WARREN_PROXY_FILE`). An empty or blank value counts as unset.

#### `warren node run --join <code>`

Runs the agent on a device. The join code (from the banner or dashboard) fills in
everything; or pass the flags yourself.

| flag | what it does |
|------|--------------|
| `--join` | one-paste join code; fills in hub address, token, TLS, and fingerprint |
| `--hub HOST:7000` | the hub address, if not using `--join` |
| `--token` | join automatically; omit to wait for dashboard approval |
| `--name` | device name in the pool (defaults to hostname); must be unique |
| `--tls` `--hub-fingerprint FP` | use TLS and pin the hub (carried by `--join`) |
| `--insecure` | with `--tls`, skip fingerprint pinning (dev only) |
| `--key-file` | where the device keeps its identity key (default `~/.warren/node.key`) |
| `--auto-update` | re-run the installer when the hub reports a newer version (Unix only, off by default) |

#### `warren node install ...`

Takes the same flags as `node run` and registers a boot service (systemd, launchd,
or Windows scheduled task) so the device rejoins on reboot.

#### `warren node uninstall`

Clean removal: stops the service, deletes the key, removes the binary.

#### `warren proxy import <file> [--scheme http] [--group name]`

Import external proxies from a file (or `-` for stdin) into the database.
Requires `--db` to point at the hub database.

#### `warren proxy list`

Show all external proxies.

#### `warren proxy rm <name-or-id>`

Delete one external proxy.

#### `warren enroll --name <token-name>`

Mint a fresh enrollment token and print it. Use it to rotate tokens.

### Install details

Prebuilt binaries for Linux (x86_64/arm64), macOS (x86_64/arm64), and Windows
(x86_64) are on the [Releases](https://github.com/doedja/warren/releases/latest)
page. The installers download the right one and verify it against the published
`sha256` before extracting (set `WARREN_SKIP_VERIFY=1` to bypass, not
recommended).

**Hub install:**

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- hub
```

Installs the binary and registers a systemd service (`warren-hub`) with state in
`/var/lib/warren`; it starts on boot. Extra hub flags go after `hub`, e.g.
`sh -s -- hub --public-node-addr 203.0.113.7:7000`. Remove it with
`sh -s -- --uninstall-hub`.

**Node install:**

```bash
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- --join <code>
```

Windows (elevated PowerShell):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1))) -Join <code>
```

**Uninstall:**

Linux / macOS:

```bash
warren node uninstall
# or if warren is not on PATH:
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- --uninstall
```

Windows (elevated PowerShell):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/doedja/warren/main/install.ps1))) -Uninstall
```

Revoke the device's key in the dashboard too if you want the hub to forget it.

No prebuilt binary for your arch? Build from source:
`cargo install --git https://github.com/doedja/warren warren`.

### On a phone (Android via Termux)

A spare Android phone can be a node. Install [Termux](https://termux.dev) from
F-Droid (not the Play Store version, which is outdated), then:

```bash
pkg install curl
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- --join <code>
```

The installer drops the arm64 binary, starts the node, takes a CPU wake lock,
writes a boot-restart script, and opens the battery-optimization screen. Two
one-time taps finish it:

- Install **Termux:Boot** and **Termux:API** from F-Droid and open each once.
- Accept the **battery-optimization exemption** dialog.

After that the node survives sleep and reboot. Logs are in `~/warren-node.log`.

### Managing the node

The installer registers a boot service, so the node starts on reboot and restarts
if it crashes (systemd `Restart=always`, launchd `KeepAlive`).

| OS | start / restart | status / logs |
|----|-----------------|---------------|
| Linux | `systemctl restart warren-node` | `journalctl -u warren-node -f` |
| macOS | `launchctl kickstart -k gui/$(id -u)/com.warren.node` | `log show --predicate 'process == "warren"'` |
| Windows | `schtasks /Run /TN warren-node` | Task Scheduler |
| Termux | re-run `warren node run --join <code>` | terminal output |

Or run it in the foreground: `warren node run --join <code>`.

**Auto-update (opt-in, off by default).** Append `--auto-update` to the install
line and the node will upgrade itself when the hub reports a newer version (Unix
only):

```sh
curl -fsSL https://raw.githubusercontent.com/doedja/warren/main/install.sh | sh -s -- --join <code> --auto-update
```

It is off by default because a silent binary swap means the hub gets to run code
on every node, and a bad release propagates everywhere at once. A node one version
behind keeps serving, so manual reinstall is the safe default.

### Route a whole device (tun2socks)

The examples above are per-app. To send a whole machine (including UDP, QUIC, and
WebRTC) through the pool, point a tun2socks tool at warren's SOCKS5 endpoint,
which does UDP ASSOCIATE. With
[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel):

```yaml
# config.yaml
tunnel:
  name: tun0
  mtu: 8500
socks5:
  address: HUB
  port: 8000
  username: warren
  password: PASSWORD
  udp: udp
```

Then bring up the tun device and route traffic into it (OS-specific). Now every
connection from that device leaves through one of your exits.

### Good to know

- **What is proxied:** HTTP CONNECT, SOCKS5, and plain HTTP, auto-detected on one
  port. HTTPS over CONNECT is end to end: the target sees the exit's IP, the hub
  relays encrypted bytes, and the device resolves DNS (no DNS leak).
- **UDP, too.** SOCKS5 UDP ASSOCIATE egresses UDP datagrams (DNS, QUIC/HTTP3,
  WebRTC media) through devices. The relay shares the proxy's host:port on UDP.
  Caveats: the client must route UDP through the proxy (native SOCKS5-UDP apps or
  tun2socks do; browsers bypass SOCKS for WebRTC by default, the usual "WebRTC
  leak"); one association per client IP; UDP is not supported through external
  proxies.
- **How an exit is chosen:** round-robin across the pool, biased toward healthy,
  low-latency exits. An exit that fails three dials in a row is skipped until it
  recovers. Routing suffixes override this.
- **Failover:** the hub tries the best exit first and retries another if one
  fails. If no exit can serve, it errors out; it never quietly falls back to your
  real IP. A pinned `user+name` request fails rather than using a different exit.

### Prometheus metrics

The dashboard exposes Prometheus metrics at `/metrics` (HTTP Basic, any username +
the admin token). Metrics include nodes online, bytes per node and per user, dial
counts, and active UDP associations, for Grafana or alerting.

## Build from source

```bash
# needs rustup, stable >= 1.89; binary lands at target/release/warren
cargo build --release
# unit + end-to-end tests
cargo test
```

## License

Apache-2.0. Self-hosted, for devices you own. Use it on networks and accounts you
have permission to use.
