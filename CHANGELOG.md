# Changelog

All notable changes to warren. Format follows [Keep a Changelog]; the release
workflow publishes each version's section here as its GitHub release notes.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/

## [0.8.1] - 2026-12-28

### Fixed

- **Country codes work**, as the README has long said: `user-region-US`, and now
  also `warren use us`. Before, only the full name did.
- A country is found under each of its names. The service that says where an exit
  is calls some countries by two, so `user-region-Turkey` missed the exits in
  "Türkiye", and `user-region-Netherlands` those in "The Netherlands".

### Added

- **`WARREN_BBR=1`** for lines that lose packets, such as weak wireless ones. In
  simulations, one device then downloaded 3 to 10 times as fast on most of them, and
  no faster on some. It is off by default, because on a line that is merely full and
  shared by many devices, others can get less. The README says how to switch it on.
  Linux only.

## [0.8.0] - 2026-12-28

warren gets faster and steadier, most of all on slow or bad lines and with many
devices or exits. Update the hub first, then the exits, then the other devices.
Until then, old and new versions work together.

### Faster

- **Browsing stays quick beside a large transfer.** Through an exit with
  10 Mbit/s, a small page then takes about half a second instead of almost one,
  and at 40 Mbit/s a third instead of two thirds. The hub and devices on Linux do
  this.
- **Back in about a second after the hub restarts.** A device that had lost its hub
  a few times waited up to 37 seconds every time. Devices are also back within
  seconds after the computer wakes from sleep.
- **A hub answers right after it starts.** One that isn't told its public address
  looked it up first, for up to 3 seconds. It now also finds the address if the
  network comes up later.
- **Restarting or updating a device** no longer waits 20 seconds for connections
  that nobody uses, so an only exit is back almost at once.
- **Many devices.** After a restart, thousands of devices are back within seconds. A
  thousand new ones join with a code in about a second, also with a slow disk.
- **Many exits.** A hub opens connections about 8 times faster with 1,000 external
  proxies and 19 times with 10,000. The dashboard stays quick, downloads about a
  tenth, and no longer makes traffic stutter while it's open.
- **External proxies** that worked before a restart are used right away, with their
  countries, instead of after minutes. Added ones are used within seconds. A long
  list is imported in a moment and holds nobody up. SOCKS5 proxies with a login
  connect up to ten times faster.
- **UDP through an exit** (HTTP/3, games) no longer looks up the name for every
  packet, and the first packet saves a round trip.
- **Less work** for the processor in fast transfers and with hundreds of
  connections, and about four times less to download for an idle computer with the
  desktop menu.
- `warren up` says that you're connected as soon as you are.

### Fixed

- **Uploads could lose their end** without an error if the program finished sending
  before the server had read everything.
- **Slow downloads could stand still for good** with an exit in use, if the program
  read more slowly than its data came in.
- **Cancelled downloads stayed open at the exit** until the server gave up, and held
  memory there. After 2,048 of them the exit lost its link. Updating the hub is
  enough for this.
- **A torrent client or a scanner on the same computer** no longer holds up web
  pages, names and mail.
- **More than 64 connections through one exit** work again if no other exit has
  room: up to 750 for proxy clients.
- **Hubs and devices carry thousands of connections** instead of about 980 (240 on
  macOS), and a hub that is full stays within reach for devices and the dashboard.
- **More than about 5,000 devices or external proxies**: devices got no addresses,
  names or exits from such a hub.
- **Every exit gets its country**, also with more than 45 of them.
- A burst of new connections could leave a device out of reach for up to 75 seconds,
  or stop its UDP.
- A new hub could fail to start if another `warren` command opened its database at
  the same moment.
- Hubs and websites with several addresses are reached if one of them doesn't
  answer.

### Good to know

- If a UDP server gets a new address behind the same name, an open connection
  follows after about 10 seconds.
- Next to a scan, connections to ports from 1024 up can still be refused for a
  moment.
- When a device restarts, connections through it that have been silent for 5 seconds
  end at once. Running transfers still get up to 20 seconds.
- An answer that a program leaves unread for an hour, after it has finished sending,
  is given up.

## [0.7.0] - 2026-12-26

### Added

- **A menu on the desktop**, on Linux, macOS and Windows: a rabbit in the menu bar
  or system tray to connect and disconnect, choose an exit, copy a device's
  address, decide what this computer offers, and open the dashboard. It follows
  what happens as it happens, says so when internet is paused because an exit
  can't be reached, and offers to stop using it.
- `warren up HUB` turns it on where there is a desktop (`--no-tray` doesn't).
  `warren tray` shows it at any time, and `warren tray --off` removes it. It is part
  of the same program, starts at login, and goes when warren is uninstalled.

On GNOME, it needs the AppIndicator extension, which Ubuntu includes. It works
with older hubs too, except for opening the dashboard, which needs a 0.7 hub.

## [0.6.1] - 2026-12-26

### Fixed

- **Exits on networks that have only IPv6**, such as some phone hotspots: with an
  exit in use, a device there could not find its hub again, so it had no internet
  until `warren use off`. Nothing went around the exit.
- The installer no longer prints a harmless `curl: (23)` error.

## [0.6.0] - 2026-12-26

warren is now a private network of your devices, and still a proxy pool. Join
with one command, reach every device by name, and send a whole computer's
traffic through any of them.

### Added

- **`warren up HUB`** puts a device on the network, with the hub's address or a
  join code. It sets itself up as a service, so nothing else is needed. Without a
  join code, the device shows a link; open it and click Approve.
- **`warren status`**, **`down`**, **`leave`**, **`update`** and **`uninstall`** do
  what they say.
- **Names.** Every device is reachable as `NAME.warren`, on every port, from any
  program: `ssh me@home-pc.warren`. Each also has a fixed address in
  198.19.0.0/16.
- **`warren use DEVICE`** sends all of a computer's TCP, UDP and DNS through a
  device, a country or a group, or through an external proxy (no UDP).
  `warren use off` stops. If the exit or the hub goes away, traffic stops rather
  than leaving from your own address, also after a restart.
- **A proxy on `localhost:1080`** on every device, HTTP and SOCKS5, without a
  password. A username picks the exit: `http://japan@localhost:1080`.
- **`warren ssh`** and **`warren nc`** reach devices where there is no network
  interface, such as on Android.
- **A network interface** on Linux, macOS and Windows that all of this runs on. No
  extra software; the Windows archive includes the WireGuard project's
  `wintun.dll`.
- **What a device offers** is up to it: `warren up --no-share` keeps its internet
  connection to itself, `--shields-up` accepts no connections.
- **What a device may do** is up to you: in the dashboard, let it use the network
  or only share its connection.
- **On the hub:** `warren approve`, and `--public-dashboard-url` for approval links
  when the dashboard is served elsewhere.
- **Dashboard:** a link that signs you in, a sign-in page and sign-out, approval by
  link, and one command per system for adding a device.
- **Installers:** `install.sh up HUB` and `install.ps1 -Up HUB`, and `--upgrade` /
  `-Upgrade`.

### Changed

- **Devices from before 0.6 keep working** and only share their connection, as
  before. Run `warren up HUB` on one to move it over; it keeps its name and
  approval. Then turn on "can use the network" for it in the dashboard.
- Two devices can't have names that lead to the same `NAME.warren`, such as
  `home_pc` and `home-pc`. Those that already do can stay.
- Building from source needs Rust 1.91 (was 1.89).
- `warren node` still works but is no longer shown in the help.

### Fixed

- A device the hub turns down now learns why. The reason was lost, and the device
  only said that the handshake failed.
- When a device goes offline or is shutting down, connections being made through it
  move on to another at once instead of waiting 15 seconds.
- A device that reconnected within the same second was turned down once.
- `--admin-token` without `--admin-listen` turned the dashboard off. Now it only
  sets the password.

### Security

- `serde_json` 1.0.157 fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
  RUSTSEC-2026-0659.
- Joining by address trusts the hub's certificate the first time, as ssh does, and
  only that one afterwards. A join code carries the fingerprint and trusts nothing
  else. The code a waiting device shows depends on the certificate it saw, so one
  that was shown an impostor's can't be approved on the real hub.
- Only the device that was asked to make a connection can report that it failed;
  any device could, for any connection.

### Known limits

- Traffic between devices goes through the hub, not directly.
- Exits carry IPv4. IPv6 is refused while one is in use.
- On a Mac that uses an exit, connections coming in from the internet may not get
  their replies. Those from its own network are fine.
- While a computer starts, programs that run before warren does still use its own
  connection.

## [0.5.1] - 2026-12-06

Dependency-only release: clears every `cargo audit` warning in 0.5.0. No
behavior or protocol change; 0.5.1 nodes and hubs work with 0.5.0 and older
ones exactly as before.

### Security

- Removed `heapless` 0.7.17 and the crates it pulled in, by turning off
  `postcard`'s unused default feature (warren only needs `alloc`):
  - nine `heapless` soundness advisories, RUSTSEC-2026-0574 through
    RUSTSEC-2026-0582;
  - the unmaintained `atomic-polyfill` (RUSTSEC-2023-0089);
  - the yanked `spin` 0.9.8.

  `postcard` stays at 1.1.3, so the wire format is unchanged.
- `tokio` 1.54.1 fixes RUSTSEC-2026-0386 (`AsyncFd` I/O safety).
- `pin-project-lite` 0.2.19 replaces the yanked 0.2.17.
- CI's dependency audit now fails on unsound or yanked crates, not only on
  vulnerabilities.

## [0.5.0] - 2026-12-06

Major release: external proxies, dashboard redesign, and zero-config hub startup.

### Security

- Minimum Rust is now 1.89 (was 1.88): `rusqlite` 0.43 bundles a SQLite
  without CVE-2026-119375 (RUSTSEC-2026-0459), and `ed25519-dalek` 3 /
  `curve25519-dalek` 5.1 fix RUSTSEC-2026-0620. Existing node keys and
  signatures are unchanged (ed25519 is standardized).

### Added

- **External proxy support.** Route traffic through third-party HTTP, HTTPS,
  SOCKS4, and SOCKS5 proxies alongside your own devices. Import from files,
  the dashboard, or `--proxy-file` for boot-time loading. The hub probes health
  and location every 5 minutes. External proxies appear in the unified pool and
  support all routing modes except UDP.
- **New routing selectors:** `user-type-device` and `user-type-external` restrict
  the pool to one kind of exit.
- **Dashboard on by default.** The hub starts the dashboard on `0.0.0.0:9000`
  without flags, generates and persists an admin token, and prints it in the
  banner. No secrets to invent.
- **Public IP auto-detection.** When `--public-node-addr` is not set, the hub
  detects its public IP (via `icanhazip.com`) and uses it in the banner and join
  codes. No manual configuration on VPS.
- **`warren hub --info`** prints the banner from stored settings (addresses,
  tokens, join command) without starting the hub. Useful to recover setup details
  after the initial run.
- **Hub installer:** `curl -fsSL .../install.sh | sh -s -- hub` installs the hub
  as a systemd service (`warren-hub`) with state in `/var/lib/warren` and prints
  the banner. Extra hub flags go after `hub`; `--uninstall-hub` removes it.
  Node installs (`--join CODE`, or the older `--hub HOST:PORT` that auto-update
  uses) are unchanged.
- **`warren proxy import`**, `warren proxy list`, `warren proxy rm` for external
  proxy management from the CLI.
- **Extended `/api/info`:** now includes `node_port`, `proxy_port`, `admin_port`,
  `auth_required`, `pending_count`, and `addr_inferred` for dashboard logic.
- **`PATCH /api/users/:username`** to rotate proxy user passwords. Requires the
  `X-Warren-Admin` header.
- **Unified pool API:** `/api/pool` returns a combined view of devices and
  external proxies with status, location, latency, and success rate.
- **Route testing:** `/api/test-route` accepts a routing username and tests the
  selected exit without proxying real traffic.
- **Upstream admin API:** `/api/upstreams` (list), `/api/upstreams/import` (with
  `dry_run` preview), `PATCH`/`DELETE /api/upstreams/:id`, per-proxy and bulk
  health tests, and `/api/upstreams/prune` to remove proxies marked down.
  `/api/proxies?kind=device|external|all` (default `device`, unchanged output).
- **`--probe-url` / `WARREN_PROBE_URL`** sets the plain-HTTP endpoint used to
  learn each exit's IP (default `http://api.ipify.org/`), for networks that
  cannot reach it.

### Changed

- **External proxies are never served without proxy authentication.** If the
  hub has no proxy users, routing ignores external proxies, every import path
  refuses (`409` from the API), and the last user cannot be deleted while
  external proxies exist.
- **Admin API errors** now return `{"error": "..."}` with a plain-English reason
  (status codes unchanged).
- **`GET /api/users`** now includes each user's password (behind admin auth) so
  the dashboard can build ready-to-paste proxy URLs.
- **Failover across exits** is capped at 30 s in total, so a pool with several
  dead exits fails fast instead of timing out per exit.
- **Dashboard redesign.** Four tabs (Pool, Connect, Access, Activity) replace the
  old single-page layout. The Pool tab shows a unified table of devices and
  external proxies with filtering, search, and per-exit actions. The Connect tab
  builds proxy URLs with live route testing. Import flow uses server-side parsing
  with live preview.
- **Startup banner** now includes the dashboard URL and login, one-paste join
  command, and a hint for adding external proxies. Admin token and proxy
  credentials are shown with clear labels.
- **Settings persistence.** Admin tokens, public addresses, and auto-generated
  credentials are stored in a `settings` table and reused across restarts.
- **Friendlier error messages.** Port binding errors suggest which flag to change.
  Database write errors show the path and hint at permission fixes.
- **Docker zero-config.** The compose example works with no required env vars.
  The hub generates everything and prints it in logs.
- **README rewrite** with Quick Start (one-line hub install), external proxy docs,
  full routing table, and tightened reference sections.

### Fixed

- Node port and proxy port are now introspected from actual bound listeners and
  returned in `/api/info`, fixing hardcoded port assumptions in the dashboard.
- Empty enrollment tokens from older versions are removed at startup instead of
  shadowing explicit tokens.
- Blank optional env vars (like `WARREN_ADMIN_LISTEN=""`) are treated as unset,
  fixing Docker compose edge cases.

## [0.4.11] - 2026-06-10

Security and robustness release from a full-codebase audit. Update nodes
(auto-update picks it up) and redeploy hubs.

### Security

- **Node TLS pinning now verifies the handshake signature.** The pinned-cert
  verifier accepted any CertificateVerify, and the hub's self-signed cert is
  public, so an active man-in-the-middle could present the real cert with its
  own key, complete the handshake, and read the tunnel (including the
  enrollment token in the node's Hello). Signature verification now runs
  through the real rustls crypto provider; pinning is unchanged otherwise.
- Proxy auth fails closed: a store error (locked or broken database) used to
  disable authentication for that connection, briefly turning the pool into an
  open relay. Node-name uniqueness checks fail closed the same way.
- The enrollment replay-guard map is pruned past the timestamp skew window; it
  previously grew without bound on attacker-minted keypairs.
- Node identity and hub TLS key files are created with mode 0600 from the
  start (no world-readable window between write and chmod).
- The unix self-update command and systemd unit now shell-quote the hub
  address, token, and fingerprint.
- Release workflow actions are pinned to commit SHAs (the job holds a write
  token, so a hijacked action tag could have published attacker binaries with
  matching checksums). CI runs with a read-only token.
- `install.sh` runs inside a function called on the last line, so a truncated
  `curl | sh` cannot execute a partial script; Termux boot-script arguments
  are single-quoted.
- Geo/public-IP lookups (plaintext HTTP) cap the response at 64 KB.
- The dashboard asks for confirmation before deleting the last proxy user
  (zero users disables proxy authentication entirely).

### Fixed

- Two nodes enrolling concurrently with the same name could both be approved
  and then permanently reject each other on reconnect; the name check and
  approval are now atomic.
- Two SOCKS5 UDP clients behind one NAT IP no longer tear down each other's
  association on disconnect.
- A failed auto-update no longer wedges updates until the process restarts;
  the debounce re-arms 10 minutes after launching the installer.
- `node install --join CODE --insecure` keeps `--insecure` in the service
  command (the service used to crash-loop on a missing fingerprint).
- Node dials time out after 10s instead of hanging in the OS SYN-retry path
  and holding up shutdown drains; the node's real dial-failure reason now
  shows in the dashboard instead of a generic "dial timed out".
- Absolute-URI HTTP proxy requests handle bracketed IPv6 hosts and reject
  invalid ports instead of silently sending the request to port 80.
- SOCKS5 replies 0x08 (address type not supported) to unknown address types
  instead of closing the connection without a reply.
- Hub accept loops back off briefly on accept errors instead of hot-spinning
  at 100% CPU when out of file descriptors; the node-link TLS handshake is
  time-bounded; the sticky-session cap is enforced hard (oldest evicted).
- Creating a proxy user with a reserved routing marker in the name returns
  400 instead of 500.

## [0.4.10] - 2026-06-08

### Fixed

- Windows uninstall now removes the node key created under the SYSTEM profile.
  The boot task runs as SYSTEM, so the identity lives at
  `...\System32\config\systemprofile\.warren\node.key`, but uninstall runs as the
  elevated admin user and only cleared that user's profile. The stale key
  survived, so a reinstall reused the old identity and the hub kept the node on
  its previous approval (you had to revoke the key on the hub to re-enroll).
  Uninstall now clears the SYSTEM-profile key path explicitly.

## [0.4.9] - 2026-06-08

### Security

- Region routing can no longer be spoofed by a node. A connected node's
  self-reported IP, country, and city are now treated as display-only; the hub
  uses the control-connection peer address and its own geo lookup for all routing
  decisions, so a malicious node cannot claim another country to capture
  `user-region-*` traffic.
- Revoking a node key in the dashboard now tears down that device's live link
  immediately. Previously the key was removed (blocking reconnect) but an
  already-connected device kept proxying until it disconnected on its own.
- Enrollment is replay-protected. Each Hello must carry a timestamp strictly
  newer than the last one accepted for that key, so a captured Hello cannot be
  replayed inside the skew window to displace the live link.
- State-changing admin routes (create/delete tokens, users, keys; approve/deny
  devices) now require an `X-Warren-Admin` request header in addition to the
  Basic-auth token. The dashboard sends it automatically; a cross-site page
  cannot, which blocks CSRF. Scripts driving these routes add
  `-H "X-Warren-Admin: 1"` (read-only `GET`s are unaffected).
- DoS hardening on the public listeners: a per-IP cap on concurrent node links, a
  bounded proxy-handshake timeout, and a cap on the pending-enrollment table.
- The TLS certificate and key files are written with `0600` permissions on Unix,
  matching node identity-key handling.

### Fixed

- HTTP `CONNECT` now parses bracketed IPv6 targets (`[::1]:443`) and bare hosts
  (defaulting to port 443) instead of rejecting them.
- UDP node selection now applies the same recent-failure health window as TCP, so
  a recovered node is no longer wrongly excluded from UDP associations.
- Sticky sessions over SOCKS5 UDP now pin to the session's device, matching TCP.
  Previously `user-session-KEY` silently spread datagrams across the whole pool.
- A device may no longer enroll under a name already in use by a different key,
  which previously made `user+name` routing ambiguous.
- SOCKS5 UDP replies for domain names longer than 255 bytes are dropped rather
  than truncated into a malformed datagram.
- Empty proxy usernames and passwords are rejected server-side (was only checked
  in the dashboard).

### Changed

- Deleting an enrollment token in the dashboard now asks for confirmation.
- A node connecting in plaintext to a TLS hub now fails with a pointed hint
  (use the join code or `--tls`) instead of an opaque handshake error.
- launchd plist generation XML-escapes interpolated paths and arguments.
- A client that connects but sends no bytes is logged at debug level.
- README: minimum Rust is 1.88 (was 1.74); UDP egress targets may be IPv4 or
  IPv6 (was documented as IPv4-only).

## [0.4.8] - 2026-06-04

### Fixed

- Hub log no longer floods with `rustls ... Illegal SNI extension` warnings.
  Internet scanners probing the exposed node port present the host IP as the TLS
  SNI; rustls warned on every one. The warning was harmless (the SNI is ignored,
  node auth is the app-layer enroll token) but buried real warnings in the
  dashboard log card. That one rustls target is now filtered below WARN.
- Dashboard no longer shows a healthy node as unhealthy next to a contradictory
  "100%" success rate. Two fixes: (1) the node Health counter now expires a run
  of failures after 60s with no new failure (a successful dial still resets it
  instantly), so a node that stopped failing or went idle recovers instead of
  sticking red until its next success, and transient dead-target timeouts no
  longer pin an otherwise-fine node. (2) the Success column floors to one decimal
  instead of rounding, so "100%" shows only when every dial succeeded. The
  expired health count also feeds routing order and the `/metrics` gauge.

### Changed

- Node auto-update is now staggered across the fleet. A hub redeploy announces
  the new version to every `--auto-update` node at once; previously they all
  re-ran the installer and restarted together, so the whole pool blinked out.
  Each node now waits a random delay (up to 5 min) before updating and keeps
  serving until it fires, so updates roll one node at a time (version tolerance
  keeps the not-yet-updated nodes routable). Debounced so a repeated announce
  does not stack timers. Single-node setups are unaffected (nothing to stagger).

### Security

- The admin/`/metrics` Basic-auth token is now compared in constant time, so it
  cannot be recovered by timing how long a wrong token takes to reject.

## [0.4.7] - 2026-06-03

### Fixed
- Unix `--auto-update` could take a node down instead of upgrading it. The node
  launched `install.sh` as a child process, and the installer stops the
  warren-node service to swap the binary, which killed the still-running
  installer (its parent died) before the swap finished: service stopped, binary
  not replaced, node offline until a manual reinstall. The updater now runs
  detached from the service: a systemd transient unit on Linux (its own cgroup,
  independent of the warren-node unit's restart), or a new session via `setsid`
  elsewhere (so launchd's process-group teardown does not reach it). This mirrors
  the Windows detached-helper design added in 0.4.6. Node-side only; reinstall a
  node once to pick up the fixed updater.

## [0.4.6] - 2026-06-03

### Fixed
- A node that reconnected over a half-open link (the old TCP connection never
  sent a FIN, common on Windows) was silently dropped from the routable set even
  though its new connection was alive. The hub keyed a node only by its stable id
  and removed every entry with that id, so when the dead-peer timer reaped the
  stale duplicate connection (~75s after the node had already reconnected) it
  evicted the live reconnected entry too. The node stayed "ghost-connected" (TCP
  up, replying to pings) but invisible on the dashboard and carrying no traffic
  until a restart. Each connection now carries a unique sequence: a reconnect
  displaces the old entry on enroll, and the stale reap removes only its own
  connection, never the live one. Hub-only fix, no protocol change.

### Added
- Windows nodes support opt-in `--auto-update`. The running `.exe` is locked, so
  a detached PowerShell helper waits for the node process to exit, then re-runs
  `install.ps1` to swap the binary and restart the service. Off by default, like
  the unix path; `install.ps1` gained an `-AutoUpdate` switch and the dashboard
  auto-update toggle now applies to the Windows install command too.
- CI gained an MSRV (Rust 1.74) build job and a `cargo audit` job, so the
  declared minimum toolchain and dependency advisories are both enforced.

## [0.4.5] - 2026-06-02

### Fixed
- Windows node install failed with "The task XML contains a value which is
  incorrectly formatted or out of range" (the restart Interval `PT15S` is below
  the Task Scheduler 1-minute minimum, and hand-written task XML is order-
  sensitive). The startup task is now built with PowerShell's ScheduledTask
  cmdlets, which generate valid XML: restart-on-failure every 1 minute, no
  execution time limit, run-on-batteries, SYSTEM at boot. If PowerShell is
  unavailable it falls back to the flat `schtasks` boot task, so install never
  hard-fails.

## [0.4.4] - 2026-06-02

### Added
- Node groups via enrollment tokens. The token's name is now a group label:
  every node that joins with a given token belongs to that group, and a client
  can route through the whole group with the proxy username `user-group-NAME`
  (case-insensitive, no fallback if the group is empty), alongside the existing
  `+device`, `-region-`, and `-session-` selectors. Pure hub-side routing, no
  protocol change, existing nodes unaffected.
- Dashboard: each node shows its group as a badge next to its name; each
  enrollment token has a "rename" button (renaming relabels the group; connected
  nodes pick up the new label on their next reconnect) and a "copy group cmd"
  button that yields the ready `user-group-NAME` curl.

### Changed
- Enrollment-token names are now validated on create and rename (the name
  doubles as the `user-group-NAME` routing selector). Names are restricted to
  `[A-Za-z0-9._-]` and may not contain the reserved routing markers
  (`-region-`, `-session-`, `-group-`), so a name can no longer break the copied
  group curl or be silently swallowed by `parse_route`. The API rejects an
  invalid or empty name with 400.

## [0.4.3] - 2026-06-02

### Fixed
- macOS node install no longer requires (and must not use) `sudo`. A launchd
  LaunchAgent is per-user: when the installer ran it under `sudo`, the root
  `launchctl load` targeted the wrong domain, so the agent silently never
  started and the node never appeared on the hub. `install.sh` now installs the
  service as the user on macOS, and `node install` loads into the user's GUI
  domain (`gui/<uid>`).
- macOS install run as root anyway (`sudo sh install.sh`, or a root shell) now
  resolves the real login user (`SUDO_USER`, else the console session owner),
  bootstraps into that user's domain, and `chown`s the plist back to them so no
  root-owned agent is left behind and later upgrades/uninstalls work without
  sudo.
- macOS (re)install rides out the launchd `bootout`/`bootstrap` race
  (KeepAlive teardown settles asynchronously and an immediate bootstrap can fail
  with EIO): it retries, then falls back to the legacy `load -w`.

### Changed
- Windows startup task is now defined from a task XML so it carries
  restart-on-failure (parity with systemd `Restart=always` / launchd
  `KeepAlive`: a crashed node recovers instead of staying down until reboot), no
  execution time limit (the flat form inherited the 72h default), and
  run-on-batteries. `install.ps1` checks for an elevated shell up front and
  fails with a clear message instead of a cryptic `schtasks` access error.
- CI now also compiles (build + clippy) on macOS and Windows, so the
  platform-specific service-install paths are checked on their real targets.

## [0.4.2] - 2026-06-02

### Added
- Release assets now ship a `sha256` checksum next to each archive, and both
  installers (`install.sh`, `install.ps1`) verify the download against it before
  extracting or running anything. Fails closed; `WARREN_SKIP_VERIFY=1` bypasses.
  Because auto-update re-runs the installer, self-updates are verified too.

### Changed
- Dashboard is wider (max 1200px) so the Live nodes table fits all columns
  (including the new Version) without crowding on a normal desktop.

### Fixed
- Node auto-update is now actually reachable: `--auto-update` passed to the
  installer is baked into the boot service (it was previously dropped), and a
  self-update re-runs with the flag so it stays on across an upgrade. Still
  opt-in and off by default. Append `--auto-update` to the install line to
  enable it (Unix only).

## [0.4.1] - 2026-06-02

### Added
- Hub log on the dashboard: a bounded in-memory ring of recent hub activity
  (enrollments, disconnects with their reason, errors), shown in a "Hub log"
  card and served at `/api/logs`. Filter by level (all / warn+ / errors) and a
  "copy shown" button.
- Each node's binary version is shown in the Live nodes table, so you can spot
  nodes that need updating.

### Fixed
- Node self-heal gap: the connect + enroll handshake (TCP/TLS dial, control
  stream open, Hello/HelloReply) is now bounded by a timeout, so a connection
  that comes up at the transport layer but never completes enrollment (hub
  mid-restart, half-open link) no longer wedges the node forever. It returns an
  error and the existing reconnect/backoff loop takes over, like the
  steady-state read already did. This was the cause of nodes going stuck for
  hours until a reinstall.
- Dashboard: the "How do I rotate it?" help is now a click-to-expand disclosure
  (the old hover tooltip never showed).
- Windows installer: a first install no longer prints a `schtasks` error when no
  scheduled task exists yet.

### Changed
- A node disconnect is now logged with its reason (dead-peer timeout, control
  connection lost, connection closed).
- Release notes are now generated from this changelog.
- Dashboard footer points to the Prometheus `/metrics` endpoint.

## [0.4.0] - 2026-06-02

### Added
- Protocol version tolerance: the hub accepts a range of node versions and gates
  newer messages per node, so an additive protocol bump no longer forces every
  node to reinstall at once.
- Node self-update: opt-in `--auto-update` (Unix) re-runs the installer when the
  hub reports a newer version; off by default (a notice is logged).
- Prometheus `/metrics` on the admin server (Basic auth, admin token): nodes
  online, bytes per node and per user, dial counts, fails, UDP associations.
- Seamless Termux/Android setup: the installer wires up the wake lock, a
  boot-restart script, and the battery-optimization prompt, then starts the node.
- tun2socks full-tunnel guide for routing a whole device through the pool.

### Changed
- Node exit IP is derived hub-side from the control-connection address (with a
  hub-side geo lookup), instead of a node-side IP-echo call that failed on some
  networks.
- UDP relay hardening: dual-stack (IPv4 + IPv6) node egress, a per-association
  idle timeout, and a per-second rate cap.

## [0.3.0] - 2026-06-02

### Added
- UDP support via SOCKS5 UDP ASSOCIATE: a client's UDP traffic (DNS, QUIC/HTTP3,
  WebRTC media) egresses through a node. New `UdpOpen` message + `UdpDatagram`
  frame; the hub runs one shared UDP relay, demuxed per client.

## [0.2.0] - 2026-06-02

### Changed
- The node-to-hub link is now one yamux-multiplexed connection (control stream
  plus one logical stream per request), replacing connection-per-request.

### Added
- Lean release profile, reconnect backoff with jitter, dead-peer read timeout on
  both sides, least-connections routing with a per-node concurrency cap, graceful
  drain on SIGTERM/SIGINT, and per-node success-rate + last-error on the dashboard.
- Dashboard refresh: a stat strip, setup stepper, version badge, and unified copy
  buttons.

[Unreleased]: https://github.com/doedja/warren/compare/v0.5.1...HEAD
[0.6.0]: https://github.com/doedja/warren/releases/tag/v0.6.0
[0.5.1]: https://github.com/doedja/warren/releases/tag/v0.5.1
[0.5.0]: https://github.com/doedja/warren/releases/tag/v0.5.0
[0.4.11]: https://github.com/doedja/warren/releases/tag/v0.4.11
[0.4.10]: https://github.com/doedja/warren/releases/tag/v0.4.10
[0.4.9]: https://github.com/doedja/warren/releases/tag/v0.4.9
[0.4.8]: https://github.com/doedja/warren/releases/tag/v0.4.8
[0.4.7]: https://github.com/doedja/warren/releases/tag/v0.4.7
[0.4.6]: https://github.com/doedja/warren/releases/tag/v0.4.6
[0.4.5]: https://github.com/doedja/warren/releases/tag/v0.4.5
[0.4.4]: https://github.com/doedja/warren/releases/tag/v0.4.4
[0.4.3]: https://github.com/doedja/warren/releases/tag/v0.4.3
[0.4.2]: https://github.com/doedja/warren/releases/tag/v0.4.2
[0.4.1]: https://github.com/doedja/warren/releases/tag/v0.4.1
[0.4.0]: https://github.com/doedja/warren/releases/tag/v0.4.0
[0.3.0]: https://github.com/doedja/warren/releases/tag/v0.3.0
[0.2.0]: https://github.com/doedja/warren/releases/tag/v0.2.0
