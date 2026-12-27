//! Node mode: the outbound-only agent that runs on each device.
//!
//! Dials ONE yamux-multiplexed connection to the hub, opens a control stream
//! (Hello + token), then serves Dial requests: for each, dial the target from
//! THIS machine (residential egress), open a fresh logical stream to the hub
//! tagged with the conn_id, and splice the target to that stream. Opening a
//! stream is cheap (no new TCP/TLS handshake). Reconnects on drop.
//!
//! With `--tls` the node link is TLS; the hub cert is pinned by
//! `--hub-fingerprint` (or accepted blindly with `--insecure`, dev only).

use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand};
use rand::Rng;
use tokio::io::split;
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use warren_proto::{
    DataHello, Greeting, Hello, HelloReply, HubToNode, NodeToHub, Platform, UdpDatagram,
    PROTOCOL_VERSION,
};

use crate::conn::{prepare_link, Conn};
use crate::egress::{self, Policy};
use crate::files;
use crate::identity::Identity;
use crate::link::{Link, LinkState};
use crate::mux;
use crate::peers::dashboard;
#[cfg(windows)]
use crate::service::ps_single_quote;
use crate::splice::{self, Used};
use crate::tls;
use crate::udp_names::{Heard, Names};
use crate::wire::{read_msg, write_msg};

/// On SIGTERM/SIGINT the node stops taking new dials and waits up to this long
/// for in-flight splices to finish before exiting, so a redeploy does not cut
/// live requests. Those that nobody uses at the moment end at once.
const DRAIN_BUDGET: Duration = Duration::from_secs(20);
/// Window over which an auto-update is randomly delayed. A hub redeploy announces
/// the new version to every auto-update node at once; without a stagger they would
/// all restart together and the whole pool would blink out. Each node waits a
/// random slice of this so updates roll across the fleet one at a time. Version
/// tolerance keeps the not-yet-updated nodes routable meanwhile.
const UPDATE_SPREAD: Duration = Duration::from_secs(300);

/// How long after launching the detached installer the update-pending debounce
/// re-arms. On success the process is restarted and the flag dies with it; if
/// the installer failed (network blip, GitHub outage), nothing else clears the
/// flag, and without a re-arm every later HubVersion announce would be debounced
/// away until something restarts the process.
const UPDATE_REARM: Duration = Duration::from_secs(600);
/// Bound on the whole connect + enroll handshake (TCP/TLS dial, stream open,
/// Hello, HelloReply). Without it, a connection that comes up at the transport
/// layer but never completes enrollment (hub mid-restart, half-open link) wedges
/// connect_once forever and the reconnect loop never runs. On timeout we return
/// an error and fall into the existing backoff/retry, like the steady-state read.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait for the hub's machine to answer at all. The system repeats an
/// unanswered request ever less often, so once a hub is back, asking anew gets
/// through sooner than waiting on.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Args, Debug)]
pub struct NodeArgs {
    #[command(subcommand)]
    pub action: NodeAction,
}

#[derive(Subcommand, Debug)]
pub enum NodeAction {
    /// Connect to the hub and serve as a proxy node.
    Run(RunArgs),
    /// Install warren as a boot service (systemd / launchd / Windows task).
    Install(RunArgs),
    /// Remove the boot service and leave the pool.
    Uninstall,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// One-paste join code from the hub/dashboard. Fills in --hub, --token,
    /// --tls, and --hub-fingerprint, so you do not pass them separately.
    #[arg(long)]
    pub join: Option<String>,
    /// Hub node-facing address, host:port (e.g. 127.0.0.1:7000). Not needed with --join.
    #[arg(long)]
    pub hub: Option<String>,
    /// Enrollment token (Mode B). Omit to request admin approval (Mode A).
    #[arg(long)]
    pub token: Option<String>,
    /// File holding this node's ed25519 key (created on first run).
    #[arg(long)]
    pub key_file: Option<String>,
    /// Name this node shows up as in the hub.
    #[arg(long, default_value = "")]
    pub name: String,
    /// Use TLS to the hub.
    #[arg(long, default_value_t = false)]
    pub tls: bool,
    /// Pinned hub cert SHA256 (hex), required with --tls unless --insecure.
    #[arg(long)]
    pub hub_fingerprint: Option<String>,
    /// Accept any hub cert (dev only).
    #[arg(long, default_value_t = false)]
    pub insecure: bool,
    /// Auto-update: when the hub reports a newer version, re-run the installer to
    /// upgrade this node. Off by default (a notice is logged instead). On Windows
    /// a detached helper swaps the locked exe after this process exits.
    #[arg(long, default_value_t = false)]
    pub auto_update: bool,
}

pub async fn run(args: NodeArgs) -> Result<()> {
    match args.action {
        NodeAction::Run(r) => run_agent(r).await,
        NodeAction::Install(r) => install_service(r).await,
        NodeAction::Uninstall => crate::service::uninstall(),
    }
}

/// Everything the link to the hub needs to know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkConfig {
    /// Hub address, host:port.
    pub hub: String,
    pub token: Option<String>,
    pub tls: bool,
    /// Pinned hub certificate. With `tls` and neither this nor `insecure`, the
    /// certificate seen first is accepted and pinned from then on.
    pub fingerprint: Option<String>,
    pub insecure: bool,
    pub name: String,
    pub policy: Policy,
    pub auto_update: bool,
    /// Set up by `warren up`, so an update only needs to swap the binary: the
    /// settings are in a file rather than in the service's command line.
    pub managed: bool,
}

impl LinkConfig {
    /// Should the first certificate seen be trusted and remembered?
    fn first_contact(&self) -> bool {
        self.managed && self.tls && !self.insecure && self.fingerprint.is_none()
    }

    fn connector(&self) -> Result<Option<TlsConnector>> {
        if !self.tls {
            return Ok(None);
        }
        if self.first_contact() {
            return tls::first_contact_connector().map(Some);
        }
        tls::client_connector(self.fingerprint.clone(), self.insecure).map(Some)
    }
}

/// Why the link ended or never came up.
#[derive(Debug)]
pub enum LinkEnd {
    /// We were asked to stop.
    Closed,
    /// The hub is waiting for someone to approve this device.
    Waiting,
    /// Another device already uses this name.
    NameTaken,
    /// It never came up.
    Failed(anyhow::Error),
    /// It was up for this long and then broke.
    Lost(anyhow::Error, Duration),
}

/// What the link learned that its owner should remember.
pub trait LinkEvents: Send + Sync {
    /// First contact: this is the hub's certificate.
    fn pinned(&self, _fingerprint: &str) {}
    /// The hub accepted this device and will know it by its key from now on, so
    /// the join code has done its work.
    fn welcomed(&self) {}
}

/// For `warren node run`, where every setting is on the command line.
struct NoEvents;
impl LinkEvents for NoEvents {}

/// A --join code provides hub/token/tls/fingerprint in one string; otherwise
/// fall back to the individual flags. Either --join or --hub is required.
fn resolve(args: &RunArgs) -> Result<LinkConfig> {
    let name = if args.name.is_empty() {
        hostname()
    } else {
        args.name.clone()
    };
    let (hub, token, tls, fingerprint) = if let Some(code) = &args.join {
        let j = crate::joincode::decode(code)?;
        (
            j.hub,
            j.token.or_else(|| args.token.clone()),
            j.tls,
            j.fingerprint.or_else(|| args.hub_fingerprint.clone()),
        )
    } else {
        let hub = args
            .hub
            .clone()
            .ok_or_else(|| anyhow!("need --join <code> or --hub <host:port>"))?;
        (
            hub,
            args.token.clone(),
            args.tls,
            args.hub_fingerprint.clone(),
        )
    };
    Ok(LinkConfig {
        hub,
        token,
        tls,
        fingerprint,
        insecure: args.insecure,
        name,
        policy: Policy::default(),
        auto_update: args.auto_update,
        managed: false,
    })
}

pub async fn run_agent(args: RunArgs) -> Result<()> {
    files::allow_many();
    let config = resolve(&args)?;
    // Fail on a bad fingerprint now rather than retrying it forever.
    config.connector()?;
    let key_path = args.key_file.clone().unwrap_or_else(default_key_file);
    let identity =
        Identity::load_or_create(&key_path).with_context(|| format!("node key {key_path}"))?;
    tracing::info!(code = %crate::identity::short_code(&identity.pubkey()), key = %key_path, "node identity ready");

    // Drain on shutdown: a watch channel flips to true on SIGTERM/SIGINT; the
    // control read loop breaks on it, the reconnect loop exits instead of
    // dialing again, and in-flight splices get DRAIN_BUDGET to finish.
    let shutdown = shutdown_signal();
    // On Termux (Android), hold a CPU wake lock so Doze does not suspend the node.
    // Best-effort and self-contained, so a plain `node run` works even without the
    // install script. Released on clean exit below.
    termux_wakelock(true);
    let agent = Agent::new(identity, Link::default());
    let mut backoff = Backoff::default();
    while !*shutdown.borrow() {
        match agent.connect(&config, &NoEvents, shutdown.clone()).await {
            LinkEnd::Closed => {
                if !*shutdown.borrow() {
                    tracing::warn!("control connection closed; reconnecting immediately");
                }
                backoff = Backoff::default();
            }
            end => {
                let sleep = backoff.after(&end);
                let error = match end {
                    LinkEnd::Failed(error) | LinkEnd::Lost(error, _) => format!("{error:#}"),
                    LinkEnd::NameTaken => format!(
                        "node name '{}' is already in use by another device; pass a unique --name",
                        config.name
                    ),
                    _ => "pending admin approval; approve it in the hub dashboard".into(),
                };
                tracing::warn!(%error, backoff_ms = sleep.as_millis() as u64, "control connection error; reconnecting");
                agent.pause(sleep, &mut backoff).await;
            }
        }
    }

    // The connection drained its in-flight splices before returning (while its
    // yamux driver was still alive), so there is nothing left to wait for here.
    termux_wakelock(false); // release on clean exit so we do not pin the CPU.
    Ok(())
}

/// Flips to true when the process is asked to stop. On non-unix there is no
/// SIGTERM, so it only ever stays false there.
pub fn shutdown_signal() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    #[cfg(unix)]
    spawn_signal_handler(tx);
    // Dropping the sender would make rx.changed() return at once, over and over.
    #[cfg(not(unix))]
    std::mem::forget(tx);
    rx
}

/// This device's key and what has to survive a reconnect.
pub struct Agent {
    identity: Identity,
    link: Link,
    in_flight: Arc<AtomicU32>,
    /// Shared across reconnects so a node that reconnects during the update
    /// stagger does not schedule a second one.
    update_pending: Arc<AtomicBool>,
    last_sign_in: AtomicU64,
    /// Where the hub was when it last answered.
    hub: Mutex<Option<SocketAddr>>,
}

/// Acquire (or release) a Termux CPU wake lock so Android Doze does not suspend
/// the node. No-op off Termux (gated on TERMUX_VERSION) and best-effort: needs
/// the termux-api package + the Termux:API app, but failure is harmless.
fn termux_wakelock(acquire: bool) {
    if std::env::var_os("TERMUX_VERSION").is_none() {
        return;
    }
    let cmd = if acquire {
        "termux-wake-lock"
    } else {
        "termux-wake-unlock"
    };
    let _ = files::command(cmd).spawn();
}

/// Wait up to DRAIN_BUDGET for in-flight dials to finish, then return so the
/// process can exit. Logs how many were still running if the budget elapses.
async fn drain_in_flight(in_flight: &AtomicU32) {
    let n = in_flight.load(Ordering::Relaxed);
    if n == 0 {
        return;
    }
    tracing::info!(in_flight = n, "draining in-flight requests before exit");
    let deadline = tokio::time::Instant::now() + DRAIN_BUDGET;
    while in_flight.load(Ordering::Relaxed) > 0 {
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                remaining = in_flight.load(Ordering::Relaxed),
                "drain budget elapsed; exiting with requests still in flight"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tracing::info!("drain complete; exiting");
}

/// True if dotted version `remote` is numerically greater than `local`.
pub fn version_gt(remote: &str, local: &str) -> bool {
    let parse = |s: &str| {
        s.split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect::<Vec<u64>>()
    };
    parse(remote) > parse(local)
}

/// Whether to schedule a self-update now: only when auto-update is on, the hub is
/// newer than this node, and no update is already pending (debounce, so a hub that
/// keeps re-announcing the version does not stack timers). Pure for testing.
fn should_schedule_update(
    remote: &str,
    local: &str,
    auto_update: bool,
    already_pending: bool,
) -> bool {
    auto_update && !already_pending && version_gt(remote, local)
}

/// On a newer hub version, log it and (with --auto-update) schedule the installer
/// to swap the binary and restart the service. Default is notice-only, because a
/// silent binary swap across a fleet is dangerous; enable per node once confirmed.
/// Version tolerance means an unupdated node keeps serving meanwhile.
///
/// The update is delayed by a random slice of [`UPDATE_SPREAD`] and runs in a
/// detached task, so a fleet-wide announce does not restart every node at once and
/// the read loop keeps answering pings while the timer counts down. `pending`
/// debounces: at most one update is scheduled per process.
fn maybe_self_update(remote: &str, r: &LinkConfig, pending: &Arc<AtomicBool>) {
    let auto_update = r.auto_update;
    let local = env!("CARGO_PKG_VERSION");
    // Log the situation regardless of whether we act, so an operator always sees a
    // newer hub even with auto-update off.
    if version_gt(remote, local) {
        tracing::warn!(node = local, hub = remote, "hub is newer than this node");
        if !auto_update {
            tracing::warn!("auto-update off (pass --auto-update to enable); reinstall to upgrade");
        }
    }
    if !should_schedule_update(remote, local, auto_update, pending.load(Ordering::Acquire)) {
        return;
    }
    // Claim the single pending slot; if another HubVersion raced us to it, bail.
    if pending
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let delay = Duration::from_secs(rand::thread_rng().gen_range(0..=UPDATE_SPREAD.as_secs()));
    let r = r.clone();
    let pending = pending.clone();
    tracing::warn!(
        delay_s = delay.as_secs(),
        "auto-update scheduled (staggered)"
    );
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        if !self_update_now(&r) {
            // The updater could not launch (e.g. failed to spawn the detached
            // installer). Release the slot so a later hub announce retries instead
            // of being silently debounced for the rest of this process's life.
            pending.store(false, Ordering::Release);
        } else {
            // Launched, but "launched" is not "succeeded": the detached installer
            // can still fail after spawn. Re-arm after a grace period; if the
            // update worked this process is gone before the sleep ends.
            tokio::time::sleep(UPDATE_REARM).await;
            pending.store(false, Ordering::Release);
        }
    });
}

/// The install.ps1 call that reinstalls a `node install` service with its flags.
/// `-AutoUpdate` is always appended so the setting survives the reinstall.
#[cfg(windows)]
fn ps_reinstall(ps_url: &str, r: &LinkConfig) -> String {
    let mut inv = format!(
        "& ([scriptblock]::Create((irm {} -UseBasicParsing))) -Hub {}",
        ps_single_quote(ps_url),
        ps_single_quote(&r.hub)
    );
    if let Some(t) = &r.token {
        inv.push_str(&format!(" -Token {}", ps_single_quote(t)));
    }
    if r.tls {
        inv.push_str(" -Tls");
        if let Some(fp) = &r.fingerprint {
            inv.push_str(&format!(" -HubFingerprint {}", ps_single_quote(fp)));
        }
    }
    if r.insecure {
        inv.push_str(" -Insecure");
    }
    inv.push_str(" -AutoUpdate");
    inv
}

/// Windows: the running .exe is locked, so a detached PowerShell helper waits for
/// THIS process to exit, then re-runs install.ps1 (stops the task, swaps the exe,
/// reinstalls the service, restarts it). We exit right after spawning so the
/// binary unlocks.
#[cfg(windows)]
fn self_update_now(r: &LinkConfig) -> bool {
    let ps_url = crate::hub::INSTALL_PS1;
    let inv = if r.managed {
        format!(
            "& ([scriptblock]::Create((irm {} -UseBasicParsing))) -Upgrade",
            ps_single_quote(ps_url)
        )
    } else {
        ps_reinstall(ps_url, r)
    };
    let script = format!(
        "Wait-Process -Id {} -Timeout 300 -ErrorAction SilentlyContinue; {}",
        std::process::id(),
        inv
    );
    tracing::warn!("auto-updating: a helper will swap the binary after this node exits");
    if std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .spawn()
        .is_ok()
    {
        // Release the locked exe so the helper can overwrite it. The helper
        // restarts the service (install.ps1 ends with schtasks /Run). It needs
        // name lookups that don't go to us.
        crate::net::clean_up();
        std::process::exit(0);
    }
    tracing::warn!("auto-update: failed to spawn the Windows updater; reinstall manually");
    false
}

/// Unix: re-run install.sh to swap the binary and restart the service. The
/// installer STOPS the warren-node service mid-run (to release/replace the
/// binary), so it must run DETACHED from this process. Otherwise it is our child
/// and stopping the service kills it before the swap finishes, leaving the node
/// down (the v0.4.x bug). See `spawn_detached_unix` for how it survives.
#[cfg(unix)]
fn self_update_now(r: &LinkConfig) -> bool {
    let cmd = unix_update_cmd(r);
    if spawn_detached_unix(&cmd) {
        tracing::warn!("auto-updating: detached installer will swap the binary and restart");
        true
    } else {
        tracing::warn!("auto-update: failed to launch the updater; reinstall manually");
        false
    }
}

/// Wrap a value as a POSIX-shell single-quoted literal so a hub address, token,
/// or fingerprint containing a space or shell metachar cannot break out of (or
/// inject into) the `sh -c` self-update command. Mirrors `ps_single_quote`.
#[cfg(unix)]
fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A shell command that runs install.sh with these arguments.
pub fn installer(args: &str) -> String {
    let url = crate::hub::INSTALL_SH;
    format!(
        "{{ command -v curl >/dev/null && curl -fsSL {url} || wget -qO- {url}; }} | sh -s -- {args}"
    )
}

/// Build the command that re-installs this node.
/// `--auto-update` is always appended so the setting survives the reinstall.
#[cfg(unix)]
fn unix_update_cmd(r: &LinkConfig) -> String {
    if r.managed {
        return installer("--upgrade");
    }
    let mut cmd = installer(&format!("--hub {}", sh_single_quote(&r.hub)));
    if let Some(t) = &r.token {
        cmd.push_str(&format!(" --token {}", sh_single_quote(t)));
    }
    if r.tls {
        cmd.push_str(" --tls");
        if let Some(fp) = &r.fingerprint {
            cmd.push_str(&format!(" --hub-fingerprint {}", sh_single_quote(fp)));
        }
    }
    if r.insecure {
        cmd.push_str(" --insecure");
    }
    cmd.push_str(" --auto-update");
    cmd
}

/// Launch `script` detached enough to outlive stopping the warren-node service.
/// On systemd, a transient unit runs it in a cgroup that PID 1 owns, independent
/// of the warren-node unit's stop/restart. Elsewhere (launchd, non-systemd), a
/// new session (setsid) escapes the service's process-group teardown.
#[cfg(unix)]
fn spawn_detached_unix(script: &str) -> bool {
    if unix_command_exists("systemd-run") {
        return files::command("systemd-run")
            .args(["--collect", "--quiet", "sh", "-c", script])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    let mut cmd = files::command("sh");
    cmd.arg("-c").arg(script);
    // SAFETY: the only work in the child between fork and exec is setsid(), which
    // is async-signal-safe. It detaches the child into a new session so a service
    // manager signalling the old process group does not kill the updater.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().is_ok()
}

#[cfg(unix)]
fn unix_command_exists(name: &str) -> bool {
    files::command("sh")
        .arg("-c")
        .arg(format!("command -v {name} >/dev/null 2>&1"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(any(unix, windows)))]
fn self_update_now(_r: &LinkConfig) -> bool {
    tracing::warn!("auto-update unsupported on this platform; reinstall manually");
    false
}

/// Flip the shutdown watch on the first SIGTERM/SIGINT. On non-unix there is no
/// SIGTERM, so drain is skipped (the process is killed directly).
#[cfg(unix)]
fn spawn_signal_handler(tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut intr = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(_) => return,
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = intr.recv() => {}
        }
        tracing::info!("shutdown signal received; starting graceful drain");
        let _ = tx.send(true);
    });
}

/// How long to wait before trying the hub again: not at all, then a second, and in
/// a long outage a twentieth of the time it has lasted, up to half a minute, with
/// some jitter. A hub that is back has its devices back soon, however long it was
/// gone, and one that is gone for good is hardly asked.
#[derive(Default)]
pub struct Backoff(Option<Instant>);

impl Backoff {
    /// The longest wait, without the jitter.
    const MOST: Duration = Duration::from_secs(30);

    /// How long to wait now that a link has ended or didn't come up.
    ///
    /// The trouble of before is over if the link held for longer than anyone ever
    /// waits. A shorter one doesn't count: a hub that lets a device in and breaks
    /// right after would be asked again and again without a pause.
    pub fn after(&mut self, end: &LinkEnd) -> Duration {
        if matches!(end, LinkEnd::Lost(_, held) if *held >= Self::MOST) {
            *self = Backoff::default();
        }
        self.next_delay()
    }

    fn next_delay(&mut self) -> Duration {
        let Some(since) = self.0 else {
            self.0 = Some(Instant::now());
            return Duration::ZERO;
        };
        let wait = since.elapsed() / 20;
        let wait = wait.clamp(Duration::from_secs(1), Self::MOST);
        wait + wait.mul_f64(rand::thread_rng().gen_range(0.0..0.25))
    }

    /// How often to look for a new network between attempts. Most come back within
    /// minutes. After that, a phone in a drawer has better uses for its battery, and
    /// the next attempt is never far away.
    fn look_every(&self) -> Option<Duration> {
        let minutes = self.0.map_or(0, |since| since.elapsed().as_secs() / 60);
        match minutes {
            0..3 => Some(Duration::from_secs(2)),
            3..10 => Some(Duration::from_secs(15)),
            _ => None,
        }
    }
}

fn default_key_file() -> String {
    match std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        Ok(home) => format!("{home}/.warren/node.key"),
        Err(_) => "warren-node.key".to_string(),
    }
}

/// Connect to the hub, wrapping in TLS if a connector is configured. Also
/// returns the fingerprint of the certificate it showed.
async fn dial_conn(
    addr: &str,
    connector: &Option<TlsConnector>,
) -> Result<(Conn, Option<String>, Way)> {
    let (host, port) = split_host_port(addr)?;
    let tcp = async {
        // Looking up the name may take longer: a resolver or two can be dead.
        let addrs = egress::resolve(host, port).await?;
        tokio::time::timeout(ANSWER_TIMEOUT, egress::connect_any(&addrs))
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
    };
    let tcp = tcp.await.with_context(|| format!("connect {addr}"))?;
    prepare_link(&tcp);
    notice_silence(&tcp);
    let way = Way {
        from: tcp.local_addr()?,
        to: tcp.peer_addr()?,
    };
    match connector {
        Some(c) => {
            // "warren" is a 'static str, so this ServerName is 'static. The
            // pinned/insecure verifier ignores the name anyway.
            let domain = ServerName::try_from("warren").map_err(|_| anyhow!("bad servername"))?;
            let tls = c.connect(domain, tcp).await?;
            let fingerprint = tls::peer_fingerprint(&tls);
            Ok((Conn::ClientTls(tls), fingerprint, way))
        }
        None => Ok((Conn::Plain(tcp), None, way)),
    }
}

/// The addresses a connection to the hub runs between.
#[derive(Clone, Copy)]
struct Way {
    from: SocketAddr,
    to: SocketAddr,
}

/// Have the system check on a silent connection, and give up on one that doesn't
/// answer within half a minute.
fn notice_silence(tcp: &TcpStream) {
    let socket = socket2::SockRef::from(tcp);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let _ = socket.set_tcp_keepalive(&keepalive);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = socket.set_tcp_user_timeout(Some(Duration::from_secs(30)));
}

/// Split `host:port`, taking the brackets off an IPv6 host.
fn split_host_port(addr: &str) -> Result<(&str, u16)> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("{addr} has no port"))?;
    let port = port.parse().map_err(|_| anyhow!("{addr} has a bad port"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Ok((host, port))
}

/// What the hub said to our Hello.
enum Greeted {
    Welcome {
        opener: mux::Opener,
        ctrl: mux::MuxStream,
        driver: mux::DriverHandle,
        way: Way,
    },
    /// The hub only speaks an older protocol.
    TooNew,
    End(LinkEnd),
}

/// Older than this and a hub only takes devices that share, never ones that ask.
/// Also the version to fall back to when a hub refuses ours.
const SHARE_ONLY_VERSION: u16 = warren_proto::CLIENT_MIN_VERSION - 1;

impl Agent {
    pub fn new(identity: Identity, link: Link) -> Self {
        Agent {
            identity,
            link,
            in_flight: Arc::new(AtomicU32::new(0)),
            update_pending: Arc::new(AtomicBool::new(false)),
            last_sign_in: AtomicU64::new(0),
            hub: Mutex::new(None),
        }
    }

    /// Wait before the next attempt, but no longer than it takes this computer to
    /// get a network, or another one. Then what went wrong before says nothing.
    pub async fn pause(&self, wait: Duration, backoff: &mut Backoff) {
        let hub = *self.hub.lock().unwrap();
        let Some(every) = backoff.look_every() else {
            return tokio::time::sleep(wait).await;
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = egress::new_way(hub, every) => {
                tracing::info!("this computer has a network again");
                *backoff = Backoff::default();
            }
        }
    }

    /// The time to sign in with, in seconds. The hub takes each only once, so a
    /// quick reconnect uses the next one instead of waiting for it.
    fn sign_in_time(&self) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let last = self.last_sign_in.load(Ordering::Relaxed);
        // Much later than now only means that the clock was set back.
        let time = match last >= now && last < now + 30 {
            true => last + 1,
            false => now,
        };
        self.last_sign_in.store(time, Ordering::Relaxed);
        time
    }

    /// Connect once and serve until the link ends or `shutdown` flips.
    pub async fn connect(
        &self,
        config: &LinkConfig,
        events: &dyn LinkEvents,
        shutdown: watch::Receiver<bool>,
    ) -> LinkEnd {
        let mut version = PROTOCOL_VERSION;
        let mut stop = shutdown.clone();
        loop {
            let greeted = tokio::select! {
                greeted = self.greet(config, events, version) => greeted,
                Ok(_) = stop.wait_for(|stop| *stop) => return LinkEnd::Closed,
            };
            match greeted {
                Ok(Greeted::Welcome {
                    opener,
                    ctrl,
                    driver,
                    way,
                }) => {
                    // An older hub reads the device's group off the token every time.
                    if version > SHARE_ONLY_VERSION {
                        events.welcomed();
                    }
                    let up = Instant::now();
                    return match self
                        .serve(config, version, (opener, ctrl, driver), way, shutdown)
                        .await
                    {
                        Ok(()) => LinkEnd::Closed,
                        Err(error) => LinkEnd::Lost(error, up.elapsed()),
                    };
                }
                Ok(Greeted::TooNew) if version > SHARE_ONLY_VERSION => {
                    tracing::warn!("the hub is older than this device; sharing only");
                    version = SHARE_ONLY_VERSION;
                }
                Ok(Greeted::TooNew) => {
                    return LinkEnd::Failed(anyhow!("the hub is too old; update it"))
                }
                Ok(Greeted::End(end)) => return end,
                Err(error) => return LinkEnd::Failed(error),
            }
        }
    }

    /// Connect, introduce ourselves, and read the hub's verdict.
    async fn greet(
        &self,
        config: &LinkConfig,
        events: &dyn LinkEvents,
        version: u16,
    ) -> Result<Greeted> {
        let connector = config.connector()?;
        // Whole handshake is bounded by CONNECT_TIMEOUT so a transport-up but
        // enroll-stalled hub cannot wedge us forever; a timeout returns Err and
        // the caller backs off and retries.
        let (conn, fingerprint, way) =
            tokio::time::timeout(CONNECT_TIMEOUT, dial_conn(&config.hub, &connector))
                .await
                .map_err(|_| anyhow!("connect to hub timed out"))??;
        *self.hub.lock().unwrap() = Some(way.to);
        if let Some(seen) = fingerprint.as_deref().filter(|_| config.first_contact()) {
            events.pinned(seen);
        }
        // One yamux connection carries everything. The node opens streams: the
        // control stream first, then one per Dial. The driver task owns the yamux
        // Connection and serves these opens; its handle aborts the driver on drop,
        // so every return path below tears the connection down without a manual call.
        let (opener, driver) = mux::client(conn);

        let timestamp = self.sign_in_time();
        let hello = Hello {
            protocol_version: version,
            pubkey: self.identity.pubkey(),
            token: config.token.clone(),
            timestamp,
            signature: self.identity.sign_auth(timestamp),
            node_name: config.name.clone(),
            platform: current_platform(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        // Open the control stream + exchange Hello/HelloReply under the same bound.
        // A plaintext node against a TLS hub fails here (garbled handshake), so when
        // we are not using TLS, add a pointed hint instead of a bare decode/timeout.
        let tls_hint = "; if the hub uses TLS, re-run with the join code (or --tls)";
        let (ctrl, reply) = match tokio::time::timeout(CONNECT_TIMEOUT, async {
            let mut ctrl = mux::open(&opener).await?;
            write_msg(&mut ctrl, &Greeting::Control(hello)).await?;
            let reply: HelloReply = read_msg(&mut ctrl).await?;
            Ok::<_, anyhow::Error>((ctrl, reply))
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) if connector.is_none() => {
                return Err(e.context(format!("enrollment handshake failed{tls_hint}")));
            }
            Ok(Err(e)) => return Err(e.context("enrollment handshake failed")),
            Err(_) if connector.is_none() => {
                anyhow::bail!("hub enrollment handshake timed out{tls_hint}");
            }
            Err(_) => anyhow::bail!("hub enrollment handshake timed out"),
        };
        Ok(match reply {
            HelloReply::Welcome { node_id } => {
                tracing::info!(node = %node_id.0, hub = %config.hub, "enrolled");
                Greeted::Welcome {
                    opener,
                    ctrl,
                    driver,
                    way,
                }
            }
            HelloReply::Pending { code } => {
                self.link.set_state(LinkState::Waiting { code, url: None });
                Greeted::End(LinkEnd::Waiting)
            }
            HelloReply::PendingAt { url, port } => {
                let code =
                    crate::identity::approve_code(&self.identity.pubkey(), fingerprint.as_deref());
                let url = dashboard(&config.hub, url, port)
                    .map(|dashboard| format!("{dashboard}/#approve={code}"));
                self.link.set_state(LinkState::Waiting { code, url });
                Greeted::End(LinkEnd::Waiting)
            }
            // The hub's words are all an older one gives us to go by.
            HelloReply::Reject { reason } if reason.starts_with("protocol version unsupported") => {
                Greeted::TooNew
            }
            HelloReply::Reject { reason }
                if reason.contains("already in use by another device") =>
            {
                Greeted::End(LinkEnd::NameTaken)
            }
            HelloReply::Reject { reason } => anyhow::bail!("hub rejected node: {reason}"),
        })
    }

    /// Serve an accepted link until it ends.
    async fn serve(
        &self,
        config: &LinkConfig,
        version: u16,
        (opener, ctrl, driver): (mux::Opener, mux::MuxStream, mux::DriverHandle),
        way: Way,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let modern = version >= warren_proto::CLIENT_MIN_VERSION;
        let _published = self.link.publish(modern.then(|| opener.clone()));
        let in_flight = self.in_flight.clone();
        let paused = splice::Paused::default();
        let policy = config.policy;
        let (mut rd, mut wr) = split(ctrl);
        let (ntx, mut nrx) = mpsc::unbounded_channel::<NodeToHub>();

        if modern {
            let share = policy.share;
            let _ = ntx.send(NodeToHub::Prefs { share });
        }

        let writer = tokio::spawn(async move {
            while let Some(msg) = nrx.recv().await {
                if write_msg(&mut wr, &msg).await.is_err() {
                    break;
                }
            }
        });

        // Self-report public egress IP + geo to the hub, best-effort, on connect and
        // every 5 minutes. Old hubs ignore an unknown message; this hub shows it.
        let report_tx = ntx.clone();
        let reporter = tokio::spawn(async move {
            loop {
                if let Some((ip, country, city, ms)) = fetch_public_info().await {
                    let _ = report_tx.send(NodeToHub::Info {
                        public_ip: Some(ip),
                        country,
                        city,
                    });
                    let _ = report_tx.send(NodeToHub::Latency { ms });
                }
                tokio::time::sleep(Duration::from_secs(300)).await;
            }
        });

        // The hub gives up on a device it hasn't heard from for so long.
        let lost = egress::lost(way.from, way.to, mux::LINK_READ_TIMEOUT);
        tokio::pin!(lost);
        let res: Result<()> = (async {
        'read: loop {
            // Already draining: stop taking new dials, let the loop exit cleanly.
            if *shutdown_rx.borrow() {
                break 'read Ok(());
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break 'read Ok(()),
                why = &mut lost => break 'read Err(anyhow!(why)),
                read = tokio::time::timeout(mux::LINK_READ_TIMEOUT, read_msg(&mut rd)) => match read {
                    Ok(Ok(msg)) => match msg {
                        HubToNode::Ping { nonce } => {
                            let _ = ntx.send(NodeToHub::Pong { nonce });
                        }
                        HubToNode::Dial {
                            conn_id,
                            nonce,
                            host,
                            port,
                        } => {
                            let opener = opener.clone();
                            let ntx2 = ntx.clone();
                            // RAII guard so the count is decremented even if the
                            // dial task panics; drain accounting relies on it.
                            let guard = mux::InFlightGuard::new(in_flight.clone());
                            let stop = shutdown_rx.clone();
                            let paused = paused.clone();
                            tokio::spawn(async move {
                                let _g = guard;
                                let dial = (conn_id, nonce, host, port);
                                handle_dial(opener, dial, policy, ntx2, &paused, stop).await;
                            });
                        }
                        HubToNode::UdpOpen { conn_id, nonce } => {
                            let opener = opener.clone();
                            let ntx2 = ntx.clone();
                            let guard = mux::InFlightGuard::new(in_flight.clone());
                            let stop = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _g = guard;
                                handle_udp(opener, conn_id, nonce, policy, ntx2, stop).await;
                            });
                        }
                        HubToNode::HubVersion { version } => {
                            maybe_self_update(&version, config, &self.update_pending);
                        }
                    },
                    Ok(Err(e)) => break 'read Err(e.into()),
                    Err(_) => break 'read Err(anyhow!("node<->hub read timed out (dead hub)")),
                },
            }
        }
    })
    .await;

        // Graceful drain: if we are shutting down, in-flight splices still ride the
        // yamux driver, so let them finish (up to the budget) BEFORE aborting it.
        // New ones are turned down at once, so the hub can try another device.
        if *shutdown_rx.borrow() {
            let deadline = tokio::time::Instant::now() + DRAIN_BUDGET;
            let finish = async {
                drain_in_flight(&in_flight).await;
                // The end of what they carried may still wait for a slow line.
                let _ = tokio::time::timeout_at(deadline, driver.finish()).await;
            };
            let turn_down = async {
                while let Ok(msg) = read_msg::<_, HubToNode>(&mut rd).await {
                    let (HubToNode::Dial { conn_id, .. } | HubToNode::UdpOpen { conn_id, .. }) =
                        msg
                    else {
                        continue;
                    };
                    let reason = "the device is shutting down".into();
                    let _ = ntx.send(NodeToHub::DialFailed { conn_id, reason });
                }
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = finish => {}
                () = turn_down => {}
            }
        }

        writer.abort();
        reporter.abort();
        // If it hasn't finished above, the DriverHandle aborts the yamux driver when
        // it drops here.
        res
    }
}

/// Best-effort lookup of this node's public egress IP + geo via ip-api.com
/// (plain HTTP, no key, no extra dependency). Also times the round trip as a
/// rough latency signal. Returns (ip, country, city, latency_ms) or None.
async fn fetch_public_info() -> Option<(String, Option<String>, Option<String>, u32)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let start = std::time::Instant::now();
    let connect = egress::connect("ip-api.com", 80);
    let mut s = tokio::time::timeout(Duration::from_secs(8), connect)
        .await
        .ok()?
        .ok()?;
    let req = "GET /line/?fields=query,country,city HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\nUser-Agent: warren\r\n\r\n";
    s.write_all(req.as_bytes()).await.ok()?;
    // Bounded read: plaintext HTTP, so an on-path attacker controls the body; a
    // few geo lines must not become an unbounded allocation.
    let mut buf = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(8),
        s.take(64 * 1024).read_to_end(&mut buf),
    )
    .await
    .ok()?
    .ok()?;
    let latency_ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
    let text = String::from_utf8_lossy(&buf);
    let body = text.split("\r\n\r\n").nth(1)?;
    let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
    let ip = lines.next()?.to_string();
    // /line returns "fail" as the first line on error; reject anything that is
    // not IP-shaped.
    if !ip.contains('.') && !ip.contains(':') {
        return None;
    }
    let country = lines.next().map(str::to_string);
    let city = lines.next().map(str::to_string);
    Some((ip, country, city, latency_ms))
}

async fn handle_dial(
    opener: mux::Opener,
    (conn_id, nonce, host, port): (u64, u64, String, u16),
    policy: Policy,
    ntx: mpsc::UnboundedSender<NodeToHub>,
    paused: &splice::Paused,
    stop: watch::Receiver<bool>,
) {
    // Dial the target from this node: this is the residential egress. Bounded:
    // the hub gives up at 15s, and a black-holed target would otherwise sit in
    // the OS SYN-retry path (~2min) holding the in-flight guard, which makes a
    // SIGTERM drain burn its whole budget on dials nobody is waiting for.
    let dial = tokio::time::timeout(
        Duration::from_secs(10),
        egress::connect_for(&host, port, policy),
    );
    let mut target = match dial.await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            let _ = ntx.send(NodeToHub::DialFailed {
                conn_id,
                reason: e.to_string(),
            });
            return;
        }
        Err(_) => {
            let _ = ntx.send(NodeToHub::DialFailed {
                conn_id,
                reason: "connect timed out".to_string(),
            });
            return;
        }
    };

    // Open a fresh logical stream back to the hub, tagged with conn_id+nonce. No
    // TCP/TLS handshake: it is multiplexed over the existing connection.
    let mut data = match mux::open(&opener).await {
        Ok(s) => s,
        Err(e) => {
            let _ = ntx.send(NodeToHub::DialFailed {
                conn_id,
                reason: format!("open data stream: {e}"),
            });
            return;
        }
    };
    let dh = Greeting::Data(DataHello { conn_id, nonce });
    if let Err(e) = write_msg(&mut data, &dh).await {
        let _ = ntx.send(NodeToHub::DialFailed {
            conn_id,
            reason: format!("data hello: {e}"),
        });
        return;
    }

    splice::serve_until(&mut data, &mut target, paused, stop).await;
}

/// Serve a UDP relay for a SOCKS5 UDP ASSOCIATE: open the relay stream, then
/// bridge `UdpDatagram` frames to/from a residential UDP egress socket. One
/// socket carries every target the client talks to on this association; replies
/// are framed back tagged with the responder's address. Ends when the stream or
/// the egress socket closes.
async fn handle_udp(
    opener: mux::Opener,
    conn_id: u64,
    nonce: u64,
    policy: Policy,
    ntx: mpsc::UnboundedSender<NodeToHub>,
    stop: watch::Receiver<bool>,
) {
    let mut stream = match mux::open(&opener).await {
        Ok(s) => s,
        Err(e) => {
            let _ = ntx.send(NodeToHub::DialFailed {
                conn_id,
                reason: format!("open udp stream: {e}"),
            });
            return;
        }
    };
    if let Err(e) = write_msg(&mut stream, &Greeting::Data(DataHello { conn_id, nonce })).await {
        let _ = ntx.send(NodeToHub::DialFailed {
            conn_id,
            reason: format!("udp hello: {e}"),
        });
        return;
    }
    // Egress sockets: IPv4 always, IPv6 best-effort. Targets are routed to the
    // socket matching their resolved address family, so v6-only destinations
    // (QUIC/DNS over IPv6) work too, not just v4. And one for this device's own
    // services, which the others may not be able to reach.
    let udp4 = match egress::udp(Ipv4Addr::UNSPECIFIED.into()).await {
        Ok(u) => Arc::new(u),
        Err(e) => {
            let _ = ntx.send(NodeToHub::DialFailed {
                conn_id,
                reason: format!("udp bind: {e}"),
            });
            return;
        }
    };
    let open = |ip: IpAddr| async move { egress::udp(ip).await.ok().map(Arc::new) };
    let udp6 = open(Ipv6Addr::UNSPECIFIED.into()).await;
    let own = open(Ipv4Addr::LOCALHOST.into()).await;

    let (mut srd, mut swr) = split(stream);

    // Both egress sockets funnel replies through one channel to a single writer,
    // so the stream's write half is never touched from two tasks at once.
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<UdpDatagram>();
    // Who sent the last datagram doesn't tell whether another one is to come.
    let used = Arc::new(Used::default());
    let replied = used.clone();
    let writer = tokio::spawn(async move {
        while let Some(dg) = reply_rx.recv().await {
            if write_msg(&mut swr, &dg).await.is_err() {
                break;
            }
            replied.now();
        }
    });
    let lookup = |host: String| async move { egress::resolve(&host, 0).await };
    let mut names = Names::new(policy, lookup);
    let receive = |socket| spawn_udp_recv(socket, reply_tx.clone(), names.heard());
    let r4 = receive(udp4.clone());
    let others = [udp6.clone(), own.clone()].map(|socket| socket.map(receive));
    drop(reply_tx); // writer ends once the recv tasks (the only senders) stop.

    // Client datagrams from the hub -> the target, out the family-matched socket.
    // A slow lookup holds up only the datagrams for that name.
    let send = async |(to, datagram): (SocketAddr, UdpDatagram)| {
        let socket = match to.ip() {
            IpAddr::V4(ip) if ip.is_loopback() => own.as_ref(),
            IpAddr::V4(_) => Some(&udp4),
            IpAddr::V6(_) => udp6.as_ref(),
        };
        if let Some(socket) = socket {
            let _ = socket.send_to(&datagram.data, to).await;
        }
    };
    let no_more = used.no_more(stop);
    tokio::pin!(no_more);
    loop {
        let next = read_msg::<_, UdpDatagram>(&mut srd);
        tokio::pin!(next);
        let datagram = loop {
            tokio::select! {
                datagram = &mut next => break datagram,
                () = &mut no_more => break Err(std::io::ErrorKind::ConnectionAborted.into()),
                waited = names.found() => for datagram in waited {
                    send(datagram).await;
                },
            }
        };
        let Ok(datagram) = datagram else { break };
        used.now();
        if let Some(datagram) = names.send(datagram) {
            send(datagram).await;
        }
    }
    r4.abort();
    for task in others.into_iter().flatten() {
        task.abort();
    }
    writer.abort();
}

/// Spawn a task that reads datagrams off `sock` and forwards each to `tx` tagged
/// with the responder's address (the node->hub reply direction of a UDP relay).
fn spawn_udp_recv(
    sock: Arc<UdpSocket>,
    tx: mpsc::UnboundedSender<UdpDatagram>,
    heard: Heard,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            heard.from(src.ip());
            let dg = UdpDatagram {
                host: src.ip().to_string(),
                port: src.port(),
                data: buf[..n].to_vec(),
            };
            if tx.send(dg).is_err() {
                break;
            }
        }
    })
}

/// Build the argv for `warren node run ...` from the install args. A join code
/// is passed through verbatim (it already encodes hub/token/tls/fingerprint);
/// otherwise the individual flags are emitted.
fn node_run_argv(exe: &str, a: &RunArgs) -> Vec<String> {
    let mut v = vec![exe.to_string(), "node".into(), "run".into()];
    if let Some(code) = &a.join {
        v.push("--join".into());
        v.push(code.clone());
        // A join code carries hub/token/tls/fingerprint but NOT --insecure
        // (tls-without-pin). Dropping it here used to install a service that
        // crash-loops on "--tls requires --hub-fingerprint".
        if a.insecure {
            v.push("--insecure".into());
        }
    } else if let Some(hub) = &a.hub {
        v.push("--hub".into());
        v.push(hub.clone());
        if let Some(token) = &a.token {
            v.push("--token".into());
            v.push(token.clone());
        }
        if a.tls {
            v.push("--tls".into());
            if let Some(fp) = &a.hub_fingerprint {
                v.push("--hub-fingerprint".into());
                v.push(fp.clone());
            }
            if a.insecure {
                v.push("--insecure".into());
            }
        }
    }
    if let Some(kf) = &a.key_file {
        v.push("--key-file".into());
        v.push(kf.clone());
    }
    if !a.name.is_empty() {
        v.push("--name".into());
        v.push(a.name.clone());
    }
    // Opt-in auto-update: bake it into the service command so it persists across
    // restarts (and across a self-update, which re-runs the installer).
    if a.auto_update {
        v.push("--auto-update".into());
    }
    v
}

async fn install_service(args: RunArgs) -> Result<()> {
    let exe = std::env::current_exe()?.to_string_lossy().to_string();
    crate::service::install_node(&node_run_argv(&exe, &args))
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "warren-node".to_string())
}

fn current_platform() -> Platform {
    if cfg!(target_os = "linux") {
        Platform::Linux
    } else if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Other
    }
}

#[cfg(test)]
mod tests {
    use super::{
        drain_in_flight, handle_udp, mpsc, node_run_argv, read_msg, should_schedule_update,
        split_host_port, version_gt, watch, write_msg, Backoff, DataHello, Greeting, LinkEnd,
        Policy, RunArgs, UdpDatagram, DRAIN_BUDGET,
    };
    #[cfg(unix)]
    use super::{sh_single_quote, unix_update_cmd, LinkConfig};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn schedule_update_requires_newer_auto_and_not_pending() {
        // Newer hub + auto-update on + nothing pending: schedule.
        assert!(should_schedule_update("0.4.8", "0.4.7", true, false));
        // Auto-update off: never schedule (notice only).
        assert!(!should_schedule_update("0.4.8", "0.4.7", false, false));
        // Not newer (equal or older): never schedule.
        assert!(!should_schedule_update("0.4.7", "0.4.7", true, false));
        assert!(!should_schedule_update("0.4.6", "0.4.7", true, false));
        // Already pending: debounce, do not stack a second timer.
        assert!(!should_schedule_update("0.4.8", "0.4.7", true, true));
    }

    #[cfg(unix)]
    fn config(tls: bool) -> LinkConfig {
        LinkConfig {
            hub: "h:7000".into(),
            token: Some("tok".into()),
            tls,
            fingerprint: tls.then(|| "FP".into()),
            insecure: false,
            name: "n".into(),
            policy: Policy::default(),
            auto_update: true,
            managed: false,
        }
    }

    // The self-update installer command carries the connection flags (shell
    // single-quoted, so a metachar in a value cannot break the sh -c string)
    // and always re-adds --auto-update so the opt-in survives the reinstall.
    #[cfg(unix)]
    #[test]
    fn unix_update_cmd_includes_flags_and_auto_update() {
        let c = unix_update_cmd(&config(true));
        assert!(c.contains("--hub 'h:7000'"));
        assert!(c.contains("--token 'tok'"));
        assert!(c.contains("--tls --hub-fingerprint 'FP'"));
        assert!(c.trim_end().ends_with("--auto-update"));
    }

    // A value containing a single quote cannot escape its quoting.
    #[cfg(unix)]
    #[test]
    fn sh_single_quote_neutralizes_metachars() {
        assert_eq!(sh_single_quote("a'b; rm -rf /"), "'a'\\''b; rm -rf /'");
        assert_eq!(sh_single_quote("$HOME `x`"), "'$HOME `x`'");
    }

    // TLS flags are omitted when TLS is off; --auto-update is still appended.
    #[cfg(unix)]
    #[test]
    fn unix_update_cmd_omits_tls_when_off() {
        let c = unix_update_cmd(&config(false));
        assert!(!c.contains("--tls"));
        assert!(!c.contains("--hub-fingerprint"));
        assert!(c.contains("--auto-update"));
    }

    // `warren up` keeps its settings in a file, so nothing secret goes on the
    // installer's command line.
    #[cfg(unix)]
    #[test]
    fn unix_update_cmd_managed_carries_no_settings() {
        let mut managed = config(true);
        managed.managed = true;
        let c = unix_update_cmd(&managed);
        assert!(c.ends_with("sh -s -- --upgrade"), "{c}");
        assert!(!c.contains("tok"));
    }

    // Zero in-flight: drain returns at once, no waiting.
    #[tokio::test(start_paused = true)]
    async fn drain_returns_immediately_when_idle() {
        let n = Arc::new(AtomicU32::new(0));
        let start = tokio::time::Instant::now();
        drain_in_flight(&n).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    // In-flight count falls to zero before the budget: drain returns early.
    #[tokio::test(start_paused = true)]
    async fn drain_waits_until_in_flight_clears() {
        let n = Arc::new(AtomicU32::new(2));
        let n2 = n.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            n2.store(0, Ordering::Relaxed);
        });
        let start = tokio::time::Instant::now();
        drain_in_flight(&n).await;
        let waited = start.elapsed();
        // Cleared at ~1s, well under the budget, and not instant.
        assert!(waited >= Duration::from_secs(1));
        assert!(waited < DRAIN_BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_udp_conversation_does_not_hold_up_a_stop() {
        let second = Duration::from_secs(1);
        // How long it was silent before the stop, and how long it goes on after.
        for (silent, after) in [(60, 0), (2, 3)] {
            let (opener, mut streams, _link) = crate::mux::tests::link().await;
            let (ntx, _told) = mpsc::unbounded_channel();
            let (stop, stopped) = watch::channel(false);
            let policy = Policy::default();
            let relay = tokio::spawn(handle_udp(opener, 1, 2, policy, ntx, stopped));
            let mut hub = streams.recv().await.unwrap();
            let hello = read_msg::<_, Greeting>(&mut hub).await.unwrap();
            assert!(matches!(
                hello,
                Greeting::Data(DataHello { conn_id: 1, .. })
            ));

            // It was silent for long before, too.
            tokio::time::sleep(second * 60).await;
            let datagram = UdpDatagram {
                host: "127.0.0.1".into(),
                port: 9,
                data: b"hello".to_vec(),
            };
            write_msg(&mut hub, &datagram).await.unwrap();
            tokio::time::sleep(second * silent).await;
            assert!(!relay.is_finished());
            let start = tokio::time::Instant::now();
            stop.send_replace(true);
            relay.await.unwrap();
            assert_eq!(start.elapsed().as_millis() / 1000, after);
        }
    }

    // In-flight never clears: drain gives up after the budget elapses.
    #[tokio::test(start_paused = true)]
    async fn drain_gives_up_after_budget() {
        let n = Arc::new(AtomicU32::new(1));
        let start = tokio::time::Instant::now();
        drain_in_flight(&n).await;
        let waited = start.elapsed();
        assert!(waited >= DRAIN_BUDGET);
        // It still exits (does not hang forever); cap the upper bound generously.
        assert!(waited < DRAIN_BUDGET + Duration::from_secs(1));
    }

    fn run_args(auto_update: bool) -> RunArgs {
        RunArgs {
            join: None,
            hub: Some("127.0.0.1:7000".into()),
            token: Some("tok".into()),
            key_file: None,
            name: String::new(),
            tls: false,
            hub_fingerprint: None,
            insecure: false,
            auto_update,
        }
    }

    // The service command must carry --auto-update only when it was requested, so
    // the opt-in survives restarts and self-updates (and stays off by default).
    #[test]
    fn argv_forwards_auto_update() {
        let on = node_run_argv("/usr/local/bin/warren", &run_args(true));
        assert!(on.iter().any(|a| a == "--auto-update"));
        let off = node_run_argv("/usr/local/bin/warren", &run_args(false));
        assert!(!off.iter().any(|a| a == "--auto-update"));
    }

    #[test]
    fn version_compare() {
        assert!(version_gt("0.4.0", "0.3.0"));
        assert!(version_gt("0.3.1", "0.3.0"));
        assert!(version_gt("1.0.0", "0.9.9"));
        assert!(!version_gt("0.3.0", "0.3.0"));
        assert!(!version_gt("0.2.0", "0.3.0"));
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_starts_at_once_then_grows_with_the_outage_to_a_cap() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.next_delay(), Duration::ZERO);
        let start = tokio::time::Instant::now();
        // Seconds into the outage, and the shortest wait then in milliseconds.
        for (at, base) in [
            (0, 1000),
            (10, 1000),
            (20, 1000),
            (60, 3000),
            (200, 10_000),
            (600, 30_000),
            (86_400, 30_000),
        ] {
            tokio::time::advance(Duration::from_secs(at) - start.elapsed()).await;
            let ms = backoff.next_delay().as_millis() as u64;
            assert!((base..=base + base / 4).contains(&ms), "{ms} at {at} s");
        }
    }

    /// How a device fares: each time a link comes up, or doesn't after some
    /// seconds, holds for some more, and ends. The waits after each, in seconds.
    async fn waits(attempts: impl Iterator<Item = (u64, Option<u64>)>) -> Vec<u64> {
        let mut backoff = Backoff::default();
        let mut waits = Vec::new();
        for (takes, held) in attempts {
            let lasted = takes + held.unwrap_or(0);
            tokio::time::advance(Duration::from_secs(lasted)).await;
            let error = anyhow::anyhow!("trouble");
            let wait = backoff.after(&match held {
                Some(held) => LinkEnd::Lost(error, Duration::from_secs(held)),
                None => LinkEnd::Failed(error),
            });
            tokio::time::advance(wait).await;
            waits.push(wait.as_secs());
        }
        waits
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_that_held_is_replaced_at_once_however_often_it_is_lost() {
        let hourly = std::iter::repeat_n((0, Some(3600)), 10);
        assert_eq!(waits(hourly).await, [0; 10]);
        // Also after a long outage: 200 attempts of 10 s without an answer.
        let outage = std::iter::repeat_n((10, None), 200);
        let waits = waits(outage.chain([(0, Some(30)), (0, None)])).await;
        assert!(waits[199] >= 30, "{waits:?}");
        assert_eq!(waits[200..], [0, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hub_that_lets_a_device_in_and_cuts_it_off_is_asked_less_and_less() {
        let mut backoff = Backoff::default();
        let start = tokio::time::Instant::now();
        let mut times = Vec::new();
        while start.elapsed() < Duration::from_secs(3600) {
            let cut = LinkEnd::Lost(anyhow::anyhow!("early eof"), Duration::from_millis(20));
            tokio::time::advance(Duration::from_millis(20)).await;
            tokio::time::advance(backoff.after(&cut)).await;
            times.push(start.elapsed().as_secs());
        }
        // As often as one that refuses: about every second at first, then less.
        let within = |from, to| times.iter().filter(|at| (from..to).contains(*at)).count();
        assert!((25..=45).contains(&within(0, 60)), "{times:?}");
        assert!((30..=48).contains(&within(60, 600)), "{times:?}");
        assert!((75..=101).contains(&within(600, 3600)), "{times:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn looking_for_a_network_ends_when_an_outage_gets_long() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.look_every(), Some(Duration::from_secs(2)));
        backoff.next_delay();
        let mut looks = Vec::new();
        for _ in 0..12 {
            looks.push(backoff.look_every().map_or(0, |every| every.as_secs()));
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert_eq!(looks, [2, 2, 2, 15, 15, 15, 15, 15, 15, 15, 0, 0]);
        // From then on a pause is a pause.
        let agent = super::Agent::new(super::Identity::generate(), super::Link::default());
        let start = tokio::time::Instant::now();
        agent.pause(Duration::from_secs(37), &mut backoff).await;
        assert_eq!(start.elapsed(), Duration::from_secs(37));
    }

    #[test]
    fn hub_addresses() {
        assert_eq!(split_host_port("h:7000").unwrap(), ("h", 7000));
        assert_eq!(split_host_port("[::1]:7000").unwrap(), ("::1", 7000));
        assert!(split_host_port("h").is_err());
        assert!(split_host_port("h:x").is_err());
    }
}
